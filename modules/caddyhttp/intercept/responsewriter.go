// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package intercept

import (
	"bufio"
	"bytes"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// responseWriter delays commitment until the response route produces output.
// After commitment, Header exposes the underlying map for response trailers.
type responseWriter struct {
	*caddyhttp.ResponseWriterWrapper
	header      http.Header
	before      http.Header // as they were before the original response
	intercepted http.Header
	inherited   http.Header // shares its slices with header, to detect reassignment
	committed   bool
	passthrough bool
	trailers    http.Header
}

func (w *responseWriter) writeResponse(rw http.ResponseWriter, status int, buf *bytes.Buffer) error {
	w.passthrough = true
	return writeBuffered(rw, status, buf)
}

// writeBuffered writes the status and, if the status allows one, the body.
func writeBuffered(w http.ResponseWriter, status int, buf *bytes.Buffer) error {
	if status != 0 {
		w.WriteHeader(status)
	}
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status <= 199) {
		return nil
	}
	if buf.Len() > 0 {
		_, err := io.Copy(w, buf)
		return err
	}
	return nil
}

func (w *responseWriter) Header() http.Header {
	if w.committed {
		return w.ResponseWriter.Header()
	}
	return w.header
}

func (w *responseWriter) WriteHeader(status int) {
	if w.committed {
		return
	}
	if status >= 100 && status <= 199 && status != http.StatusSwitchingProtocols {
		hints := make(http.Header)
		for field, values := range w.header {
			if slices.Contains(representationHeaders, http.CanonicalHeaderKey(field)) {
				continue
			}
			orig := w.intercepted[field]
			if slices.Equal(values, orig) {
				continue
			}
			if len(orig) > 0 && len(values) > len(orig) && slices.Equal(values[:len(orig)], orig) {
				values = values[len(orig):]
			}
			hints[field] = values
		}
		replaceHeaders(w.ResponseWriter.Header(), hints)
		w.ResponseWriter.WriteHeader(status)
		replaceHeaders(w.ResponseWriter.Header(), w.inherited)
		return
	}
	if w.passthrough {
		if status == http.StatusNoContent {
			w.header.Del("Content-Length")
		}
		// Separate trailers after deferred header operations have run, before
		// the initial header block is committed. Restore them after the body.
		w.trailers = detachTrailers(w.header)
	} else {
		w.removeOriginalHeaders()
		// Handlers like file_server don't replace an existing Content-Type,
		// so removing it here would make net/http sniff the body.
		if !slices.Equal(w.header["Content-Type"], w.intercepted["Content-Type"]) {
			w.removeInheritedHeader("Content-Type")
		}
	}
	replaceHeaders(w.ResponseWriter.Header(), w.header)
	w.committed = true
	w.ResponseWriter.WriteHeader(status)
}

// removeOriginalHeaders removes the headers that describe the
// original body, except Content-Type, and its trailers.
func (w *responseWriter) removeOriginalHeaders() {
	for _, field := range representationHeaders {
		if field != "Content-Type" {
			w.removeInheritedHeader(field)
		}
	}
	w.removeInheritedHeader("Trailer")
	for _, declaration := range w.intercepted.Values("Trailer") {
		for field := range strings.SplitSeq(declaration, ",") {
			w.removeInheritedHeader(http.CanonicalHeaderKey(strings.TrimSpace(field)))
		}
	}
	for field := range w.intercepted {
		if strings.HasPrefix(field, http.TrailerPrefix) {
			w.removeInheritedHeader(field)
		}
	}
}

// removeInheritedHeader removes the values of field that came with the original
// response, unless the route set them. A handler that sets a field, even to the
// same value, assigns a new slice.
func (w *responseWriter) removeInheritedHeader(field string) {
	cur, orig := w.header[field], w.intercepted[field]
	if slices.Equal(orig, w.before[field]) {
		return
	}
	if slices.Equal(cur, orig) {
		if len(cur) == 0 || &cur[0] == &w.inherited[field][0] {
			delete(w.header, field)
		}
	} else if len(orig) > 0 && len(cur) > len(orig) && slices.Equal(cur[:len(orig)], orig) {
		w.header[field] = slices.Clone(cur[len(orig):])
	}
}

func detachTrailers(h http.Header) http.Header {
	trailers := make(http.Header)
	for _, declaration := range h.Values("Trailer") {
		for field := range strings.SplitSeq(declaration, ",") {
			field = http.CanonicalHeaderKey(strings.TrimSpace(field))
			if values, ok := h[field]; ok && field != "Trailer" {
				trailers[field] = values
				delete(h, field)
			}
		}
	}
	for field, values := range h {
		if name, ok := strings.CutPrefix(field, http.TrailerPrefix); ok {
			trailers[field] = values
			delete(h, field)
			// Declare unannounced trailers before WriteHeader so HTTP/1.1
			// uses chunked framing instead of auto-computing Content-Length.
			h.Add("Trailer", name)
		}
	}
	if len(trailers) > 0 {
		h.Del("Content-Length")
	}
	return trailers
}

func (w *responseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.ResponseWriter.Write(p)
}

func (w *responseWriter) ReadFrom(r io.Reader) (int64, error) {
	w.WriteHeader(http.StatusOK)
	return w.ResponseWriterWrapper.ReadFrom(r)
}

func (w *responseWriter) Flush() { _ = w.FlushError() }

func (w *responseWriter) FlushError() error {
	w.WriteHeader(http.StatusOK)
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.committed = true
	}
	return conn, brw, err
}

// replaceHeaders keeps the slices, so that if the route of another
// intercept handler runs this one, it can tell which headers changed.
func replaceHeaders(dst, src http.Header) {
	clear(dst)
	maps.Copy(dst, src)
}

var representationHeaders = []string{
	"Content-Length", "Content-Type", "Content-Encoding", "Content-Range",
	"Content-Language", "Content-Location", "Accept-Ranges", "Etag",
	"Last-Modified", "Digest", "Content-Digest", "Repr-Digest", "Content-Md5",
}
