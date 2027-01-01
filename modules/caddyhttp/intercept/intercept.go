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
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(Intercept{})
	httpcaddyfile.RegisterHandlerDirective("intercept", parseCaddyfile)
}

// Intercept is a middleware that intercepts then replaces or modifies the original response.
// It can, for instance, be used to implement X-Sendfile/X-Accel-Redirect-like features
// when using modules like FrankenPHP or Caddy Snake.
//
// EXPERIMENTAL: Subject to change or removal.
type Intercept struct {
	// List of handlers and their associated matchers to evaluate
	// after successful response generation.
	// The first handler that matches the original response will
	// be invoked. If the route writes no response, the original status
	// and body are forwarded with the modified headers. Otherwise, the
	// route owns the response, and representation headers (such as ETag and
	// Content-Encoding) that it did not set are discarded, except
	// Content-Type. Use copy_response_headers to retain those headers, or
	// copy_response to forward the original body.
	//
	// Three new placeholders are available in this handler chain:
	// - `{http.intercept.status_code}` The status code from the response
	// - `{http.intercept.header.*}` The headers from the response
	HandleResponse []caddyhttp.ResponseHandler `json:"handle_response,omitempty"`

	// Holds the named response matchers from the Caddyfile while adapting
	responseMatchers map[string]caddyhttp.ResponseMatcher

	// Holds the handle_response Caddyfile tokens while adapting
	handleResponseSegments []*caddyfile.Dispenser

	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
//
// EXPERIMENTAL: Subject to change or removal.
func (Intercept) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.intercept",
		New: func() caddy.Module { return new(Intercept) },
	}
}

// Provision ensures that i is set up properly before use.
//
// EXPERIMENTAL: Subject to change or removal.
func (irh *Intercept) Provision(ctx caddy.Context) error {
	// set up any response routes
	for i, rh := range irh.HandleResponse {
		err := rh.Provision(ctx)
		if err != nil {
			return fmt.Errorf("provisioning response handler %d: %w", i, err)
		}
	}

	irh.logger = ctx.Logger()

	return nil
}

var bufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// EXPERIMENTAL: Subject to change or removal.
type interceptedResponseHandler struct {
	caddyhttp.ResponseRecorder
	replacer     *caddy.Replacer
	handler      caddyhttp.ResponseHandler
	handlerIndex int
	statusCode   int
}

// EXPERIMENTAL: Subject to change or removal.
func (irh interceptedResponseHandler) Unwrap() http.ResponseWriter {
	return irh.ResponseRecorder
}

// EXPERIMENTAL: Subject to change or removal.
func (ir Intercept) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer bufPool.Put(buf)

	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	rec := interceptedResponseHandler{replacer: repl}
	rec.ResponseRecorder = caddyhttp.NewResponseRecorder(w, buf, func(status int, header http.Header) bool {
		// see if any response handler is configured for this original response
		for i, rh := range ir.HandleResponse {
			if rh.Match != nil && !rh.Match.Match(status, header) {
				continue
			}
			rec.handler = rh
			rec.handlerIndex = i

			// if configured to only change the status code,
			// buffer the response so we can substitute the status
			if statusCodeStr := rh.StatusCode.String(); statusCodeStr != "" {
				sc, err := strconv.Atoi(repl.ReplaceAll(statusCodeStr, ""))
				if err != nil {
					rec.statusCode = http.StatusInternalServerError
				} else {
					rec.statusCode = sc
				}

				return true
			}

			return rec.statusCode == 0
		}

		return false
	})

	preInterceptHeaders := w.Header().Clone()
	if err := next.ServeHTTP(rec, r); err != nil {
		return err
	}
	if !rec.Buffered() {
		return nil
	}

	// set up the replacer so that parts of the original response can be
	// used for routing decisions
	for field, value := range rec.Header() {
		repl.Set("http.intercept.header."+field, strings.Join(value, ","))
	}
	repl.Set("http.intercept.status_code", rec.Status())

	if c := ir.logger.Check(zapcore.DebugLevel, "handling response"); c != nil {
		c.Write(zap.Int("handler", rec.handlerIndex))
	}

	// replace_status only: no routes to execute, just substitute status and write body
	if rec.handler.Routes == nil {
		if rec.statusCode == 0 {
			w.WriteHeader(rec.Status())
		} else {
			w.WriteHeader(rec.statusCode)
		}

		if buf.Len() > 0 {
			_, err := io.Copy(w, buf)

			return err
		}

		return nil
	}

	interceptedHeaders := w.Header().Clone()
	routeHeaders := interceptedHeaders.Clone()
	writer := &responseWriter{
		ResponseWriterWrapper: &caddyhttp.ResponseWriterWrapper{ResponseWriter: w},
		header:                routeHeaders,
		intercepted:           interceptedHeaders,
		inherited:             maps.Clone(routeHeaders),
	}
	// A route's response middleware may buffer until its next handler returns.
	// Restore trailers after the entire route has finished writing the body.
	defer func() {
		if len(writer.trailers) > 0 {
			maps.Copy(w.Header(), writer.trailers)
		}
	}()
	copyContext := &caddyhttp.ResponseCopyContext{
		Header:           interceptedHeaders,
		StatusCode:       rec.Status(),
		HeadersInherited: true,
		CopyResponse: func(rw http.ResponseWriter, _ *http.Request, status int) error {
			return writer.writeResponse(rw, status, buf)
		},
	}
	fallback := caddyhttp.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) error {
		if writer.committed {
			return nil
		}
		return writer.writeResponse(rw, rec.Status(), buf)
	})
	r = r.WithContext(context.WithValue(r.Context(), caddyhttp.ResponseCopyCtxKey, copyContext))
	if err := rec.handler.Routes.Compile(fallback).ServeHTTP(writer, r); err != nil {
		if !writer.committed {
			replaceHeaders(w.Header(), preInterceptHeaders)
		}
		return err
	}

	// A handler may return without producing output or calling next.
	return fallback.ServeHTTP(writer, r)
}

// responseWriter delays commitment until the response route produces output.
// After commitment, Header exposes the underlying map for response trailers.
type responseWriter struct {
	*caddyhttp.ResponseWriterWrapper
	header      http.Header
	intercepted http.Header
	inherited   http.Header // shares its slices with header, to detect reassignment
	committed   bool
	passthrough bool
	trailers    http.Header
}

func (w *responseWriter) writeResponse(rw http.ResponseWriter, status int, buf *bytes.Buffer) error {
	w.passthrough = true
	if status != 0 {
		rw.WriteHeader(status)
	}
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status <= 199) {
		return nil
	}
	if buf.Len() > 0 {
		_, err := io.Copy(rw, buf)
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
		replaceHeaders(w.ResponseWriter.Header(), w.intercepted)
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
		for _, field := range representationHeaders {
			// Handlers like file_server don't replace an existing Content-Type,
			// so removing it here would make net/http sniff the body.
			if field == "Content-Type" && slices.Equal(w.header[field], w.intercepted[field]) {
				continue
			}
			w.removeInheritedHeader(field)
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
	replaceHeaders(w.ResponseWriter.Header(), w.header)
	w.committed = true
	w.ResponseWriter.WriteHeader(status)
}

// removeInheritedHeader removes the values of field that the route did not set.
// A handler that sets a field, even to the same value, assigns a new slice.
func (w *responseWriter) removeInheritedHeader(field string) {
	cur, orig := w.header[field], w.intercepted[field]
	if slices.Equal(cur, orig) {
		// a stale length is never worth keeping, since net/http can compute it
		if field == "Content-Length" || len(cur) == 0 || &cur[0] == &w.inherited[field][0] {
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

func replaceHeaders(dst, src http.Header) {
	clear(dst)
	maps.Copy(dst, src.Clone())
}

var representationHeaders = []string{
	"Content-Length", "Content-Type", "Content-Encoding", "Content-Range",
	"Content-Language", "Content-Location", "Accept-Ranges", "Etag",
	"Last-Modified", "Digest", "Content-Digest", "Repr-Digest",
}

// UnmarshalCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	intercept [<matcher>] {
//	    # intercept original responses
//	    @name {
//	        status <code...>
//	        header <field> [<value>]
//	    }
//	    replace_status [<matcher>] <status_code>
//	    handle_response [<matcher>] {
//	        <directives...>
//	    }
//	}
//
// The FinalizeUnmarshalCaddyfile method should be called after this
// to finalize parsing of "handle_response" blocks, if possible.
//
// EXPERIMENTAL: Subject to change or removal.
func (i *Intercept) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	// collect the response matchers defined as subdirectives
	// prefixed with "@" for use with "handle_response" blocks
	i.responseMatchers = make(map[string]caddyhttp.ResponseMatcher)

	d.Next() // consume the directive name
	if d.NextArg() {
		return d.Errf("unexpected argument '%s'; options must be in a block", d.Val())
	}
	for d.NextBlock(0) {
		// if the subdirective has an "@" prefix then we
		// parse it as a response matcher for use with "handle_response"
		if strings.HasPrefix(d.Val(), matcherPrefix) {
			err := caddyhttp.ParseNamedResponseMatcher(d.NewFromNextSegment(), i.responseMatchers)
			if err != nil {
				return err
			}
			continue
		}

		switch d.Val() {
		case "handle_response":
			// delegate the parsing of handle_response to the caller,
			// since we need the httpcaddyfile.Helper to parse subroutes.
			// See h.FinalizeUnmarshalCaddyfile
			i.handleResponseSegments = append(i.handleResponseSegments, d.NewFromNextSegment())

		case "replace_status":
			args := d.RemainingArgs()
			if len(args) != 1 && len(args) != 2 {
				return d.Errf("must have one or two arguments: an optional response matcher, and a status code")
			}

			responseHandler := caddyhttp.ResponseHandler{}

			if len(args) == 2 {
				if !strings.HasPrefix(args[0], matcherPrefix) {
					return d.Errf("must use a named response matcher, starting with '@'")
				}
				foundMatcher, ok := i.responseMatchers[args[0]]
				if !ok {
					return d.Errf("no named response matcher defined with name '%s'", args[0][1:])
				}
				responseHandler.Match = &foundMatcher
				responseHandler.StatusCode = caddyhttp.WeakString(args[1])
			} else if len(args) == 1 {
				responseHandler.StatusCode = caddyhttp.WeakString(args[0])
			}

			// make sure there's no block, cause it doesn't make sense
			if nesting := d.Nesting(); d.NextBlock(nesting) {
				return d.Errf("cannot define routes for 'replace_status', use 'handle_response' instead.")
			}

			i.HandleResponse = append(
				i.HandleResponse,
				responseHandler,
			)

		default:
			return d.Errf("unrecognized subdirective %s", d.Val())
		}
	}

	return nil
}

// FinalizeUnmarshalCaddyfile finalizes the Caddyfile parsing which
// requires having an httpcaddyfile.Helper to function, to parse subroutes.
//
// EXPERIMENTAL: Subject to change or removal.
func (i *Intercept) FinalizeUnmarshalCaddyfile(helper httpcaddyfile.Helper) error {
	for _, d := range i.handleResponseSegments {
		// consume the "handle_response" token
		d.Next()
		args := d.RemainingArgs()

		if len(args) > 1 {
			return d.Errf("too many arguments for 'handle_response': only a single response matcher name is allowed, but got: %s", args)
		}

		var matcher *caddyhttp.ResponseMatcher
		if len(args) == 1 {
			// the first arg should always be a matcher.
			if !strings.HasPrefix(args[0], matcherPrefix) {
				return d.Errf("must use a named response matcher, starting with '@'")
			}

			foundMatcher, ok := i.responseMatchers[args[0]]
			if !ok {
				return d.Errf("no named response matcher defined with name '%s'", args[0][1:])
			}
			matcher = &foundMatcher
		}

		// parse the block as routes
		handler, err := httpcaddyfile.ParseSegmentAsSubroute(helper.WithDispenser(d.NewFromNextSegment()))
		if err != nil {
			return err
		}
		subroute, ok := handler.(*caddyhttp.Subroute)
		if !ok {
			return helper.Errf("segment was not parsed as a subroute")
		}
		i.HandleResponse = append(
			i.HandleResponse,
			caddyhttp.ResponseHandler{
				Match:  matcher,
				Routes: subroute.Routes,
			},
		)
	}

	// move the handle_response entries without a matcher to the end.
	// we can't use sort.SliceStable because it will reorder the rest of the
	// entries which may be undesirable because we don't have a good
	// heuristic to use for sorting.
	withoutMatchers := []caddyhttp.ResponseHandler{}
	withMatchers := []caddyhttp.ResponseHandler{}
	for _, hr := range i.HandleResponse {
		if hr.Match == nil {
			withoutMatchers = append(withoutMatchers, hr)
		} else {
			withMatchers = append(withMatchers, hr)
		}
	}
	i.HandleResponse = append(withMatchers, withoutMatchers...)

	// clean up the bits we only needed for adapting
	i.handleResponseSegments = nil
	i.responseMatchers = nil

	return nil
}

const matcherPrefix = "@"

func parseCaddyfile(helper httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var ir Intercept
	if err := ir.UnmarshalCaddyfile(helper.Dispenser); err != nil {
		return nil, err
	}

	if err := ir.FinalizeUnmarshalCaddyfile(helper); err != nil {
		return nil, err
	}

	return ir, nil
}

// Interface guards
var (
	_ caddy.Provisioner           = (*Intercept)(nil)
	_ caddyfile.Unmarshaler       = (*Intercept)(nil)
	_ caddyhttp.MiddlewareHandler = (*Intercept)(nil)
)
