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

package reverseproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// cannedTransport answers without a network, so that
// only the work of the proxy handler is measured.
type cannedTransport struct{ header http.Header }

func (t cannedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        t.header.Clone(),
		Body:          io.NopCloser(strings.NewReader("hello")),
		ContentLength: 5,
		Request:       req,
	}, nil
}

type discardResponseWriter struct{ header http.Header }

func (w discardResponseWriter) Header() http.Header         { return w.header }
func (w discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w discardResponseWriter) WriteHeader(int)             {}

// BenchmarkServeHTTP proxies a request with info level JSON logging, like the default.
func BenchmarkServeHTTP(b *testing.B) {
	h := minimalHandler(0, &Upstream{Dial: "10.0.0.1:8080"}, &Upstream{Dial: "10.0.0.2:8080"})
	h.logger = zap.New(zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(io.Discard), zapcore.InfoLevel))
	h.Transport = cannedTransport{http.Header{
		"Cache-Control":          {"private, max-age=0"},
		"Content-Length":         {"5"},
		"Content-Type":           {"text/html; charset=utf-8"},
		"Date":                   {"Mon, 02 Jan 2006 15:04:05 GMT"},
		"Etag":                   {`"33a64df551425fcc55e4d42a148795d9"`},
		"Server":                 {"nginx"},
		"Set-Cookie":             {"a=b; Path=/", "c=d; Path=/"},
		"Vary":                   {"Accept-Encoding"},
		"X-Content-Type-Options": {"nosniff"},
	}}
	for _, u := range h.Upstreams {
		h.provisionUpstream(u, false)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/some/path?query=1", nil)
	req.RemoteAddr = "192.0.2.1:54321"
	req.Header = http.Header{
		"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"Accept-Encoding": {"gzip, deflate, br, zstd"},
		"Accept-Language": {"en-US,en;q=0.5"},
		"Cookie":          {"session=0123456789abcdef; theme=dark"},
		"Referer":         {"https://example.com/"},
		"Sec-Fetch-Dest":  {"document"},
		"Sec-Fetch-Mode":  {"navigate"},
		"Sec-Fetch-Site":  {"same-origin"},
		"User-Agent":      {"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
	}

	b.ReportAllocs()
	for b.Loop() {
		w := discardResponseWriter{make(http.Header)}
		if err := h.ServeHTTP(w, prepareTestRequest(req), nil); err != nil {
			b.Fatal(err)
		}
	}
}
