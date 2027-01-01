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
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
	"github.com/caddyserver/caddy/v2/modules/internal/handleresponse"
)

type routeFunc func(http.ResponseWriter, *http.Request) error

func (f routeFunc) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	return f(w, r)
}

type bufferingHandler struct{}

func (bufferingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rec := caddyhttp.NewResponseRecorder(w, new(bytes.Buffer), func(int, http.Header) bool { return true })
	if err := next.ServeHTTP(rec, r); err != nil {
		return err
	}
	return rec.WriteResponse()
}

// testWriter records informational responses separately from the final response,
// and implements optional writer capabilities without opening a listener.
type testWriter struct {
	*httptest.ResponseRecorder
	statuses      []int
	informational []http.Header
	conn          net.Conn
	hijacked      bool
	flushes       int
	reads         int
	pushed        string
	deadline      time.Time
}

func (w *testWriter) WriteHeader(status int) {
	w.statuses = append(w.statuses, status)
	if status >= 100 && status < 200 && status != 101 {
		w.informational = append(w.informational, w.Header().Clone())
		return
	}
	w.ResponseRecorder.WriteHeader(status)
}

func (w *testWriter) FlushError() error {
	w.flushes++
	w.ResponseRecorder.Flush()
	return nil
}

func (w *testWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func (w *testWriter) ReadFrom(r io.Reader) (int64, error) {
	w.reads++
	return io.Copy(w.ResponseRecorder, r)
}

func (w *testWriter) Push(target string, _ *http.PushOptions) error {
	w.pushed = target
	return nil
}

func (w *testWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestInterceptResponseOwnership(t *testing.T) {
	const originalBody = "Hello, World!"
	const replacementBody = "Hello, Caddy2!"
	failure := errors.New("route failed")
	preHeaders := http.Header{"X-Policy": {"original policy"}, "Content-Type": {"pre-intercept"}}
	original := http.Header{
		"X-Policy": {"original policy"}, "X-Original": {"old"},
		"Content-Length": {"13"}, "Content-Type": {"application/example"},
		"Content-Encoding": {"gzip"}, "Content-Range": {"bytes 0-12/13"},
		"Content-Language": {"en"}, "Content-Location": {"/old"}, "Accept-Ranges": {"bytes"},
		"Etag": {`"old"`}, "Last-Modified": {"Mon, 01 Jan 2024 00:00:00 GMT"},
		"Digest": {"old"}, "Content-Digest": {"old"}, "Repr-Digest": {"old"}, "Content-Md5": {"old"},
	}
	replacement := http.Header{"X-Policy": {"original policy"}, "X-Original": {"old"}, "Content-Type": {"application/example"}}
	withHeaders := func(base http.Header, edits func(http.Header)) http.Header {
		h := base.Clone()
		edits(h)
		return h
	}
	editHeaders := func(h http.Header) {
		h.Add("X-Policy", "added")
		h.Set("X-New", "new")
		h.Del("X-Original")
		h.Set("Content-Type", "text/custom")
	}
	writeBody := func(w http.ResponseWriter, _ *http.Request) error {
		_, err := io.WriteString(w, replacementBody)
		return err
	}
	statusOnly := func(status int) routeFunc {
		return func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(status)
			return nil
		}
	}
	hints := func(w http.ResponseWriter) {
		length := w.Header()["Content-Length"]
		w.Header().Set("Link", "</first>")
		w.Header().Set("Content-Length", "99")
		w.Header().Set("Content-Type", "text/hint")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Link", "</second>")
		w.Header().Set("X-Policy", "hint policy")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header()["Content-Length"] = length
		w.Header().Set("Content-Type", "application/example")
		w.Header().Set("X-Policy", "original policy")
	}
	copyStatus := func(status caddyhttp.WeakString) routeFunc {
		return func(w http.ResponseWriter, r *http.Request) error {
			return (handleresponse.CopyResponseHandler{StatusCode: status}).ServeHTTP(w, r, nil)
		}
	}
	trailers := withHeaders(original, func(h http.Header) {
		h.Del("Content-Length")
		h.Set("Trailer", "X-Old-Trailer, X-Other-Trailer")
	})
	trailerValues := http.Header{"X-Old-Trailer": {"old"}, "X-Other-Trailer": {"other"}, http.TrailerPrefix + "X-Late": {"late"}}
	wantTrailers := http.Header{"X-Old-Trailer": {"old"}, "X-Other-Trailer": {"other"}, "X-Late": {"late"}}
	wantInitialTrailers := withHeaders(trailers, func(h http.Header) { h.Add("Trailer", "X-Late") })
	allTrailers := withHeaders(wantInitialTrailers, func(h http.Header) {
		for field, values := range trailerValues {
			h[field] = values
		}
	})
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	copyHeaders := &handleresponse.CopyResponseHeadersHandler{Include: []string{"etag", "Content-Length"}}
	if err := copyHeaders.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	deferredHeaders := &headers.Handler{Response: &headers.RespHeaderOps{
		Deferred: true,
		HeaderOps: &headers.HeaderOps{
			Delete: []string{"X-Original"},
			Set:    http.Header{"X-Added": {"yes"}},
		},
	}}
	if err := deferredHeaders.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	noContentHeaders := withHeaders(original, func(h http.Header) { h.Del("Content-Length") })

	for _, tc := range []struct {
		name         string
		method       string
		status       int
		body         string
		upstream     http.Header
		lateHeaders  http.Header
		handlers     []caddyhttp.MiddlewareHandler
		route        routeFunc
		wantStatuses []int
		wantBody     string
		wantHeaders  http.Header
		wantInitial  http.Header
		wantTrailers http.Header
		wantErr      error
		checkWriter  func(*testing.T, *testWriter)
	}{
		{name: "HEAD", method: http.MethodHead, status: 200, wantStatuses: []int{200}, wantHeaders: original},
		{name: "204", status: 204, wantStatuses: []int{204}, wantHeaders: noContentHeaders},
		{name: "304", status: 304, wantStatuses: []int{304}, wantHeaders: original},
		{name: "header only", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			editHeaders(w.Header())
			return nil
		}, wantStatuses: []int{200}, wantBody: originalBody, wantHeaders: withHeaders(original, editHeaders)},
		{name: "deferred header only", body: originalBody, handlers: []caddyhttp.MiddlewareHandler{deferredHeaders},
			wantStatuses: []int{200}, wantBody: originalBody, wantHeaders: withHeaders(original, func(h http.Header) {
				h.Del("X-Original")
				h.Set("X-Added", "yes")
			})},
		{name: "status only 204", body: originalBody, route: statusOnly(204), wantStatuses: []int{204}, wantHeaders: replacement},
		{name: "status only 304", body: originalBody, route: statusOnly(304), wantStatuses: []int{304}, wantHeaders: replacement},
		{name: "status only 200", body: originalBody, route: statusOnly(200), wantStatuses: []int{200}, wantHeaders: replacement},
		{name: "replacement body", body: originalBody, route: func(w http.ResponseWriter, r *http.Request) error {
			editHeaders(w.Header())
			w.Header().Set("ETag", `"old"`) // same value, but set by the route
			w.Header().Set("Content-Encoding", "gzip")
			return writeBody(w, r)
		}, wantStatuses: []int{200}, wantBody: replacementBody, wantHeaders: withHeaders(replacement, func(h http.Header) {
			editHeaders(h)
			h.Set("ETag", `"old"`)
			h.Set("Content-Encoding", "gzip")
		})},
		{name: "replacement sets the same length", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			w.Header().Set("Content-Length", "13")
			_, err := io.WriteString(w, "Hello, Caddy!")
			return err
		}, wantStatuses: []int{200}, wantBody: "Hello, Caddy!", wantHeaders: withHeaders(replacement, func(h http.Header) { h.Set("Content-Length", "13") })},
		{name: "second proxy appends representation headers", body: originalBody, route: func(w http.ResponseWriter, r *http.Request) error {
			// Model reverse_proxy's append of the second upstream response headers.
			w.Header().Add("Content-Length", "14")
			w.Header().Add("Content-Type", "application/replacement")
			return writeBody(w, r)
		}, wantStatuses: []int{200}, wantBody: replacementBody, wantHeaders: withHeaders(replacement, func(h http.Header) {
			h.Set("Content-Length", "14")
			h.Set("Content-Type", "application/replacement")
		})},
		{name: "no sniff", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			w.Header()["Content-Type"] = nil
			w.WriteHeader(204)
			return nil
		}, wantStatuses: []int{204}, wantHeaders: withHeaders(replacement, func(h http.Header) { h["Content-Type"] = nil })},
		{name: "inherited no sniff", body: originalBody, upstream: withHeaders(original, func(h http.Header) { h["Content-Type"] = nil }), route: statusOnly(204),
			wantStatuses: []int{204}, wantHeaders: withHeaders(replacement, func(h http.Header) { h["Content-Type"] = nil })},
		{name: "copy headers", body: originalBody, route: func(w http.ResponseWriter, r *http.Request) error {
			return copyHeaders.ServeHTTP(w, r, caddyhttp.HandlerFunc(writeBody))
		}, wantStatuses: []int{200}, wantBody: replacementBody, wantHeaders: withHeaders(replacement, func(h http.Header) { h.Set("ETag", `"old"`) })},
		{name: "copy response", body: originalBody, status: 202, route: func(w http.ResponseWriter, r *http.Request) error {
			return (handleresponse.CopyResponseHandler{}).ServeHTTP(w, r, nil)
		}, wantStatuses: []int{202}, wantBody: originalBody, wantHeaders: original},
		{name: "copy response override", body: originalBody, route: func(w http.ResponseWriter, r *http.Request) error {
			r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer).Set("override", "201")
			return (handleresponse.CopyResponseHandler{StatusCode: "{override}"}).ServeHTTP(w, r, nil)
		}, wantStatuses: []int{201}, wantBody: originalBody, wantHeaders: original},
		{name: "copy response 204", body: originalBody, route: copyStatus("204"), wantStatuses: []int{204}, wantHeaders: noContentHeaders},
		{name: "copy response 304", body: originalBody, route: copyStatus("304"), wantStatuses: []int{304}, wantHeaders: original},
		{name: "hints then fallback", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			hints(w)
			return nil
		}, wantStatuses: []int{103, 103, 200}, wantBody: originalBody, wantHeaders: original},
		{name: "hints then replacement", body: originalBody, route: func(w http.ResponseWriter, r *http.Request) error {
			hints(w)
			return writeBody(w, r)
		}, wantStatuses: []int{103, 103, 200}, wantBody: replacementBody, wantHeaders: replacement},
		{name: "upgrade", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			w.Header().Set("Upgrade", "websocket")
			w.WriteHeader(101)
			_, _, err := http.NewResponseController(w).Hijack()
			return err
		}, wantStatuses: []int{101}, wantHeaders: withHeaders(replacement, func(h http.Header) { h.Set("Upgrade", "websocket") }), checkWriter: func(t *testing.T, w *testWriter) {
			if !w.hijacked {
				t.Fatal("not hijacked")
			}
		}},
		{name: "hijack before commitment", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			w.Header().Set("X-New", "uncommitted")
			_, _, err := w.(http.Hijacker).Hijack()
			return err
		}, wantHeaders: original, checkWriter: func(t *testing.T, w *testWriter) {
			if !w.hijacked {
				t.Fatal("not hijacked")
			}
		}},
		{name: "flush", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			w.(http.Flusher).Flush()
			return nil
		}, wantStatuses: []int{200}, wantHeaders: replacement, checkWriter: func(t *testing.T, w *testWriter) {
			if w.flushes != 1 {
				t.Fatalf("flushes = %d", w.flushes)
			}
		}},
		{name: "flush error interface", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			return http.NewResponseController(w).Flush()
		}, wantStatuses: []int{200}, wantHeaders: replacement, checkWriter: func(t *testing.T, w *testWriter) {
			if w.flushes != 1 {
				t.Fatalf("flushes = %d", w.flushes)
			}
		}},
		{name: "read from", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			_, err := w.(io.ReaderFrom).ReadFrom(strings.NewReader(replacementBody))
			return err
		}, wantStatuses: []int{200}, wantBody: replacementBody, wantHeaders: replacement, checkWriter: func(t *testing.T, w *testWriter) {
			if w.reads != 1 {
				t.Fatalf("reads = %d", w.reads)
			}
		}},
		{name: "push and unwrap", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			if _, ok := w.(interface{ Unwrap() http.ResponseWriter }).Unwrap().(*testWriter); !ok {
				return errors.New("unexpected unwrapped writer")
			}
			if err := http.NewResponseController(w).SetWriteDeadline(time.Unix(42, 0)); err != nil {
				return err
			}
			return w.(http.Pusher).Push("/asset", nil)
		}, wantStatuses: []int{200}, wantBody: originalBody, wantHeaders: original, checkWriter: func(t *testing.T, w *testWriter) {
			if w.pushed != "/asset" || !w.deadline.Equal(time.Unix(42, 0)) {
				t.Fatal("optional methods not forwarded")
			}
		}},
		{name: "trailers fallback", body: originalBody, upstream: trailers, lateHeaders: trailerValues,
			wantStatuses: []int{200}, wantBody: originalBody, wantHeaders: allTrailers, wantInitial: wantInitialTrailers, wantTrailers: wantTrailers},
		{name: "trailers buffered fallback", body: originalBody, upstream: trailers, lateHeaders: trailerValues,
			handlers:     []caddyhttp.MiddlewareHandler{bufferingHandler{}},
			wantStatuses: []int{200}, wantBody: originalBody, wantHeaders: allTrailers, wantInitial: wantInitialTrailers, wantTrailers: wantTrailers},
		{name: "trailers copy response", body: originalBody, upstream: trailers, lateHeaders: trailerValues, route: copyStatus("200"),
			wantStatuses: []int{200}, wantBody: originalBody, wantHeaders: allTrailers, wantInitial: wantInitialTrailers, wantTrailers: wantTrailers},
		{name: "trailers replacement", body: originalBody, upstream: trailers, lateHeaders: trailerValues,
			route: statusOnly(200), wantStatuses: []int{200}, wantHeaders: replacement},
		{name: "trailers copy headers then replacement", body: originalBody, upstream: trailers, lateHeaders: trailerValues,
			route: func(w http.ResponseWriter, r *http.Request) error {
				return handleresponse.CopyResponseHeadersHandler{}.ServeHTTP(w, r, caddyhttp.HandlerFunc(statusOnly(200)))
			}, wantStatuses: []int{200}, wantHeaders: withHeaders(trailers, func(h http.Header) { h.Del("Trailer") })},
		{name: "own trailers", body: originalBody, upstream: trailers, lateHeaders: trailerValues,
			route: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Trailer", "X-New-Trailer")
				w.WriteHeader(200)
				w.Header().Set("X-New-Trailer", "new")
				w.Header().Set(http.TrailerPrefix+"X-Own-Late", "own late")
				return nil
			}, wantStatuses: []int{200}, wantHeaders: withHeaders(replacement, func(h http.Header) {
				h.Set("Trailer", "X-New-Trailer")
				h.Set("X-New-Trailer", "new")
				h.Set(http.TrailerPrefix+"X-Own-Late", "own late")
			}), wantTrailers: http.Header{"X-New-Trailer": {"new"}, "X-Own-Late": {"own late"}}},
		{name: "error before commitment", body: originalBody, handlers: []caddyhttp.MiddlewareHandler{deferredHeaders}, route: func(w http.ResponseWriter, _ *http.Request) error {
			editHeaders(w.Header())
			return failure
		}, wantHeaders: withHeaders(replacement, editHeaders), wantErr: failure},
		{name: "error after hints", body: originalBody, route: func(w http.ResponseWriter, _ *http.Request) error {
			hints(w)
			return failure
		}, wantStatuses: []int{103, 103}, wantHeaders: replacement, wantErr: failure},
		{name: "error after commitment", body: originalBody, route: func(w http.ResponseWriter, r *http.Request) error {
			if err := writeBody(w, r); err != nil {
				return err
			}
			return failure
		}, wantStatuses: []int{200}, wantBody: replacementBody, wantHeaders: replacement, wantErr: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &testWriter{ResponseRecorder: httptest.NewRecorder()}
			conn, peer := net.Pipe()
			w.conn = conn
			defer conn.Close()
			defer peer.Close()
			for field, values := range preHeaders.Clone() {
				w.Header()[field] = values
			}
			route := caddyhttp.Route{Handlers: tc.handlers}
			if tc.route != nil {
				route.Handlers = append(route.Handlers, tc.route)
			}
			if err := route.ProvisionHandlers(ctx, nil); err != nil {
				t.Fatal(err)
			}
			h := Intercept{logger: zap.NewNop(), HandleResponse: []caddyhttp.ResponseHandler{{Routes: caddyhttp.RouteList{route}}}}
			r := caddyhttp.PrepareRequest(httptest.NewRequest(tc.method, "/", nil), caddy.NewReplacer(), w, &caddyhttp.Server{})
			err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				upstream := tc.upstream
				if upstream == nil {
					upstream = original
				}
				for field, values := range upstream.Clone() {
					w.Header()[field] = values
				}
				status := tc.status
				if status == 0 {
					status = 200
				}
				w.WriteHeader(status)
				if tc.body != "" {
					if _, err := io.WriteString(w, tc.body); err != nil {
						return err
					}
				}
				for field, values := range tc.lateHeaders.Clone() {
					w.Header()[field] = values
				}
				return nil
			}))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(w.statuses, tc.wantStatuses) {
				t.Errorf("statuses = %v, want %v", w.statuses, tc.wantStatuses)
			}
			if got := w.Body.String(); got != tc.wantBody {
				t.Errorf("body = %q, want %q", got, tc.wantBody)
			}
			if got := w.Header(); !reflect.DeepEqual(got, tc.wantHeaders) {
				t.Errorf("headers = %v, want %v", got, tc.wantHeaders)
			}
			if len(w.informational) != 0 {
				wantHints := []http.Header{
					{"Link": {"</first>"}},
					{"Link": {"</second>"}, "X-Policy": {"hint policy"}},
				}
				if !reflect.DeepEqual(w.informational, wantHints) {
					t.Errorf("hints = %v, want %v", w.informational, wantHints)
				}
			}
			if tc.wantInitial != nil {
				if got := w.Result().Header; !reflect.DeepEqual(got, tc.wantInitial) {
					t.Errorf("initial headers = %v, want %v", got, tc.wantInitial)
				}
			}
			if tc.wantTrailers != nil {
				if got := w.Result().Trailer; !reflect.DeepEqual(got, tc.wantTrailers) {
					t.Errorf("trailers = %v, want %v", got, tc.wantTrailers)
				}
			}
			if tc.checkWriter != nil {
				tc.checkWriter(t, w)
			}
		})
	}
}

func TestInterceptEarlyHintsStripsInheritedLinkPrefix(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	route := caddyhttp.Route{Handlers: []caddyhttp.MiddlewareHandler{routeFunc(func(w http.ResponseWriter, _ *http.Request) error {
		// Mimics a downstream reverse_proxy using Header.Add for 103 hints when
		// the intercepted response already carried a Link header.
		w.Header().Add("Link", "</new.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Link", "</final.css>; rel=preload")
		_, err := io.WriteString(w, "replaced")
		return err
	})}}
	if err := route.ProvisionHandlers(ctx, nil); err != nil {
		t.Fatal(err)
	}
	h := Intercept{logger: zap.NewNop(), HandleResponse: []caddyhttp.ResponseHandler{{Routes: caddyhttp.RouteList{route}}}}
	w := &testWriter{ResponseRecorder: httptest.NewRecorder()}
	r := caddyhttp.PrepareRequest(httptest.NewRequest(http.MethodGet, "/", nil), caddy.NewReplacer(), w, &caddyhttp.Server{})
	err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Link", "</old.css>; rel=preload")
		w.WriteHeader(http.StatusOK)
		_, err := io.WriteString(w, "original")
		return err
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantHints := []http.Header{{"Link": {"</new.css>; rel=preload"}}}
	if !reflect.DeepEqual(w.informational, wantHints) {
		t.Fatalf("hints = %v, want %v", w.informational, wantHints)
	}
	if got := w.Body.String(); got != "replaced" {
		t.Fatalf("body = %q, want replaced", got)
	}
}

func TestInterceptHTTP1ShortTrailerPrefixFallback(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for _, tc := range []struct {
		name  string
		route caddyhttp.MiddlewareHandler
	}{
		{name: "header-only fallback"},
		{name: "copy_response", route: handleresponse.CopyResponseHandler{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var route caddyhttp.Route
			if tc.route != nil {
				route.Handlers = []caddyhttp.MiddlewareHandler{tc.route}
			}
			if err := route.ProvisionHandlers(ctx, nil); err != nil {
				t.Fatal(err)
			}
			h := Intercept{logger: zap.NewNop(), HandleResponse: []caddyhttp.ResponseHandler{{Routes: caddyhttp.RouteList{route}}}}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req := caddyhttp.PrepareRequest(r, caddy.NewReplacer(), w, &caddyhttp.Server{})
				if err := h.ServeHTTP(w, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
					w.WriteHeader(http.StatusOK)
					if _, err := io.WriteString(w, "short"); err != nil {
						return err
					}
					w.Header().Set(http.TrailerPrefix+"X-Late", "late-val")
					return nil
				})); err != nil {
					t.Errorf("ServeHTTP: %v", err)
				}
			}))
			defer srv.Close()

			resp, err := srv.Client().Get(srv.URL)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if string(body) != "short" {
				t.Fatalf("body = %q, want short", body)
			}
			if got := resp.Header.Get("X-Late"); got != "" {
				t.Fatalf("initial header X-Late = %q, want empty", got)
			}
			if got := resp.Trailer.Get("X-Late"); got != "late-val" {
				t.Fatalf("trailer X-Late = %q, want late-val (trailer map: %v)", got, resp.Trailer)
			}
		})
	}
}
