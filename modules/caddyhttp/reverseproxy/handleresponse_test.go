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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// TestHandleResponseInvalidStatusCodeClosesBody verifies that when a
// handle_response status code does not evaluate to an integer, the
// upstream response body is closed instead of being leaked.
func TestHandleResponseInvalidStatusCodeClosesBody(t *testing.T) {
	body := &closeTrackingBody{Buffer: bytes.NewBufferString("from-upstream")}

	h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "unused.invalid:80"})
	h.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       body,
			Request:    req,
		}, nil
	})
	h.HandleResponse = []caddyhttp.ResponseHandler{{
		StatusCode: caddyhttp.WeakString("not-a-number"),
	}}

	req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		return nil
	}))
	if err == nil {
		t.Fatal("expected an error for a non-integer status code, got nil")
	}
	if !body.closed {
		t.Error("upstream response body was not closed")
	}
}

// middlewareFunc is a handler for handle_response routes.
type middlewareFunc func(http.ResponseWriter, *http.Request, caddyhttp.Handler) error

func (f middlewareFunc) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	return f(w, r, next)
}

// TestLogShowsRequestAsSent checks that log entries written after the
// handle_response routes still have the request as it was sent to the
// upstream, since the request is only encoded once something is logged.
// So nothing may change it after the round trip.
func TestLogShowsRequestAsSent(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for _, level := range []zapcore.Level{zapcore.DebugLevel, zapcore.InfoLevel} {
		var logs bytes.Buffer
		var sent, sentCopy *http.Request
		h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "unused.invalid:80"})
		h.logger = zap.New(zapcore.NewCore(
			zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&logs), level))
		h.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			sent, sentCopy = req, req.Clone(req.Context())
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(failingReader{errors.New("backend failed")}),
				Request:    req,
			}, nil
		})
		route := caddyhttp.Route{
			Handlers: []caddyhttp.MiddlewareHandler{middlewareFunc(func(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
				r.Method, r.Host, r.RequestURI = "CHANGED", "changed", "/changed"
				r.URL.Path = "/changed"
				r.Header.Set("X-Test", "changed")
				return next.ServeHTTP(w, r)
			})},
			HandlersRaw: []json.RawMessage{json.RawMessage(`{"handler":"copy_response"}`)},
		}
		if err := route.ProvisionHandlers(ctx, nil); err != nil {
			t.Fatal(err)
		}
		h.HandleResponse = []caddyhttp.ResponseHandler{{Routes: caddyhttp.RouteList{route}}}

		req := httptest.NewRequest(http.MethodGet, "http://example.com/sent", nil)
		req.Header.Set("X-Test", "sent")
		func() {
			defer func() { _ = recover() }() // an incomplete response is aborted with a panic
			_ = h.ServeHTTP(httptest.NewRecorder(), prepareTestRequest(req), nil)
		}()

		out := logs.String()
		if !strings.Contains(out, "aborting with incomplete response") {
			t.Fatalf("%s: expected a warning, got: %s", level, out)
		}
		if !strings.Contains(out, `"X-Test":["sent"]`) || strings.Contains(strings.ToLower(out), "changed") {
			t.Errorf("%s: expected the request as it was sent, got: %s", level, out)
		}
		if !reflect.DeepEqual(sent, sentCopy) {
			t.Errorf("%s: the request was changed after the round trip: %+v, want %+v", level, sent, sentCopy)
		}
	}
}
