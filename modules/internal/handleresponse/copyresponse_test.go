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

package handleresponse

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestCopyResponseHeadersStripsContentLength(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "shorter", body: "SHORT"},
		{name: "longer", body: "a replacement body longer than the upstream body"},
		{name: "bodyless"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, filter := range []struct {
				name    string
				include []string
				exclude []string
			}{
				{name: "default"},
				{name: "include", include: []string{"Content-Length", "X-Upstream"}},
				{name: "exclude", exclude: []string{"X-Other"}},
			} {
				t.Run(filter.name, func(t *testing.T) {
					h := &CopyResponseHeadersHandler{Include: filter.include, Exclude: filter.exclude}
					if err := h.Provision(ctx); err != nil {
						t.Fatal(err)
					}
					res := &http.Response{Header: make(http.Header), StatusCode: http.StatusOK}
					res.Header.Set("Content-Length", "13")
					res.Header.Set("X-Upstream", "kept")
					req := httptest.NewRequest(http.MethodGet, "/", nil)
					req = WithResponse(req, &Response{Header: res.Header.Clone})
					rec := httptest.NewRecorder()
					err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
						if got := w.Header().Get("Content-Length"); got != "" {
							t.Errorf("copied Content-Length = %q, want absent", got)
						}
						if got := w.Header().Get("X-Upstream"); got != "kept" {
							t.Errorf("X-Upstream = %q, want kept", got)
						}
						_, err := io.WriteString(w, tc.body)
						return err
					}))
					if err != nil {
						t.Fatal(err)
					}
					if got := rec.Body.String(); got != tc.body {
						t.Errorf("body = %q, want %q", got, tc.body)
					}
					if got := rec.Result().Header.Get("Content-Length"); got != "" {
						t.Errorf("response Content-Length = %q, want absent", got)
					}
					if got := res.Header.Get("Content-Length"); got != "13" {
						t.Errorf("upstream Content-Length = %q, want unchanged", got)
					}
				})
			}
		})
	}
}

func TestCopyResponseOutsideHandleResponse(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler caddyhttp.MiddlewareHandler
	}{
		{"copy_response", CopyResponseHandler{}},
		{"copy_response_headers", CopyResponseHeadersHandler{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), nil)
			var handlerErr caddyhttp.HandlerError
			if !errors.As(err, &handlerErr) || handlerErr.StatusCode != http.StatusInternalServerError || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("expected descriptive 500 error, got %v", err)
			}
		})
	}
}

func TestCopyResponseHeadersDoesNotDuplicate(t *testing.T) {
	original := http.Header{"Access-Control-Allow-Origin": {"*"}, "Vary": {"Origin"}}
	req := WithResponse(httptest.NewRequest(http.MethodGet, "/", nil), &Response{Header: original.Clone})
	rec := httptest.NewRecorder()
	rec.Header().Set("Access-Control-Allow-Origin", "*")
	rec.Header().Set("Vary", "Accept-Encoding")

	err := CopyResponseHeadersHandler{}.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	want := http.Header{"Access-Control-Allow-Origin": {"*"}, "Vary": {"Accept-Encoding", "Origin"}}
	if got := rec.Header(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
