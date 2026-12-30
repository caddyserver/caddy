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

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/rewrite"
)

func TestRewriteMethodRemovesRequestBody(t *testing.T) {
	const requestBody = "secret-body"

	for _, tc := range []struct {
		name            string
		requestMethod   string
		rewriteMethod   string
		rewriteURI      string
		header          http.Header
		wantMethod      string
		wantContentLen  int64
		wantRequestBody string
	}{
		{
			name:           "lowercase get",
			requestMethod:  http.MethodPost,
			rewriteMethod:  "get",
			wantMethod:     http.MethodGet,
			wantContentLen: 0,
		},
		{
			name:           "uppercase GET",
			requestMethod:  http.MethodPost,
			rewriteMethod:  http.MethodGet,
			wantMethod:     http.MethodGet,
			wantContentLen: 0,
		},
		{
			name:           "lowercase head",
			requestMethod:  http.MethodPost,
			rewriteMethod:  "head",
			wantMethod:     http.MethodHead,
			wantContentLen: 0,
		},
		{
			name:           "placeholder get",
			requestMethod:  http.MethodPost,
			rewriteMethod:  "{http.request.header.X-Method}",
			header:         http.Header{"X-Method": {"get"}},
			wantMethod:     http.MethodGet,
			wantContentLen: 0,
		},
		{
			name:            "get to post keeps body",
			requestMethod:   http.MethodGet,
			rewriteMethod:   http.MethodPost,
			wantMethod:      http.MethodPost,
			wantContentLen:  int64(len(requestBody)),
			wantRequestBody: requestBody,
		},
		{
			name:            "no-op post rewrite keeps body",
			requestMethod:   http.MethodPost,
			rewriteMethod:   "post",
			wantMethod:      http.MethodPost,
			wantContentLen:  int64(len(requestBody)),
			wantRequestBody: requestBody,
		},
		{
			name:            "uri-only rewrite keeps GET body",
			requestMethod:   http.MethodGet,
			rewriteURI:      "/rewritten",
			wantMethod:      http.MethodGet,
			wantContentLen:  int64(len(requestBody)),
			wantRequestBody: requestBody,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotMethod string
			var gotContentLen int64
			var gotRequestBody string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("reading upstream request body: %v", err)
					return
				}
				gotMethod = r.Method
				gotContentLen = r.ContentLength
				gotRequestBody = string(body)
			}))
			defer backend.Close()

			h := minimalHandler(0, &Upstream{Host: new(Host), Dial: backend.Listener.Addr().String()})
			h.Rewrite = &rewrite.Rewrite{Method: tc.rewriteMethod, URI: tc.rewriteURI}

			req := httptest.NewRequest(tc.requestMethod, "http://example.com/", strings.NewReader(requestBody))
			for k, values := range tc.header {
				req.Header[k] = values
			}
			req = prepareTestRequest(req)

			rec := httptest.NewRecorder()
			if err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				return nil
			})); err != nil {
				t.Fatalf("ServeHTTP() error = %v", err)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("response status = %d, want %d", rec.Code, http.StatusOK)
			}
			if gotMethod != tc.wantMethod {
				t.Errorf("upstream method = %q, want %q", gotMethod, tc.wantMethod)
			}
			if gotContentLen != tc.wantContentLen {
				t.Errorf("upstream ContentLength = %d, want %d", gotContentLen, tc.wantContentLen)
			}
			if gotRequestBody != tc.wantRequestBody {
				t.Errorf("upstream request body = %q, want %q", gotRequestBody, tc.wantRequestBody)
			}
		})
	}
}

// FastCGI takes CONTENT_LENGTH from the header, so it has to go with the body.
func TestRewriteMethodRemovesContentLength(t *testing.T) {
	req := prepareTestRequest(httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("abc")))
	req.Header.Set("Content-Length", "3")
	repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)

	out, err := (&Handler{Rewrite: &rewrite.Rewrite{Method: http.MethodGet}}).prepareRequest(req, repl)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := out.Header["Content-Length"]; ok || out.Body != nil {
		t.Errorf("got Content-Length %q and body %v, want neither", got, out.Body)
	}
}
