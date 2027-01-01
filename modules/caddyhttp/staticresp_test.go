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

package caddyhttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestStaticResponseHandler(t *testing.T) {
	r := fakeRequest()
	w := httptest.NewRecorder()

	s := StaticResponse{
		StatusCode: WeakString(strconv.Itoa(http.StatusNotFound)),
		Headers: http.Header{
			"X-Test": []string{"Testing"},
		},
		Body:  "Text",
		Close: true,
	}

	err := s.ServeHTTP(w, r, nil)
	if err != nil {
		t.Errorf("did not expect an error, but got: %v", err)
	}

	resp := w.Result()
	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected status %d but got %d", http.StatusNotFound, resp.StatusCode)
	}
	if resp.Header.Get("X-Test") != "Testing" {
		t.Errorf("expected x-test header to be 'testing' but was '%s'", resp.Header.Get("X-Test"))
	}
	if string(respBody) != "Text" {
		t.Errorf("expected body to be 'test' but was '%s'", respBody)
	}
}

func fakeRequest() *http.Request {
	r, _ := http.NewRequest("GET", "/", nil)
	repl := caddy.NewReplacer()
	ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
	r = r.WithContext(ctx)
	return r
}

func TestStaticResponseHeadersWithAbsentRequestData(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
	NewTestReplacer(req)
	response := StaticResponse{Headers: http.Header{
		"Location":  []string{"/login?session={http.request.cookie.session}"},
		"X-Tls":     []string{"before-{http.request.tls.server_name}-after"},
		"X-Unknown": []string{"before-{unknown}-after"},
	}}
	w := httptest.NewRecorder()
	if err := response.ServeHTTP(w, req, nil); err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{
		"Location":  "/login?session=",
		"X-Tls":     "before--after",
		"X-Unknown": "before-{unknown}-after",
	} {
		if got := w.Header().Get(field); got != want {
			t.Errorf("%s = %q, want %q", field, got, want)
		}
	}
}

func TestStaticResponseHeadersKeepUnknownPlaceholders(t *testing.T) {
	r := fakeRequest()
	w := httptest.NewRecorder()

	s := StaticResponse{
		StatusCode: WeakString(strconv.Itoa(http.StatusOK)),
		Headers: http.Header{
			"X-Json": []string{`{"key":"value"}`},
			"X-Lit":  []string{"value-{not-a-real-placeholder}-kept"},
		},
	}

	err := s.ServeHTTP(w, r, nil)
	if err != nil {
		t.Errorf("did not expect an error, but got: %v", err)
	}

	resp := w.Result()

	if got, want := resp.Header.Get("X-Json"), `{"key":"value"}`; got != want {
		t.Errorf("X-Json header = %q, want %q (unknown placeholders in header values must not be blanked)", got, want)
	}
	if got, want := resp.Header.Get("X-Lit"), "value-{not-a-real-placeholder}-kept"; got != want {
		t.Errorf("X-Lit header = %q, want %q", got, want)
	}
}

func TestStaticResponseHeadersStillReplaceKnownPlaceholders(t *testing.T) {
	r := fakeRequest()
	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("testvar", "replaced")
	w := httptest.NewRecorder()

	s := StaticResponse{
		StatusCode: WeakString(strconv.Itoa(http.StatusOK)),
		Headers: http.Header{
			"X-Var": []string{"value-{testvar}-end"},
		},
	}

	err := s.ServeHTTP(w, r, nil)
	if err != nil {
		t.Errorf("did not expect an error, but got: %v", err)
	}

	if got, want := w.Result().Header.Get("X-Var"), "value-replaced-end"; got != want {
		t.Errorf("X-Var header = %q, want %q (real placeholders must still expand)", got, want)
	}
}

func TestStaticResponseEscapesHTML(t *testing.T) {
	const body = `<a href="{testvar}">{testvar}</a><style>p{color:red}</style>`
	for i, tc := range []struct {
		headers  http.Header
		expected string
	}{
		{
			headers:  http.Header{"content-type": []string{"text/html; charset=utf-8"}},
			expected: `<a href="&#34;&gt;&amp;&#123;&#123;1}}">&#34;&gt;&amp;&#123;&#123;1}}</a><style>p{color:red}</style>`,
		},
		{
			headers:  http.Header{"Content-Type": []string{"text/plain"}},
			expected: `<a href="">&{{1}}">">&{{1}}</a><style>p{color:red}</style>`,
		},
		{
			expected: `<a href="">&{{1}}">">&{{1}}</a><style>p{color:red}</style>`,
		},
	} {
		r := fakeRequest()
		repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		repl.Set("testvar", `">&{{1}}`)
		w := httptest.NewRecorder()

		if err := (StaticResponse{Headers: tc.headers, Body: body}).ServeHTTP(w, r, nil); err != nil {
			t.Errorf("Test %d: unexpected error: %v", i, err)
		}
		if actual := w.Body.String(); actual != tc.expected {
			t.Errorf("Test %d: expected %q, got %q", i, tc.expected, actual)
		}
	}
}

func TestStaticResponseRejectsInvalidHeaders(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		value string
		want  bool // true = expect error
	}{
		{"nul", "Location", "foo\x00bar", true},
		{"soh", "Location", "foo\x01bar", true},
		{"vt", "Location", "foo\x0bbar", true},
		{"ff", "Location", "foo\x0cbar", true},
		{"del", "Location", "foo\x7fbar", true},
		{"crlf with nul", "Location", "foo\r\n\x00bar", true},
		{"bad name", "Bad Name", "ok", true},
		{"empty name", "", "ok", true},
		{"htab allowed", "X-Tab", "foo\tbar", false},
		{"cr allowed", "X-Cr", "foo\rbar", false},
		{"lf allowed", "X-Lf", "foo\nbar", false},
		{"crlf allowed", "Content-Security-Policy", "default-src 'self';\r\nscript-src 'self'", false},
		{"percent encoded", "Location", "foo%00bar", false},
		{"empty value", "X-Empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fakeRequest()
			repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
			repl.Set("field", tc.field)
			repl.Set("to", tc.value)
			w := httptest.NewRecorder()

			s := StaticResponse{
				StatusCode: WeakString(strconv.Itoa(http.StatusFound)),
				Headers: http.Header{
					"X-Valid": {"kept-only-when-all-valid"},
					"{field}": {"{to}"},
				},
			}

			err := s.ServeHTTP(w, r, nil)
			if tc.want {
				if err == nil {
					t.Fatalf("expected error for %q=%q, got nil", tc.field, tc.value)
				}
				if he, ok := err.(HandlerError); !ok || he.StatusCode != http.StatusBadRequest {
					t.Fatalf("expected 400 HandlerError, got %T: %v", err, err)
				}
				if len(w.Header()) != 0 {
					t.Fatalf("expected no headers written on error, got %v", w.Header())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := w.Header().Get(tc.field); got != tc.value {
				t.Fatalf("%s = %q, want %q", tc.field, got, tc.value)
			}
		})
	}
}

func TestStaticResponseMinimalJSONContentType(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{body: `{}`, want: "application/json"},
		{body: `[]`, want: "application/json"},
		{body: `{"a":1}`, want: "application/json"},
		{body: `hi`, want: "text/plain; charset=utf-8"},
	} {
		r := fakeRequest()
		w := httptest.NewRecorder()
		s := StaticResponse{Body: tc.body}
		if err := s.ServeHTTP(w, r, nil); err != nil {
			t.Fatalf("body %q: unexpected error: %v", tc.body, err)
		}
		if got := w.Result().Header.Get("Content-Type"); got != tc.want {
			t.Errorf("body %q: Content-Type = %q, want %q", tc.body, got, tc.want)
		}
	}
}
