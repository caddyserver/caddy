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
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func newVarsTestRequest(t *testing.T, target string, headers http.Header, vars map[string]any) (*http.Request, *caddy.Replacer) {
	t.Helper()

	if target == "" {
		target = "https://example.com/test"
	}

	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header = headers

	repl := caddy.NewReplacer()
	ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
	if vars == nil {
		vars = make(map[string]any)
	}
	// Inject vars directly so these tests exercise matcher-side handling of
	// already-resolved values, not VarsMiddleware placeholder expansion.
	ctx = context.WithValue(ctx, VarsCtxKey, vars)
	req = req.WithContext(ctx)

	addHTTPVarsToReplacer(repl, req, httptest.NewRecorder())

	return req, repl
}

func TestVarsMatcherDoesNotExpandResolvedValues(t *testing.T) {
	t.Setenv("CADDY_VARS_TEST_SECRET", "topsecret")

	for _, tc := range []struct {
		name    string
		target  string
		match   VarsMatcher
		headers http.Header
		vars    map[string]any
		expect  bool
	}{
		{
			name:   "literal variable value containing placeholder syntax is not re-expanded",
			match:  VarsMatcher{"secret": []string{"topsecret"}},
			vars:   map[string]any{"secret": "{env.CADDY_VARS_TEST_SECRET}"},
			expect: false,
		},
		{
			name:    "placeholder key value containing placeholder syntax is not re-expanded",
			match:   VarsMatcher{"{http.request.header.X-Input}": []string{"topsecret"}},
			headers: http.Header{"X-Input": []string{"{env.CADDY_VARS_TEST_SECRET}"}},
			expect:  false,
		},
		{
			name:   "query placeholder value containing placeholder syntax is not re-expanded",
			target: "https://example.com/test?foo=%7Benv.CADDY_VARS_TEST_SECRET%7D",
			match:  VarsMatcher{"{http.request.uri.query.foo}": []string{"topsecret"}},
			expect: false,
		},
		{
			name:   "matcher values still expand placeholders",
			match:  VarsMatcher{"secret": []string{"{env.CADDY_VARS_TEST_SECRET}"}},
			vars:   map[string]any{"secret": "topsecret"},
			expect: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, _ := newVarsTestRequest(t, tc.target, tc.headers, tc.vars)

			actual, err := tc.match.MatchWithError(req)
			if err != nil {
				t.Fatalf("MatchWithError() error = %v", err)
			}

			if actual != tc.expect {
				t.Fatalf("MatchWithError() = %t, want %t", actual, tc.expect)
			}
		})
	}
}

func TestMatchVarsREDoesNotExpandResolvedValues(t *testing.T) {
	t.Setenv("CADDY_VARS_TEST_SECRET", "topsecret")

	for _, tc := range []struct {
		name    string
		target  string
		match   MatchVarsRE
		headers http.Header
		vars    map[string]any
		expect  bool
	}{
		{
			name:   "literal variable value containing placeholder syntax is not re-expanded",
			match:  MatchVarsRE{"secret": &MatchRegexp{Pattern: "^topsecret$"}},
			vars:   map[string]any{"secret": "{env.CADDY_VARS_TEST_SECRET}"},
			expect: false,
		},
		{
			name:    "placeholder key value containing placeholder syntax is not re-expanded",
			match:   MatchVarsRE{"{http.request.header.X-Input}": &MatchRegexp{Pattern: "^topsecret$"}},
			headers: http.Header{"X-Input": []string{"{env.CADDY_VARS_TEST_SECRET}"}},
			expect:  false,
		},
		{
			name:   "query placeholder value containing placeholder syntax is not re-expanded",
			target: "https://example.com/test?foo=%7Benv.CADDY_VARS_TEST_SECRET%7D",
			match:  MatchVarsRE{"{http.request.uri.query.foo}": &MatchRegexp{Pattern: "^topsecret$"}},
			expect: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := tc.match.Provision(caddy.Context{})
			if err != nil {
				t.Fatalf("Provision() error = %v", err)
			}

			err = tc.match.Validate()
			if err != nil {
				t.Fatalf("Validate() error = %v", err)
			}

			req, _ := newVarsTestRequest(t, tc.target, tc.headers, tc.vars)

			actual, err := tc.match.MatchWithError(req)
			if err != nil {
				t.Fatalf("MatchWithError() error = %v", err)
			}

			if actual != tc.expect {
				t.Fatalf("MatchWithError() = %t, want %t", actual, tc.expect)
			}
		})
	}
}

// TestVarsMatchersTreatErrorsByType verifies the error handling split in the
// vars matchers: only the request-body limit marker aborts request handling,
// while unrelated errors are matched on their text exactly like before.
func TestVarsMatchersTreatErrorsByType(t *testing.T) {
	unrelated := HandlerError{Err: errors.New("boom"), StatusCode: http.StatusInternalServerError}
	bodyLimit := RequestBodyLimitError{Err: &http.MaxBytesError{Limit: 10}}

	t.Run("vars matcher matches unrelated errors on text like before", func(t *testing.T) {
		req, _ := newVarsTestRequest(t, "", nil, map[string]any{"k": unrelated})
		matched, err := (VarsMatcher{"k": []string{unrelated.Error()}}).MatchWithError(req)
		if err != nil {
			t.Fatalf("unrelated handler errors must not control request handling but got %v", err)
		}
		if !matched {
			t.Error("expected a text match like before")
		}
	})

	t.Run("vars regexp matcher matches unrelated errors on text like before", func(t *testing.T) {
		req, _ := newVarsTestRequest(t, "", nil, map[string]any{"k": unrelated})
		re := MatchVarsRE{"k": &MatchRegexp{Pattern: "^.*HTTP 500.*$"}}
		if err := re.Provision(caddy.Context{}); err != nil {
			t.Fatalf("provisioning the regexp: %v", err)
		}
		matched, err := re.MatchWithError(req)
		if err != nil {
			t.Fatalf("unrelated handler errors must not control request handling but got %v", err)
		}
		if !matched {
			t.Error("expected the error text to match the regexp like before")
		}
	})

	t.Run("body limit marker is the only propagated error", func(t *testing.T) {
		req, _ := newVarsTestRequest(t, "", nil, map[string]any{"k": bodyLimit})

		matched, err := (VarsMatcher{"k": []string{"x"}}).MatchWithError(req)
		var marker RequestBodyLimitError
		if err == nil || !errors.As(err, &marker) {
			t.Fatalf("expected the body limit marker from the vars matcher but got %v", err)
		}
		handlerErr, ok := err.(HandlerError)
		if !ok || handlerErr.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("expected a 413 handler error carrying the marker but got %v", err)
		}
		if matched {
			t.Error("no vars match should happen when the marker aborts")
		}

		re := MatchVarsRE{"k": &MatchRegexp{Pattern: ".*"}}
		if err := re.Provision(caddy.Context{}); err != nil {
			t.Fatalf("provisioning the regexp: %v", err)
		}
		matched, err = re.MatchWithError(req)
		if err == nil || !errors.As(err, &marker) {
			t.Fatalf("expected the body limit marker from the regexp matcher too but got %v", err)
		}
		handlerErr, ok = err.(HandlerError)
		if !ok || handlerErr.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("expected a 413 handler error carrying the marker but got %v", err)
		}
		if matched {
			t.Error("no regexp match should happen when the marker aborts")
		}
	})
}

func TestVarsRootExpansion(t *testing.T) {
	t.Setenv("CADDY_TEST_ROOT", "../app")
	for _, tc := range []struct {
		name, base, root, want string
	}{
		{"literal root", "", "../app", "../app"},
		{"environment root", "", "{env.CADDY_TEST_ROOT}", "../app"},
		{"literal variable", "../app", "{http.vars.base}/public", ""},
		{"header variable", "{http.request.header.X-Base}", "{http.vars.base}", ""},
		{"nested variable", "{http.request.header.X-Base}", "{http.vars.alias}/public", ""},
		{"environment via variable", "{env.CADDY_TEST_ROOT}", "{http.vars.base}", ""},
		{"current directory", "./app", "{http.vars.alias}/public", "./app/public"},
		{"ordinary variable", "app", "{http.vars.base}/public", "app/public"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := newVarsTestRequest(t, "", http.Header{"X-Base": {"../app"}}, nil)
			next := HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
			for _, m := range []VarsMiddleware{{"base": tc.base}, {"alias": "{http.vars.base}"}} {
				if err := m.ServeHTTP(nil, r, next); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			err := (VarsMiddleware{"root": tc.root}).ServeHTTP(nil, r, HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
				called = true
				got, err := ExpandRoot(r, "{http.vars.root}", ".")
				if err != nil || got != tc.want {
					t.Errorf("got %q, %v; want %q", got, err, tc.want)
				}
				return nil
			}))
			if tc.want == "" {
				var herr HandlerError
				if called || !errors.As(err, &herr) || herr.StatusCode != http.StatusBadRequest {
					t.Fatalf("expected rejection before next handler, got %v", err)
				}
			} else if !called || err != nil {
				t.Fatalf("expected next handler, got %v", err)
			}
		})
	}
}

func TestVarsMatchersPlaceholderDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, key, want string
		values          map[string]any
	}{
		{"unknown", "{missing:-fallback}", "fallback", nil},
		{"cookie", "{http.request.cookie.missing:-fallback}", "fallback", nil},
		{"nested", "{missing:-{other:-fallback}}", "fallback", nil},
		{"zero remains a value", "{zero:-fallback}", "0", map[string]any{"zero": 0}},
		{"false remains a value", "{flag:-fallback}", "false", map[string]any{"flag": false}},
		{"provider text is literal", "{missing:-{other}}", "{env.SECRET}", map[string]any{"other": "{env.SECRET}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, repl := newVarsTestRequest(t, "", nil, nil)
			for k, v := range tc.values {
				repl.Set(k, v)
			}
			matched, err := (VarsMatcher{tc.key: []string{tc.want}}).MatchWithError(req)
			// Escape braces in expected configured text, which is intentionally expanded.
			if tc.name == "provider text is literal" {
				matched, err = (VarsMatcher{tc.key: []string{`\{env.SECRET\}`}}).MatchWithError(req)
			}
			if err != nil || !matched {
				t.Fatalf("vars match = %v, %v", matched, err)
			}
			re := MatchVarsRE{tc.key: &MatchRegexp{Pattern: "^" + regexp.QuoteMeta(tc.want) + "$"}}
			if err := re.Provision(caddy.Context{}); err != nil {
				t.Fatal(err)
			}
			matched, err = re.MatchWithError(req)
			if err != nil || !matched {
				t.Fatalf("vars regexp match = %v, %v", matched, err)
			}
		})
	}
}

func TestVarsDefaultsPreserveErrorValues(t *testing.T) {
	req, repl := newVarsTestRequest(t, "", nil, nil)
	bodyLimit := RequestBodyLimitError{Err: &http.MaxBytesError{Limit: 10}}
	repl.Set("limited", bodyLimit)
	for _, key := range []string{"{limited:-fallback}", "{missing:-{limited}}", "{missing:-prefix{limited}}"} {
		matched, err := (VarsMatcher{key: []string{"fallback"}}).MatchWithError(req)
		var marker RequestBodyLimitError
		if matched || !errors.As(err, &marker) {
			t.Fatalf("%s: got %v, %v", key, matched, err)
		}
		re := MatchVarsRE{key: &MatchRegexp{Pattern: ".*"}}
		if err := re.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		matched, err = re.MatchWithError(req)
		if matched || !errors.As(err, &marker) {
			t.Fatalf("regexp %s: got %v, %v", key, matched, err)
		}
	}
}
