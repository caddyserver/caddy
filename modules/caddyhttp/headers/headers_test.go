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

package headers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestDynamicReplacementExpandedOnce(t *testing.T) {
	for _, field := range []string{"X-Test", "*"} {
		for _, invalid := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/invalid=%t", field, invalid), func(t *testing.T) {
				ops := &HeaderOps{Replace: map[string][]Replacement{
					field: {{SearchRegexp: "^foo{pattern}$", Replace: "replaced"}},
				}}
				if err := ops.Provision(caddy.Context{}); err != nil {
					t.Fatal(err)
				}
				if ops.Replace[field][0].re != nil {
					t.Fatal("dynamic pattern was precompiled")
				}
				pattern := "bar"
				if invalid {
					pattern = "["
				}
				expansions := 0
				repl := caddy.NewReplacer()
				repl.Map(func(key string) (any, bool) {
					if key == "pattern" {
						expansions++
						return pattern, true
					}
					return nil, false
				})
				for _, value := range []string{"foobar", "foobaz"} {
					if value == "foobaz" && !invalid {
						pattern = "baz"
					}
					hdr := http.Header{
						"X-Test": {"foobar", value},
						"x-test": {value},
						"Other":  {value},
					}
					before := expansions
					ops.ApplyTo(hdr, repl)
					if got := expansions - before; got != 1 {
						t.Fatalf("expanded pattern %d times, want once", got)
					}
					want := value
					if !invalid {
						want = "replaced"
					}
					if hdr["X-Test"][1] != want || hdr["x-test"][0] != want {
						t.Fatalf("unexpected named-field replacement: %v", hdr)
					}
					if field != "*" {
						want = value
					}
					if hdr["Other"][0] != want {
						t.Fatalf("unexpected other-field replacement: %v", hdr)
					}
				}
			})
		}
	}
}

func TestHandler(t *testing.T) {
	for i, tc := range []struct {
		handler            Handler
		reqHeader          http.Header
		respHeader         http.Header
		respStatusCode     int
		expectedReqHeader  http.Header
		expectedRespHeader http.Header
	}{
		{
			handler: Handler{
				Request: &HeaderOps{
					Add: http.Header{
						"Expose-Secrets": []string{"always"},
					},
				},
			},
			reqHeader: http.Header{
				"Expose-Secrets": []string{"i'm serious"},
			},
			expectedReqHeader: http.Header{
				"Expose-Secrets": []string{"i'm serious", "always"},
			},
		},
		{
			handler: Handler{
				Request: &HeaderOps{
					Set: http.Header{
						"Who-Wins": []string{"batman"},
					},
				},
			},
			reqHeader: http.Header{
				"Who-Wins": []string{"joker"},
			},
			expectedReqHeader: http.Header{
				"Who-Wins": []string{"batman"},
			},
		},
		{
			handler: Handler{
				Request: &HeaderOps{
					Delete: []string{"Kick-Me"},
				},
			},
			reqHeader: http.Header{
				"Kick-Me": []string{"if you can"},
				"Keep-Me": []string{"i swear i'm innocent"},
			},
			expectedReqHeader: http.Header{
				"Keep-Me": []string{"i swear i'm innocent"},
			},
		},
		{
			handler: Handler{
				Request: &HeaderOps{
					Delete: []string{
						"*-suffix",
						"prefix-*",
						"*_*",
					},
				},
			},
			reqHeader: http.Header{
				"Header-Suffix": []string{"lalala"},
				"Prefix-Test":   []string{"asdf"},
				"Host_Header":   []string{"silly django... sigh"}, // see issue #4830
				"Keep-Me":       []string{"foofoofoo"},
			},
			expectedReqHeader: http.Header{
				"Keep-Me": []string{"foofoofoo"},
			},
		},
		{
			handler: Handler{
				Request: &HeaderOps{
					Replace: map[string][]Replacement{
						"Best-Server": {
							Replacement{
								Search:  "NGINX",
								Replace: "the Caddy web server",
							},
							Replacement{
								SearchRegexp: `Apache(\d+)`,
								Replace:      "Caddy",
							},
						},
					},
				},
			},
			reqHeader: http.Header{
				"Best-Server": []string{"it's NGINX, undoubtedly", "I love Apache2"},
			},
			expectedReqHeader: http.Header{
				"Best-Server": []string{"it's the Caddy web server, undoubtedly", "I love Caddy"},
			},
		},
		{
			handler: Handler{
				Response: &RespHeaderOps{
					Require: &caddyhttp.ResponseMatcher{
						Headers: http.Header{
							"Cache-Control": nil,
						},
					},
					HeaderOps: &HeaderOps{
						Add: http.Header{
							"Cache-Control": []string{"no-cache"},
						},
					},
				},
			},
			respHeader: http.Header{},
			expectedRespHeader: http.Header{
				"Cache-Control": []string{"no-cache"},
			},
		},
		{ // same as above, but checks that response headers are left alone when "Require" conditions are unmet
			handler: Handler{
				Response: &RespHeaderOps{
					Require: &caddyhttp.ResponseMatcher{
						Headers: http.Header{
							"Cache-Control": nil,
						},
					},
					HeaderOps: &HeaderOps{
						Add: http.Header{
							"Cache-Control": []string{"no-cache"},
						},
					},
				},
			},
			respHeader: http.Header{
				"Cache-Control": []string{"something"},
			},
			expectedRespHeader: http.Header{
				"Cache-Control": []string{"something"},
			},
		},
		{
			handler: Handler{
				Response: &RespHeaderOps{
					Require: &caddyhttp.ResponseMatcher{
						Headers: http.Header{
							"Cache-Control": []string{"no-cache"},
						},
					},
					HeaderOps: &HeaderOps{
						Delete: []string{"Cache-Control"},
					},
				},
			},
			respHeader: http.Header{
				"Cache-Control": []string{"no-cache"},
			},
			expectedRespHeader: http.Header{},
		},
		{
			handler: Handler{
				Response: &RespHeaderOps{
					Require: &caddyhttp.ResponseMatcher{
						StatusCode: []int{5},
					},
					HeaderOps: &HeaderOps{
						Add: http.Header{
							"Fail-5xx": []string{"true"},
						},
					},
				},
			},
			respStatusCode: 503,
			respHeader:     http.Header{},
			expectedRespHeader: http.Header{
				"Fail-5xx": []string{"true"},
			},
		},
		{
			handler: Handler{
				Request: &HeaderOps{
					Replace: map[string][]Replacement{
						"Case-Insensitive": {
							Replacement{
								Search:  "issue4330",
								Replace: "issue #4330",
							},
						},
					},
				},
			},
			reqHeader: http.Header{
				"case-insensitive": []string{"issue4330"},
				"Other-Header":     []string{"issue4330"},
			},
			expectedReqHeader: http.Header{
				"case-insensitive": []string{"issue #4330"},
				"Other-Header":     []string{"issue4330"},
			},
		},
	} {
		rr := httptest.NewRecorder()

		req := &http.Request{Header: tc.reqHeader}
		repl := caddy.NewReplacer()
		ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
		req = req.WithContext(ctx)

		tc.handler.Provision(caddy.Context{})

		next := nextHandler(func(w http.ResponseWriter, r *http.Request) error {
			for k, hdrs := range tc.respHeader {
				for _, v := range hdrs {
					w.Header().Add(k, v)
				}
			}

			status := 200
			if tc.respStatusCode != 0 {
				status = tc.respStatusCode
			}
			w.WriteHeader(status)

			if tc.expectedReqHeader != nil && !reflect.DeepEqual(r.Header, tc.expectedReqHeader) {
				return fmt.Errorf("expected request header %v, got %v", tc.expectedReqHeader, r.Header)
			}

			return nil
		})

		if err := tc.handler.ServeHTTP(rr, req, next); err != nil {
			t.Errorf("Test %d: %v", i, err)
			continue
		}

		actual := rr.Header()
		if tc.expectedRespHeader != nil && !reflect.DeepEqual(actual, tc.expectedRespHeader) {
			t.Errorf("Test %d: expected response header %v, got %v", i, tc.expectedRespHeader, actual)
			continue
		}
	}
}

func TestHeaderOpsSetMultipleCookies(t *testing.T) {
	want := []string{"a=1; Path=/", "b=2; Path=/"}
	for _, tc := range []struct {
		fieldName, provisionedName string
	}{
		{"Set-Cookie", "Set-Cookie"},
		{"set-cookie", "Set-Cookie"},
		{"sEt-CoOkIe", "Set-Cookie"},
		{"{cookie_header}", "{cookie_header}"},
		{"set-{cookie_suffix}", "set-{cookie_suffix}"},
	} {
		t.Run(tc.fieldName, func(t *testing.T) {
			ops := HeaderOps{Set: http.Header{tc.fieldName: want}}
			if err := ops.Provision(caddy.Context{}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ops.Set, http.Header{tc.provisionedName: want}) {
				t.Fatalf("provisioned Set = %v, want field %q", ops.Set, tc.provisionedName)
			}
			repl := caddy.NewReplacer()
			repl.Set("cookie_header", "set-cookie")
			repl.Set("cookie_suffix", "cookie")
			hdr := http.Header{"Set-Cookie": {"old=1"}}
			ops.ApplyTo(hdr, repl)
			if got := hdr.Values("Set-Cookie"); !reflect.DeepEqual(got, want) {
				t.Errorf("Set-Cookie values = %q, want %q", got, want)
			}
		})
	}
}

func TestHandlerProvisionSetCollision(t *testing.T) {
	for _, name := range []string{"request", "response"} {
		t.Run(name, func(t *testing.T) {
			ops := &HeaderOps{Set: http.Header{
				"set-cookie": {"b=2; Path=/"},
				"Set-Cookie": {"a=1; Path=/"},
			}}
			h := Handler{Request: ops}
			if name == "response" {
				h = Handler{Response: &RespHeaderOps{HeaderOps: ops}}
			}
			if err := h.Provision(caddy.Context{}); err != nil {
				t.Fatal(err)
			}
			want := http.Header{"Set-Cookie": {"a=1; Path=/", "b=2; Path=/"}}
			if !reflect.DeepEqual(ops.Set, want) {
				t.Fatalf("provisioned Set = %v, want %v", ops.Set, want)
			}
			hdr := make(http.Header)
			ops.ApplyTo(hdr, caddy.NewReplacer())
			if !reflect.DeepEqual(hdr, want) {
				t.Errorf("headers = %v, want %v", hdr, want)
			}
		})
	}
}

type nextHandler func(http.ResponseWriter, *http.Request) error

func (f nextHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	return f(w, r)
}

func TestContainsPlaceholders(t *testing.T) {
	for i, tc := range []struct {
		input    string
		expected bool
	}{
		{"static", false},
		{"{placeholder}", true},
		{"prefix-{placeholder}-suffix", true},
		{"{}", false},
		{"no-braces", false},
		{"{unclosed", false},
		{"unopened}", false},
	} {
		actual := containsPlaceholders(tc.input)
		if actual != tc.expected {
			t.Errorf("Test %d: containsPlaceholders(%q) = %v, expected %v", i, tc.input, actual, tc.expected)
		}
	}
}

func TestHeaderProvisionSkipsPlaceholders(t *testing.T) {
	ops := &HeaderOps{
		Replace: map[string][]Replacement{
			"Static": {
				Replacement{SearchRegexp: ":443", Replace: "STATIC"},
			},
			"Dynamic": {
				Replacement{SearchRegexp: ":{http.request.local.port}", Replace: "DYNAMIC"},
			},
		},
	}

	err := ops.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	// Static regex should be precompiled
	if ops.Replace["Static"][0].re == nil {
		t.Error("Expected static regex to be precompiled")
	}

	// Dynamic regex with placeholder should not be precompiled
	if ops.Replace["Dynamic"][0].re != nil {
		t.Error("Expected dynamic regex with placeholder to not be precompiled")
	}
}

func TestPlaceholderInSearchRegexp(t *testing.T) {
	handler := Handler{
		Response: &RespHeaderOps{
			HeaderOps: &HeaderOps{
				Replace: map[string][]Replacement{
					"Test-Header": {
						Replacement{
							SearchRegexp: ":{http.request.local.port}",
							Replace:      "PLACEHOLDER-WORKS",
						},
					},
				},
			},
		},
	}

	// Provision the handler
	err := handler.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	replacement := handler.Response.HeaderOps.Replace["Test-Header"][0]
	t.Logf("After provision - SearchRegexp: %q, re: %v", replacement.SearchRegexp, replacement.re)

	rr := httptest.NewRecorder()

	req := httptest.NewRequest("GET", "http://localhost:443/", nil)
	repl := caddy.NewReplacer()
	repl.Set("http.request.local.port", "443")

	ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
	req = req.WithContext(ctx)

	rr.Header().Set("Test-Header", "prefix:443suffix")
	t.Logf("Initial header: %v", rr.Header())

	next := nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(200)
		return nil
	})

	err = handler.ServeHTTP(rr, req, next)
	if err != nil {
		t.Fatalf("ServeHTTP failed: %v", err)
	}

	t.Logf("Final header: %v", rr.Header())

	result := rr.Header().Get("Test-Header")
	expected := "prefixPLACEHOLDER-WORKSsuffix"
	if result != expected {
		t.Errorf("Expected header value %q, got %q", expected, result)
	}
}

func TestReplaceDoesNotMutateSharedValues(t *testing.T) {
	for i, r := range []Replacement{
		{Search: "Caddy", Replace: "custom"},
		{SearchRegexp: "^.*$", Replace: "custom"},
	} {
		ops := &HeaderOps{Replace: map[string][]Replacement{"Server": {r}}}
		if err := ops.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		shared := []string{"Caddy"}
		hdr := http.Header{"Server": shared}

		ops.ApplyTo(hdr, caddy.NewReplacer())

		if got := hdr.Get("Server"); got != "custom" {
			t.Errorf("Test %d: expected replaced value %q, got %q", i, "custom", got)
		}
		if shared[0] != "Caddy" {
			t.Errorf("Test %d: shared backing array was mutated to %q", i, shared[0])
		}
	}
}

func TestHandlerReplaceEmptySearch(t *testing.T) {
	for i, tc := range []struct {
		name        string
		replacement Replacement
		field       string
		reqHeader   http.Header
		expected    http.Header
	}{
		{
			// a search that expands to nothing must not match between every character
			name:        "substring search expanding to empty",
			replacement: Replacement{Search: "{test.empty}", Replace: "-"},
			field:       "X-Test",
			reqHeader:   http.Header{"X-Test": {"abc"}},
			expected:    http.Header{"X-Test": {"abc"}},
		},
		{
			name:        "regexp search expanding to empty",
			replacement: Replacement{SearchRegexp: "{test.empty}", Replace: "-"},
			field:       "X-Test",
			reqHeader:   http.Header{"X-Test": {"abc"}},
			expected:    http.Header{"X-Test": {"abc"}},
		},
		{
			name:        "substring search expanding to empty on all fields",
			replacement: Replacement{Search: "{test.empty}", Replace: "-"},
			field:       "*",
			reqHeader:   http.Header{"X-Test": {"abc"}},
			expected:    http.Header{"X-Test": {"abc"}},
		},
		{
			name:        "regexp search expanding to empty on all fields",
			replacement: Replacement{SearchRegexp: "{test.empty}", Replace: "-"},
			field:       "*",
			reqHeader:   http.Header{"X-Test": {"abc"}},
			expected:    http.Header{"X-Test": {"abc"}},
		},
		{
			// a non-empty search keeps working
			name:        "substring search expanding to non-empty",
			replacement: Replacement{Search: "{test.full}", Replace: "-"},
			field:       "X-Test",
			reqHeader:   http.Header{"X-Test": {"abc"}},
			expected:    http.Header{"X-Test": {"a-c"}},
		},
	} {
		h := Handler{
			Request: &HeaderOps{
				Replace: map[string][]Replacement{tc.field: {tc.replacement}},
			},
		}
		if err := h.Provision(caddy.Context{}); err != nil {
			t.Errorf("Test %d (%s): unexpected provision error: %v", i, tc.name, err)
			continue
		}

		req := httptest.NewRequest("GET", "http://localhost/", nil)
		req.Header = tc.reqHeader.Clone()
		repl := caddy.NewReplacer()
		repl.Set("test.empty", "")
		repl.Set("test.full", "b")
		req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))

		next := nextHandler(func(w http.ResponseWriter, r *http.Request) error { return nil })
		if err := h.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
			t.Errorf("Test %d (%s): %v", i, tc.name, err)
			continue
		}

		// ApplyToRequest manages the Host header; compare only what the test sets
		for k := range tc.expected {
			if actual := req.Header[k]; !reflect.DeepEqual(actual, tc.expected[k]) {
				t.Errorf("Test %d (%s): expected %s: %v, got %v", i, tc.name, k, tc.expected[k], actual)
			}
		}
	}
}

func TestHeaderOpsProvisionRejectsEmptySearch(t *testing.T) {
	for i, tc := range []struct {
		name        string
		replacement Replacement
		wantErr     bool
	}{
		{"neither search nor search_regexp", Replacement{Replace: "x"}, true},
		{"empty strings for both", Replacement{Search: "", SearchRegexp: "", Replace: "x"}, true},
		{"substring search", Replacement{Search: "a", Replace: "x"}, false},
		{"regexp search", Replacement{SearchRegexp: "a+", Replace: "x"}, false},
		// only known after placeholder expansion at runtime, so it is skipped there instead
		{"placeholder search", Replacement{Search: "{test.empty}", Replace: "x"}, false},
		{"placeholder regexp search", Replacement{SearchRegexp: "{test.empty}", Replace: "x"}, false},
	} {
		h := Handler{
			Response: &RespHeaderOps{HeaderOps: &HeaderOps{
				Replace: map[string][]Replacement{"X-Test": {tc.replacement}},
			}},
		}
		err := h.Provision(caddy.Context{})
		if tc.wantErr && err == nil {
			t.Errorf("Test %d (%s): expected error but got none", i, tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("Test %d (%s): unexpected error: %v", i, tc.name, err)
		}
	}
}
