package caddyhttp

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestOrderedMatcherNames(t *testing.T) {
	set := make(map[string]any)
	for _, name := range []string{"expression", "file", "header_regexp", "host", "not", "path", "path_regexp", "plugin", "vars_regexp"} {
		set[name] = nil
	}
	want := []string{"header_regexp", "path_regexp", "vars_regexp", "host", "path", "plugin", "file", "expression", "not"}
	if got := orderedMatcherNames(set); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestMatcherSetUsesRegexpCaptures checks that matchers can use the captures
// of a regexp matcher in the same set. The matchers used to be evaluated in
// random order, so it only worked sometimes.
// See https://github.com/caddyserver/caddy/issues/6904.
func TestMatcherSetUsesRegexpCaptures(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for _, tc := range []struct {
		name     string
		matchers string
		want     bool
	}{
		{
			name: "path",
			matchers: `{
				"path": ["/{http.regexp.name.1}/{http.regexp.name.1}"],
				"path_regexp": {"name": "name", "pattern": "^/([^/]+)/"}
			}`,
			want: true,
		},
		{
			name: "expression",
			matchers: `{
				"expression": "{http.regexp.name.1} == 'foo'",
				"path_regexp": {"name": "name", "pattern": "^/([^/]+)/"}
			}`,
			want: true,
		},
		{
			name: "vars_regexp",
			matchers: `{
				"vars_regexp": {"{http.regexp.name.1}": {"pattern": "^foo$"}},
				"path_regexp": {"name": "name", "pattern": "^/([^/]+)/"}
			}`,
			want: true,
		},
		{
			name: "nested in not",
			matchers: `{
				"not": [{
					"path": ["/{http.regexp.name.1}/{http.regexp.name.1}"],
					"path_regexp": {"name": "name", "pattern": "^/([^/]+)/"}
				}]
			}`,
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// map iteration order is random, so try often enough
			for range 50 {
				var set caddy.ModuleMap
				if err := json.Unmarshal([]byte(tc.matchers), &set); err != nil {
					t.Fatal(err)
				}
				route := Route{MatcherSetsRaw: RawMatcherSets{set}}
				if err := route.ProvisionMatchers(ctx); err != nil {
					t.Fatal(err)
				}

				req := httptest.NewRequest("GET", "/foo/foo", nil)
				repl := caddy.NewReplacer()
				req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))
				req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, make(map[string]any)))
				addHTTPVarsToReplacer(repl, req, httptest.NewRecorder())

				got, err := route.MatcherSets.AnyMatchWithError(req)
				if err != nil {
					t.Fatal(err)
				}
				if got != tc.want {
					t.Fatalf("got match %t, want %t", got, tc.want)
				}
			}
		})
	}
}
