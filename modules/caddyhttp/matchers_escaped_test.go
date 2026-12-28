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
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func matchEscapedPath(t *testing.T, pattern, target string) bool {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
	m := MatchPath{pattern}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	matched, err := m.MatchWithError(r)
	if err != nil {
		t.Fatal(err)
	}
	return matched
}

func TestMatchPathEscapedPatternResolvesPath(t *testing.T) {
	for _, tc := range []struct {
		pattern, target string
		want            bool
	}{
		// escaped dot segments
		{"/uploads/%*", "/uploads/shell.php", true},
		{"/uploads/%*", "/x/%2e%2e/uploads/shell.php", true},
		{"/uploads/%*", "/x/.%2E/uploads/shell.php", true},
		{"/uploads/%*", "/%2e/uploads/shell.php", true},
		{"/uploads/%*", "/dirindex/x%2f..%2f..%2fuploads%2fshell.php", true},
		{"/uploads/%*", "/a/%2F/../uploads/shell.php", true},
		{"/adm%20panel/*", "/x%2f..%2fadm%20panel/tool.php", true},
		{"/foo/%40*", "/x/%2e%2e/foo/%40x", true},
		{"/bands/AC%2FDC", "/x%2f..%2fbands/AC%2FDC", true},

		// escaped repeated slashes
		{"/uploads/%*", "/%2Fuploads/shell.php", true},
		{"/uploads/%*", "/%2F%2Fuploads%2Fshell.php", true},
		{"/adm%20panel/*", "/%2Fadm%20panel/tool.php", true},

		// the path resolves outside of the pattern
		{"/ok/%*", "/ok/..%2fuploads%2fshell.php", false},
		{"/ok/%*", "/ok/%2e%2e%2fuploads%2fshell.php", false},
		{"/ok/%*", "/ok/%2e%2e/uploads/shell.php", false},
		{"/api%2f%*", "/api%2f..%2fsecret.txt", false},

		// a lone trailing wildcard is a prefix match, across slashes
		{"/uploads/%*", "/uploads/shell.php/x", true},
		{"/uploads/%*", "/uploads/a/b/c", true},
		{"/uploads/%*", "/x/%2e%2e/uploads/shell.php%2Fx", true},
		{"/adm%20panel/*", "/adm%20panel/sub/tool.php", true},
		{"/uploads/%*", "/uploads", false},
		{"/uploads/%*", "/uploadsx/shell.php", false},
		{"/ok/%*", "/ok/a/../../uploads/shell.php", false},
		{"/ok/%*", "/ok/a/..%2f..%2fuploads/shell.php", false},
		{"/bands/%*/%*", "/bands/AC%2FDC/T.N.T/x", false},

		// an escape in the pattern only matches the same escape
		{"/bands%2F%*", "/bandsX%2Fone", false},
		{"/bands%2F%*", "/bandsX%2Fone/two", false},

		// an escaped trailing slash stays escaped
		{"/bands/%*/%*", "/bands/AC%2F", false},
		{"/uploads/%*", "/uploads%2F", true},

		// dot segments don't hide repeated slashes
		{"/proxy/https%3A%2F%2F%*", "/proxy/https%3A%2F%2Fexample.com%2F%2e%2Fpic", true},
		{"/proxy/https%3A%2F%2F%*", "/proxy/https%3A%2F%2Fexample.com/x/%2e%2e/pic", true},
		{"/proxy/https%3A%2F%2F%*", "/proxy/https%3A%2F%2Fexample.com%2Fpic%2F%2F.", true},
		{"/proxy/https%3A%2F%2F%*", "/proxy/https%3A%2F%2Fexample.com%2Fx%2F%2F..%2Fpic", true},
		{"/proxy/https%3A%2F%2F%*", "/proxy/https%3A%2F%2F..%2F..%2Fuploads/shell.php", false},

		// double escapes are not dot segments
		{"/uploads/%*", "/x/%252e%252e/uploads/shell.php", false},

		// escapes the pattern asks for are still compared as they are
		{"/bands/%*/*", "/bands/AC%2FDC/T.N.T", true},
		{"/bands/*/*", "/bands/AC%2FDC/T.N.T", false},
		{"/foo%2Fbar", "/foo%2Fbar", true},
		{"/foo%2Fbar", "/foo/bar", false},
		{"/foo/%2f*", "/foo/%2Fbar", true},
		{"/foo/%2f*", "/x/../foo/%2Fbar", true},
		{"/proxy/%*", "/proxy/https%3A%2F%2Fexample.com", true},
		{"/proxy/https%3A%2F%2F*", "/proxy/https%3A%2F%2Fexample.com", true},
	} {
		if got := matchEscapedPath(t, tc.pattern, tc.target); got != tc.want {
			t.Errorf("path %s with %s: got %t, want %t", tc.pattern, tc.target, got, tc.want)
		}
	}
}

// However a path is written, patterns with escapes must agree with the
// path that handlers use, which is the decoded path cleaned by path.Clean.
func TestMatchPathEscapedPatternAgreesWithHandlers(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(options ...string) string { return options[rng.IntN(len(options))] }

	// each adds nothing to the path once it is resolved
	noise := func() string {
		slash := func() string { return pick("/", "/", "%2f", "%2F") }
		dot := func() string { return pick(".", "%2e", "%2E") }
		switch rng.IntN(5) {
		case 0:
			return slash()
		case 1:
			return slash() + dot()
		case 2:
			return slash() + "x" + slash() + dot() + dot()
		case 3:
			return slash() + "x" + slash() + slash() + dot() + dot()
		default:
			return ""
		}
	}

	for range 5000 {
		// a path the pattern matches still does with noise in it
		for _, tc := range []struct {
			pattern  string
			segments []string
		}{
			{"/uploads/%*", []string{"uploads", "shell.php"}},
			{"/adm%20panel/*", []string{"adm%20panel", "tool.php"}},
			{"/a/adm%20panel/tool.php", []string{"a", "adm%20panel", "tool.php"}},
			{"/foo/%40*", []string{"foo", "%40x"}},
		} {
			var sb strings.Builder
			for i, segment := range tc.segments {
				if i == 0 {
					sb.WriteByte('/')
				}
				sb.WriteString(noise())
				sb.WriteString(pick("/", "%2F"))
				sb.WriteString(segment)
			}
			if target := sb.String(); !matchEscapedPath(t, tc.pattern, target) {
				t.Fatalf("path %s doesn't match %s", tc.pattern, target)
			}
		}

		// a path the pattern matches is really below its prefix
		var sb strings.Builder
		sb.WriteString("/ok")
		for range 1 + rng.IntN(6) {
			sb.WriteString(pick("/", "%2f", "%2F", "//"))
			sb.WriteString(pick("ok", "x", ".", "..", "%2e%2e", ".%2E", "%2e", ""))
		}
		target := sb.String()
		decoded := httptest.NewRequest(http.MethodGet, target, nil).URL.Path
		for _, pattern := range []string{"/ok/%*", "/ok/%*/*", "/ok/%6F*"} {
			if matchEscapedPath(t, pattern, target) && !strings.HasPrefix(path.Clean(decoded)+"/", "/ok/") {
				t.Fatalf("path %s matches %s, which is %s", pattern, target, path.Clean(decoded))
			}
		}
	}
}
