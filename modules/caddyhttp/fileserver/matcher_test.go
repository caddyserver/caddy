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

package fileserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/internal/filesystems"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/rewrite"
)

type testCase struct {
	path         string
	expectedPath string
	expectedType string
	matched      bool
}

func TestFileMatcher(t *testing.T) {
	// Windows doesn't like colons in files names
	isWindows := runtime.GOOS == "windows"
	if !isWindows {
		filename := "with:in-name.txt"
		f, err := os.Create("./testdata/" + filename)
		if err != nil {
			t.Fail()
			return
		}
		t.Cleanup(func() {
			os.Remove("./testdata/" + filename)
		})
		f.WriteString(filename)
		f.Close()
	}

	if err := os.WriteFile("./testdata/.env", []byte("SECRET=1"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Remove("./testdata/.env")
	})

	for i, tc := range []testCase{
		{
			path:         "/",
			expectedPath: "/",
			expectedType: "directory",
			matched:      true,
		},
		{
			path:         "/.env",
			expectedPath: "/.env",
			expectedType: "file",
			matched:      true,
		},
		{
			path:    "/.env/",
			matched: false,
		},
		{
			path:    "/.env/./",
			matched: false,
		},
		{
			path:         "/foo.txt",
			expectedPath: "/foo.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:    "/foo.txt/",
			matched: false,
		},
		{
			path:    "/foo.txt/./",
			matched: false,
		},
		{
			path:    "/foo.txt//",
			matched: false,
		},
		{
			path:         "/foodir/./",
			expectedPath: "/foodir/",
			expectedType: "directory",
			matched:      true,
		},
		{
			path:         "/foo.txt?a=b",
			expectedPath: "/foo.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/foodir",
			expectedPath: "/foodir/",
			expectedType: "directory",
			matched:      true,
		},
		{
			path:         "/foodir/",
			expectedPath: "/foodir/",
			expectedType: "directory",
			matched:      true,
		},
		{
			path:         "/foodir/foo.txt",
			expectedPath: "/foodir/foo.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:    "/missingfile.php",
			matched: false,
		},
		{
			path:         "ملف.txt", // the path file name is not escaped
			expectedPath: "/ملف.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         url.PathEscape("ملف.txt"), // singly-escaped path
			expectedPath: "/ملف.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         url.PathEscape(url.PathEscape("ملف.txt")), // doubly-escaped path
			expectedPath: "/%D9%85%D9%84%D9%81.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "./with:in-name.txt", // browsers send the request with the path as such
			expectedPath: "/with:in-name.txt",
			expectedType: "file",
			matched:      !isWindows,
		},
	} {
		fileMatcherTest(t, i, tc)
	}
}

func TestFileMatcherNonWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}

	// this is impossible to test on Windows, but tests a security patch for other platforms
	tc := testCase{
		path:         "/foodir/secr%5Cet.txt",
		expectedPath: "/foodir/secr\\et.txt",
		expectedType: "file",
		matched:      true,
	}

	f, err := os.Create(filepath.Join("testdata", strings.TrimPrefix(tc.expectedPath, "/")))
	if err != nil {
		t.Fatalf("could not create test file: %v", err)
	}
	defer f.Close()
	defer os.Remove(f.Name())

	fileMatcherTest(t, 0, tc)
}

func fileMatcherTest(t *testing.T, i int, tc testCase) {
	m := &MatchFile{
		fsmap:    &filesystems.FileSystemMap{},
		Root:     "./testdata",
		TryFiles: []string{"{http.request.uri.path}", "{http.request.uri.path}/"},
	}

	u, err := url.Parse(tc.path)
	if err != nil {
		t.Errorf("Test %d: parsing path: %v", i, err)
	}

	req := &http.Request{URL: u}
	repl := caddyhttp.NewTestReplacer(req)

	result, err := m.MatchWithError(req)
	if err != nil {
		t.Errorf("Test %d: unexpected error: %v", i, err)
	}
	if result != tc.matched {
		t.Errorf("Test %d: expected match=%t, got %t", i, tc.matched, result)
	}

	rel, ok := repl.Get("http.matchers.file.relative")
	if !ok && result {
		t.Errorf("Test %d: expected replacer value", i)
	}
	if !result {
		return
	}

	if rel != tc.expectedPath {
		t.Errorf("Test %d: actual path: %v, expected: %v", i, rel, tc.expectedPath)
	}

	fileType, _ := repl.Get("http.matchers.file.type")
	if fileType != tc.expectedType {
		t.Errorf("Test %d: actual file type: %v, expected: %v", i, fileType, tc.expectedType)
	}
}

func TestTryFilesRewriteEscapesMatchedPath(t *testing.T) {
	root := t.TempDir()

	tests := []struct {
		name           string
		requestTarget  string
		filename       string
		extraFiles     []string
		wantPath       string
		wantRequestURI string
		skipWindows    bool
	}{
		{
			name:           "question mark in path",
			requestTarget:  "/%3F.html",
			filename:       "?.html",
			wantPath:       "/?.html",
			wantRequestURI: "/%3F.html",
			skipWindows:    true,
		},
		{
			name:           "percent in path",
			requestTarget:  "/%25.html",
			filename:       "%.html",
			wantPath:       "/%.html",
			wantRequestURI: "/%25.html",
		},
		{
			name:           "encoded question mark remains percent-encoded",
			requestTarget:  "/%253F.html",
			filename:       "%3F.html",
			wantPath:       "/%3F.html",
			wantRequestURI: "/%253F.html",
		},
		{
			name:           "question mark in nested path",
			requestTarget:  "/nested/%3F.html",
			filename:       filepath.Join("nested", "?.html"),
			wantPath:       "/nested/?.html",
			wantRequestURI: "/nested/%3F.html",
			skipWindows:    true,
		},
		{
			name:           "encoded slash in filename does not conflict with nesting",
			requestTarget:  "/nested%252Ffile.html",
			filename:       "nested%2Ffile.html",
			extraFiles:     []string{filepath.Join("nested", "file.html")},
			wantPath:       "/nested%2Ffile.html",
			wantRequestURI: "/nested%252Ffile.html",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipWindows && runtime.GOOS == "windows" {
				t.Skip("Windows file names cannot contain question marks")
			}

			for _, name := range append([]string{tc.filename}, tc.extraFiles...) {
				filename := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
					t.Fatalf("creating test file parent directory: %v", err)
				}
				if err := os.WriteFile(filename, []byte(name), 0o600); err != nil {
					t.Fatalf("writing test file: %v", err)
				}
			}

			m := &MatchFile{
				fsmap:    &filesystems.FileSystemMap{},
				Root:     root,
				TryFiles: []string{"{http.request.uri.path}"},
			}
			req := httptest.NewRequest(http.MethodGet, "http://example.com"+tc.requestTarget, nil)
			repl := caddyhttp.NewTestReplacer(req)

			matched, err := m.MatchWithError(req)
			if err != nil {
				t.Fatalf("matching file: %v", err)
			}
			if !matched {
				t.Fatalf("expected request %s to match %s", tc.requestTarget, tc.filename)
			}

			rewrite.Rewrite{URI: "{http.matchers.file.relative}"}.Rewrite(req, repl)

			if req.URL.Path != tc.wantPath {
				t.Errorf("rewritten path = %q, want %q", req.URL.Path, tc.wantPath)
			}
			if req.RequestURI != tc.wantRequestURI {
				t.Errorf("rewritten request URI = %q, want %q", req.RequestURI, tc.wantRequestURI)
			}
			if req.URL.RawQuery != "" {
				t.Errorf("rewritten raw query = %q, want empty", req.URL.RawQuery)
			}
		})
	}
}

func TestPHPFileMatcher(t *testing.T) {
	for i, tc := range []struct {
		path         string
		expectedPath string
		expectedType string
		matched      bool
	}{
		{
			path:         "/index.php",
			expectedPath: "/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/index.php/somewhere",
			expectedPath: "/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/remote.php",
			expectedPath: "/remote.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/remote.php/somewhere",
			expectedPath: "/remote.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:    "/missingfile.php",
			matched: false,
		},
		{
			path:         "/notphp.php.txt",
			expectedPath: "/notphp.php.txt",
			expectedType: "file",
			matched:      true,
		},
		{
			path:    "/notphp.php.txt/",
			matched: false,
		},
		{
			path:         "/index.php/",
			expectedPath: "/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/index.php/somewhere/",
			expectedPath: "/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:    "/notphp.php.txt.suffixed",
			matched: false,
		},
		{
			path:         "/foo.php.php/index.php",
			expectedPath: "/foo.php.php/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/foo.php.php/",
			expectedPath: "/foo.php.php/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			path:         "/foo.php.php/./",
			expectedPath: "/foo.php.php/index.php",
			expectedType: "file",
			matched:      true,
		},
		{
			// See https://github.com/caddyserver/caddy/issues/3623
			path:         "/%E2%C3",
			expectedPath: "/%E2%C3",
			expectedType: "file",
			matched:      false,
		},
		{
			path:         "/index.php?path={path}&{query}",
			expectedPath: "/index.php",
			expectedType: "file",
			matched:      true,
		},
	} {
		m := &MatchFile{
			fsmap:     &filesystems.FileSystemMap{},
			Root:      "./testdata",
			TryFiles:  []string{"{http.request.uri.path}", "{http.request.uri.path}/index.php"},
			SplitPath: []string{".php"},
		}

		u, err := url.Parse(tc.path)
		if err != nil {
			t.Errorf("Test %d: parsing path: %v", i, err)
		}

		req := &http.Request{URL: u}
		repl := caddyhttp.NewTestReplacer(req)

		result, err := m.MatchWithError(req)
		if err != nil {
			t.Errorf("Test %d: unexpected error: %v", i, err)
		}
		if result != tc.matched {
			t.Errorf("Test %d: expected match=%t, got %t", i, tc.matched, result)
		}

		rel, ok := repl.Get("http.matchers.file.relative")
		if !ok && result {
			t.Errorf("Test %d: expected replacer value", i)
		}
		if !result {
			continue
		}

		if rel != tc.expectedPath {
			t.Errorf("Test %d: actual path: %v, expected: %v", i, rel, tc.expectedPath)
		}

		fileType, _ := repl.Get("http.matchers.file.type")
		if fileType != tc.expectedType {
			t.Errorf("Test %d: actual file type: %v, expected: %v", i, fileType, tc.expectedType)
		}
	}
}

// The remainder after a split isn't globbed, so glob characters in it must not stay escaped.
func TestSplitRemainderKeepsGlobCharacters(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.php"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	remainders := []string{"/a[b]", "/what?", "/2*3"}
	if runtime.GOOS != "windows" { // where backslashes are path separators
		remainders = append(remainders, `/a\b`, `/a\[b`)
	}
	for _, want := range remainders {
		m := &MatchFile{
			fsmap:     &filesystems.FileSystemMap{},
			Root:      root,
			TryFiles:  []string{"{http.request.uri.path}"},
			SplitPath: []string{".php"},
		}
		req := &http.Request{URL: &url.URL{Path: "/index.php" + want}}
		repl := caddyhttp.NewTestReplacer(req)
		if matched, err := m.MatchWithError(req); err != nil || !matched {
			t.Errorf("%s: matched=%t, error=%v", want, matched, err)
			continue
		}
		if got, _ := repl.Get("http.matchers.file.remainder"); got != want {
			t.Errorf("got remainder %q, want %q", got, want)
		}
	}
}

func TestFirstSplit(t *testing.T) {
	m := MatchFile{
		SplitPath: []string{".php"},
		fsmap:     &filesystems.FileSystemMap{},
	}
	actual, remainder := m.firstSplit("index.PHP/somewhere")
	expected := "index.PHP"
	expectedRemainder := "/somewhere"
	if actual != expected {
		t.Errorf("Expected split %s but got %s", expected, actual)
	}
	if remainder != expectedRemainder {
		t.Errorf("Expected remainder %s but got %s", expectedRemainder, remainder)
	}
}

var expressionTests = []struct {
	name              string
	expression        *caddyhttp.MatchExpression
	urlTarget         string
	httpMethod        string
	httpHeader        *http.Header
	wantErr           bool
	wantResult        bool
	clientCertificate []byte
	expectedPath      string
}{
	{
		name: "file error no args (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file()`,
		},
		urlTarget:  "https://example.com/foo.txt",
		wantResult: true,
	},
	{
		name: "file error bad try files (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({"try_file": ["bad_arg"]})`,
		},
		urlTarget: "https://example.com/foo",
		wantErr:   true,
	},
	{
		name: "file match short pattern index.php (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file("index.php")`,
		},
		urlTarget:  "https://example.com/foo",
		wantResult: true,
	},
	{
		name: "file match short pattern foo.txt (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({http.request.uri.path})`,
		},
		urlTarget:  "https://example.com/foo.txt",
		wantResult: true,
	},
	{
		name: "file match index.php (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({"root": "./testdata", "try_files": [{http.request.uri.path}, "/index.php"]})`,
		},
		urlTarget:  "https://example.com/foo",
		wantResult: true,
	},
	{
		name: "file match long pattern foo.txt (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({"root": "./testdata", "try_files": [{http.request.uri.path}]})`,
		},
		urlTarget:  "https://example.com/foo.txt",
		wantResult: true,
	},
	{
		name: "file match long pattern foo.txt with concatenation (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({"root": ".", "try_files": ["./testdata" + {http.request.uri.path}]})`,
		},
		urlTarget:  "https://example.com/foo.txt",
		wantResult: true,
	},
	{
		name: "file not match long pattern (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({"root": "./testdata", "try_files": [{http.request.uri.path}]})`,
		},
		urlTarget:  "https://example.com/nopenope.txt",
		wantResult: false,
	},
	{
		name: "file match long pattern foo.txt with try_policy (MatchFile)",
		expression: &caddyhttp.MatchExpression{
			Expr: `file({"root": "./testdata", "try_policy": "largest_size", "try_files": ["foo.txt", "large.txt"]})`,
		},
		urlTarget:    "https://example.com/",
		wantResult:   true,
		expectedPath: "/large.txt",
	},
}

func TestMatchExpressionMatch(t *testing.T) {
	for _, tst := range expressionTests {
		tc := tst
		t.Run(tc.name, func(t *testing.T) {
			caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			err := tc.expression.Provision(caddyCtx)
			if err != nil {
				if !tc.wantErr {
					t.Errorf("MatchExpression.Provision() error = %v, wantErr %v", err, tc.wantErr)
				}
				return
			}

			req := httptest.NewRequest(tc.httpMethod, tc.urlTarget, nil)
			if tc.httpHeader != nil {
				req.Header = *tc.httpHeader
			}
			repl := caddyhttp.NewTestReplacer(req)
			repl.Set("http.vars.root", "./testdata")
			ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
			req = req.WithContext(ctx)

			matches, err := tc.expression.MatchWithError(req)
			if err != nil {
				t.Errorf("MatchExpression.Match() error = %v", err)
				return
			}
			if matches != tc.wantResult {
				t.Errorf("MatchExpression.Match() expected to return '%t', for expression : '%s'", tc.wantResult, tc.expression.Expr)
			}

			if tc.expectedPath != "" {
				path, ok := repl.Get("http.matchers.file.relative")
				if !ok {
					t.Errorf("MatchExpression.Match() expected to return path '%s', but got none", tc.expectedPath)
				}
				if path != tc.expectedPath {
					t.Errorf("MatchExpression.Match() expected to return path '%s', but got '%s'", tc.expectedPath, path)
				}
			}
		})
	}
}

// try_policy first_exist_fallback is documented to match unconditionally,
// falling back to the last try_files entry when no earlier candidate exists.
// It must therefore match even when that last entry names a file that is not
// on disk. php_fastcgi relies on this: its generated rewrite route is the only
// step that normalizes r.URL.Path before the FastCGI transport reads it, so a
// matcher that fails here silently removes that normalization.
func TestFirstExistFallbackMatchesWhenFinalFileIsAbsent(t *testing.T) {
	for i, tc := range []struct {
		name         string
		tryFiles     []string
		policy       string
		path         string
		matched      bool
		expectedPath string
	}{
		{
			name:         "fallback matches although the final file is absent",
			tryFiles:     []string{"{http.request.uri.path}", "no-such-index.php"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/does-not-exist.php",
			matched:      true,
			expectedPath: "/no-such-index.php",
		},
		{
			name:     "fallback does not match a regular file with a trailing slash",
			tryFiles: []string{"{http.request.uri.path}"},
			policy:   tryPolicyFirstExistFallback,
			path:     "/foo.txt/",
			matched:  false,
		},
		{
			name:     "fallback does not match a regular file with a trailing dot segment",
			tryFiles: []string{"{http.request.uri.path}"},
			policy:   tryPolicyFirstExistFallback,
			path:     "/foo.txt/./",
			matched:  false,
		},
		{
			name:         "fallback still prefers an earlier candidate that exists",
			tryFiles:     []string{"{http.request.uri.path}", "no-such-index.php"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/foo.txt",
			matched:      true,
			expectedPath: "/foo.txt",
		},
		{
			name:         "fallback uses the final entry when it does exist",
			tryFiles:     []string{"{http.request.uri.path}", "index.php"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/does-not-exist.php",
			matched:      true,
			expectedPath: "/index.php",
		},
		{
			name:     "first_exist does NOT fall back",
			tryFiles: []string{"{http.request.uri.path}", "no-such-index.php"},
			policy:   tryPolicyFirstExist,
			path:     "/does-not-exist.php",
			matched:  false,
		},
		{
			name:     "empty policy behaves as first_exist",
			tryFiles: []string{"{http.request.uri.path}", "no-such-index.php"},
			policy:   "",
			path:     "/does-not-exist.php",
			matched:  false,
		},
		{
			name:         "fallback uses the final entry literally when its glob expands to nothing",
			tryFiles:     []string{"{http.request.uri.path}", "absent[0-9].php"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/does-not-exist.php",
			matched:      true,
			expectedPath: "/absent[0-9].php",
		},
		{
			name:     "first_exist does not use a pattern expanding to nothing literally",
			tryFiles: []string{"absent[0-9].txt"},
			policy:   tryPolicyFirstExist,
			path:     "/whatever",
			matched:  false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &MatchFile{
				fsmap:     &filesystems.FileSystemMap{},
				Root:      "./testdata",
				TryFiles:  tc.tryFiles,
				TryPolicy: tc.policy,
				SplitPath: []string{".php"},
			}

			u, err := url.Parse(tc.path)
			if err != nil {
				t.Fatalf("Test %d: parsing path: %v", i, err)
			}
			req := &http.Request{URL: u}
			repl := caddyhttp.NewTestReplacer(req)

			result, err := m.MatchWithError(req)
			if err != nil {
				t.Fatalf("Test %d: unexpected error: %v", i, err)
			}
			if result != tc.matched {
				t.Fatalf("Test %d: expected match=%t, got %t", i, tc.matched, result)
			}
			if !result {
				return
			}

			rel, _ := repl.Get("http.matchers.file.relative")
			if rel != tc.expectedPath {
				t.Errorf("Test %d: actual path: %v, expected: %v", i, rel, tc.expectedPath)
			}
		})
	}
}

func TestFileMatcherRejectsWindowsSeparators(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("backslash is a path separator only on Windows")
	}

	for _, policy := range []string{tryPolicyFirstExist, tryPolicyFirstExistFallback} {
		for _, requestTarget := range []string{
			"/foo.txt%5c",
			"/foo.txt%5C",
			`/foo.txt\`,
		} {
			t.Run(policy+requestTarget, func(t *testing.T) {
				m := &MatchFile{
					fsmap:     &filesystems.FileSystemMap{},
					Root:      "./testdata",
					TryFiles:  []string{"{http.request.uri.path}"},
					TryPolicy: policy,
				}
				req := httptest.NewRequest(http.MethodGet, requestTarget, nil)
				caddyhttp.NewTestReplacer(req)

				matched, err := m.MatchWithError(req)
				if err != nil {
					t.Fatal(err)
				}
				if matched {
					t.Fatal("separator-qualified regular file matched")
				}
			})
		}
	}
}

// Only the final entry of first_exist_fallback may be used without globbing.
// Every other policy must keep expanding patterns as globs, so a file whose
// literal name contains glob metacharacters is not matched by that name.
func TestLiteralGlobNameMatchesOnlyAsFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("globs are not evaluated on Windows")
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "lit[1].txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		tryFiles          []string
		policy            string
		path              string
		matched           bool
		expectedPath      string
		expectedRemainder string
	}{
		{tryFiles: []string{"lit[1].txt"}, policy: tryPolicyFirstExist, path: "/", matched: false},
		{tryFiles: []string{"lit[1].txt"}, policy: tryPolicyLargestSize, path: "/", matched: false},
		{tryFiles: []string{"lit[1].txt"}, policy: tryPolicySmallestSize, path: "/", matched: false},
		{tryFiles: []string{"lit[1].txt"}, policy: tryPolicyMostRecentlyMod, path: "/", matched: false},
		{
			tryFiles:     []string{"{http.request.uri.path}", "lit[1].txt"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/absent.txt",
			matched:      true,
			expectedPath: "/lit[1].txt",
		},
		{
			// only the final entry is used literally; earlier entries are
			// still globbed, so lit[1].txt is not matched by its literal name
			tryFiles:     []string{"lit[1].txt", "fallback.txt"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/",
			matched:      true,
			expectedPath: "/fallback.txt",
		},
		{
			tryFiles:          []string{"{http.request.uri.path}"},
			policy:            tryPolicyFirstExistFallback,
			path:              "/absent.php/extra",
			matched:           true,
			expectedPath:      "/absent.php",
			expectedRemainder: "/extra",
		},
		{
			// placeholder values are glob-escaped for expansion, but the
			// literal fallback must use the unescaped value
			tryFiles:     []string{"{http.request.uri.path}"},
			policy:       tryPolicyFirstExistFallback,
			path:         "/a[b].txt",
			matched:      true,
			expectedPath: "/a[b].txt",
		},
		{
			// the remainder must be unescaped too
			tryFiles:          []string{"{http.request.uri.path}"},
			policy:            tryPolicyFirstExistFallback,
			path:              "/absent.php/a[b]",
			matched:           true,
			expectedPath:      "/absent.php",
			expectedRemainder: "/a[b]",
		},
	} {
		m := &MatchFile{
			fsmap:     &filesystems.FileSystemMap{},
			Root:      root,
			TryFiles:  tc.tryFiles,
			TryPolicy: tc.policy,
			SplitPath: []string{".php"},
		}

		req := &http.Request{URL: &url.URL{Path: tc.path}}
		repl := caddyhttp.NewTestReplacer(req)

		result, err := m.MatchWithError(req)
		if err != nil {
			t.Fatalf("Test %d: unexpected error: %v", i, err)
		}
		if result != tc.matched {
			t.Fatalf("Test %d (%s): expected match=%t, got %t", i, tc.policy, tc.matched, result)
		}
		if !result {
			continue
		}

		rel, _ := repl.Get("http.matchers.file.relative")
		if rel != tc.expectedPath {
			t.Errorf("Test %d: actual path: %v, expected: %v", i, rel, tc.expectedPath)
		}
		rem, _ := repl.Get("http.matchers.file.remainder")
		if rem != tc.expectedRemainder {
			t.Errorf("Test %d: actual remainder: %v, expected: %v", i, rem, tc.expectedRemainder)
		}
	}
}

// An empty file is a valid candidate for the size policies: smallest_size
// must keep it once chosen, and largest_size must be able to choose it.
func TestSizePoliciesWithEmptyFiles(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"empty.txt": "",
		"small.txt": "x",
		"big.txt":   "xxxxx",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name         string
		tryFiles     []string
		policy       string
		expectedPath string
	}{
		{
			name:         "smallest_size keeps an empty file listed first",
			tryFiles:     []string{"empty.txt", "small.txt", "big.txt"},
			policy:       tryPolicySmallestSize,
			expectedPath: "/empty.txt",
		},
		{
			name:         "smallest_size chooses an empty file listed last",
			tryFiles:     []string{"big.txt", "small.txt", "empty.txt"},
			policy:       tryPolicySmallestSize,
			expectedPath: "/empty.txt",
		},
		{
			name:         "largest_size chooses the only file even if empty",
			tryFiles:     []string{"missing.txt", "empty.txt"},
			policy:       tryPolicyLargestSize,
			expectedPath: "/empty.txt",
		},
		{
			name:         "largest_size prefers a larger file after an empty one",
			tryFiles:     []string{"empty.txt", "big.txt", "small.txt"},
			policy:       tryPolicyLargestSize,
			expectedPath: "/big.txt",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &MatchFile{
				fsmap:     &filesystems.FileSystemMap{},
				Root:      root,
				TryFiles:  tc.tryFiles,
				TryPolicy: tc.policy,
			}

			req := &http.Request{URL: &url.URL{Path: "/"}}
			repl := caddyhttp.NewTestReplacer(req)

			result, err := m.MatchWithError(req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !result {
				t.Fatal("expected a match")
			}

			rel, _ := repl.Get("http.matchers.file.relative")
			if rel != tc.expectedPath {
				t.Errorf("actual path: %v, expected: %v", rel, tc.expectedPath)
			}
		})
	}
}

func BenchmarkFileMatcher(b *testing.B) {
	for _, bc := range []struct {
		name string
		path string
	}{
		{name: "existing file", path: "/index.php"},
		{name: "front controller", path: "/blog/my-post"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			m := &MatchFile{
				fsmap:     &filesystems.FileSystemMap{},
				Root:      "./testdata",
				TryFiles:  []string{"{http.request.uri.path}", "{http.request.uri.path}/index.php", "index.php"},
				TryPolicy: tryPolicyFirstExist,
				SplitPath: []string{".php"},
			}
			req := &http.Request{URL: &url.URL{Path: bc.path}}
			caddyhttp.NewTestReplacer(req)

			b.ReportAllocs()
			for b.Loop() {
				if ok, err := m.MatchWithError(req); !ok || err != nil {
					b.Fatalf("expected match, got %t, %v", ok, err)
				}
			}
		})
	}
}

func TestMatchFileIndexPlaceholder(t *testing.T) {
	for _, tc := range []struct {
		policy   string
		tryFiles []string
		want     int
	}{
		{"", []string{"foo.txt", "missing.txt"}, 0},
		{"", []string{"missing.txt", "foo.txt"}, 1},
		{"", []string{"missing.txt", "fo[o].txt"}, 1},
		{tryPolicyFirstExistFallback, []string{"missing.txt", "absent.txt"}, 1},
		{tryPolicyLargestSize, []string{"missing.txt", "foo.txt"}, 1},
		{tryPolicySmallestSize, []string{"missing.txt", "foo.txt"}, 1},
		{tryPolicyMostRecentlyMod, []string{"missing.txt", "foo.txt"}, 1},
	} {
		if runtime.GOOS == "windows" && strings.Contains(tc.tryFiles[1], "[") {
			continue
		}

		m := &MatchFile{
			fsmap:     &filesystems.FileSystemMap{},
			Root:      "./testdata",
			TryPolicy: tc.policy,
			TryFiles:  tc.tryFiles,
		}
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		repl := caddyhttp.NewTestReplacer(req)

		if ok, err := m.MatchWithError(req); !ok || err != nil {
			t.Errorf("%q %v: got match %t, error %v", tc.policy, tc.tryFiles, ok, err)
			continue
		}
		if got, _ := repl.Get("http.matchers.file.index"); got != tc.want {
			t.Errorf("%q %v: got index %v, want %d", tc.policy, tc.tryFiles, got, tc.want)
		}
	}
}

func TestFileMatcherDefaultGlobEscaping(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not permit literal wildcard characters in filenames")
	}
	for _, tc := range []struct{ literal, decoy string }{
		{"star*.txt", "star-decoy.txt"},
		{"question?.txt", "questionX.txt"},
		{"bracket[ab].txt", "bracketa.txt"},
		{`slash\*.txt`, `slash\-decoy.txt`},
	} {
		t.Run(tc.literal, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tc.decoy), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			m := MatchFile{
				fsmap:    &filesystems.FileSystemMap{},
				Root:     root,
				TryFiles: []string{"{http.request.uri.query.missing:-/" + tc.literal + "}"},
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			repl := caddyhttp.NewTestReplacer(req)
			if matched, err := m.MatchWithError(req); err != nil || matched {
				t.Fatalf("literal fallback matched wildcard decoy: (%v, %v)", matched, err)
			}
			if err := os.WriteFile(filepath.Join(root, tc.literal), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if matched, err := m.MatchWithError(req); err != nil || !matched {
				t.Fatalf("literal wildcard filename did not match: (%v, %v)", matched, err)
			}
			if got, _ := repl.Get("http.matchers.file.relative"); got != "/"+tc.literal {
				t.Errorf("selected file = %v; want /%s", got, tc.literal)
			}
		})
	}
}

func TestFileMatcherCELDefault(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	m := caddyhttp.MatchExpression{Expr: `file({"root":"./testdata", "try_files":[{http.request.uri.query.missing:-/foo.txt}]})`}
	if err := m.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	caddyhttp.NewTestReplacer(req)
	if matched, err := m.MatchWithError(req); err != nil || !matched {
		t.Fatalf("match=(%v,%v); want (true,nil)", matched, err)
	}
}

func TestFileMatcherDefaultsEscapeProviderGlobs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not evaluate glob expressions")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "private-decoy.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{
		`{http.request.header.X-File:-/fallback}`,
		`{missing:-{http.request.header.X-File}}`,
		`{missing:-/prefix/../{http.request.header.X-File}}`,
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-File", "private*.txt")
		caddyhttp.NewTestReplacer(req)
		m := MatchFile{fsmap: &filesystems.FileSystemMap{}, Root: root, TryFiles: []string{pattern}}
		if matched, err := m.MatchWithError(req); err != nil || matched {
			t.Fatalf("provider wildcard matched decoy with %q: (%v, %v)", pattern, matched, err)
		}
	}
}
