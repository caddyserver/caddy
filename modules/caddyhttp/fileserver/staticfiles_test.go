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
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/encode"
)

func TestFileHidden(t *testing.T) {
	for i, tc := range []struct {
		inputHide []string
		inputPath string
		expect    bool
	}{
		{
			inputHide: nil,
			inputPath: "",
			expect:    false,
		},
		{
			inputHide: []string{".gitignore"},
			inputPath: "/.gitignore",
			expect:    true,
		},
		{
			inputHide: []string{".git"},
			inputPath: "/.gitignore",
			expect:    false,
		},
		{
			inputHide: []string{"/.git"},
			inputPath: "/.gitignore",
			expect:    false,
		},
		{
			inputHide: []string{".git"},
			inputPath: "/.git",
			expect:    true,
		},
		{
			inputHide: []string{".git"},
			inputPath: "/.git/foo",
			expect:    true,
		},
		{
			inputHide: []string{".git"},
			inputPath: "/foo/.git/bar",
			expect:    true,
		},
		{
			inputHide: []string{"/prefix"},
			inputPath: "/prefix/foo",
			expect:    true,
		},
		{
			inputHide: []string{"/foo/*/bar"},
			inputPath: "/foo/asdf/bar",
			expect:    true,
		},
		{
			inputHide: []string{"*.txt"},
			inputPath: "/foo/bar.txt",
			expect:    true,
		},
		{
			inputHide: []string{"/foo/bar/*.txt"},
			inputPath: "/foo/bar/baz.txt",
			expect:    true,
		},
		{
			inputHide: []string{"/foo/bar/*.txt"},
			inputPath: "/foo/bar.txt",
			expect:    false,
		},
		{
			inputHide: []string{"/foo/bar/*.txt"},
			inputPath: "/foo/bar/index.html",
			expect:    false,
		},
		{
			inputHide: []string{"/foo"},
			inputPath: "/foo",
			expect:    true,
		},
		{
			inputHide: []string{"/foo"},
			inputPath: "/foobar",
			expect:    false,
		},
		{
			inputHide: []string{"first", "second"},
			inputPath: "/second",
			expect:    true,
		},
		{
			inputHide: []string{"/srv/Caddyfile"},
			inputPath: "/srv/caddyfile",
			expect:    true,
		},
		{
			inputHide: []string{"/srv/Caddyfile"},
			inputPath: "/SRV/CADDYFILE",
			expect:    true,
		},
		{
			inputHide: []string{"secretdir"},
			inputPath: "/SecretDir/p.txt",
			expect:    true,
		},
		{
			inputHide: []string{"/srv/secretdir"},
			inputPath: "/srv/SECRETDIR/p.txt",
			expect:    true,
		},
		{
			inputHide: []string{"/srv/public.txt.gz"},
			inputPath: "/srv/PUBLIC.TXT.gz",
			expect:    true,
		},
		{
			inputHide: []string{"secret"},
			inputPath: "/\u017Fecret",
			expect:    true,
		},
		{
			inputHide: []string{"kelvin"},
			inputPath: "/\u212Aelvin",
			expect:    true,
		},
		{
			inputHide: []string{"Secret"},
			inputPath: "/secrets",
			expect:    false,
		},
		{
			inputHide: []string{"/foo"},
			inputPath: "/FOOBAR",
			expect:    false,
		},
		{
			inputHide: []string{"*.secret"},
			inputPath: "/X.SECRET",
			expect:    false,
		},
	} {
		if runtime.GOOS == "windows" {
			if strings.HasPrefix(tc.inputPath, "/") {
				tc.inputPath, _ = filepath.Abs(tc.inputPath)
			}
			tc.inputPath = filepath.FromSlash(tc.inputPath)
			for i := range tc.inputHide {
				if strings.HasPrefix(tc.inputHide[i], "/") {
					tc.inputHide[i], _ = filepath.Abs(tc.inputHide[i])
				}
				tc.inputHide[i] = filepath.FromSlash(tc.inputHide[i])
			}
		}

		actual := fileHidden(tc.inputPath, tc.inputHide)
		if actual != tc.expect {
			t.Errorf("Test %d: Does %v hide %s? Got %t but expected %t",
				i, tc.inputHide, tc.inputPath, actual, tc.expect)
		}
	}
}

func TestRedirectEscapesPath(t *testing.T) {
	for _, tc := range []struct {
		name     string
		toPath   string
		rawQuery string
		want     string
	}{
		{
			name:   "decoded delimiters",
			toPath: `/../\github.com/?/../../`,
			want:   "/",
		},
		{
			name:   "leading slashes",
			toPath: "///github.com/path",
			want:   "/github.com/path",
		},
		{
			name:   "literal percent encoding",
			toPath: "/%2F/",
			want:   "/%252F/",
		},
		{
			name:     "query preserved",
			toPath:   "/dir/",
			rawQuery: "sort=name",
			want:     "/dir/?sort=name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			r.URL.RawQuery = tc.rawQuery
			w := httptest.NewRecorder()

			if err := redirect(w, r, tc.toPath); err != nil {
				t.Fatal(err)
			}
			got := w.Header().Get("Location")
			if got != tc.want {
				t.Fatalf("Location = %q, want %q", got, tc.want)
			}
		})
	}
}

// Win32 path normalization strips trailing dots and spaces, so Windows opens
// hidden files under these aliases; fileHidden relies on FastAbs normalizing alike.
func TestHideWindowsTrailingDotSpace(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Win32 path normalization only")
	}

	root := t.TempDir()
	for _, dir := range []string{"publicdir", "secretdir"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"Caddyfile", "public.txt", filepath.Join("publicdir", "p.txt"), filepath.Join("secretdir", "p.txt")} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	canonicalURIs := false
	fsrv := FileServer{
		Root:          root,
		Hide:          []string{"Caddyfile", filepath.Join(root, "secretdir")},
		CanonicalURIs: &canonicalURIs,
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := fsrv.Provision(ctx); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		path       string
		wantStatus int
	}{
		{path: "/public.txt.", wantStatus: http.StatusOK},
		{path: "/public.txt%20", wantStatus: http.StatusOK},
		{path: "/publicdir./p.txt", wantStatus: http.StatusOK},
		{path: "/Caddyfile.", wantStatus: http.StatusNotFound},
		{path: "/Caddyfile%20", wantStatus: http.StatusNotFound},
		{path: "/Caddyfile.%20..", wantStatus: http.StatusNotFound},
		{path: "/secretdir./p.txt", wantStatus: http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		w := httptest.NewRecorder()

		status := http.StatusOK
		if err := fsrv.ServeHTTP(w, r, nil); err != nil {
			he, ok := errors.AsType[caddyhttp.HandlerError](err)
			if !ok {
				t.Fatalf("Test %d (%s): unexpected error: %v", i, tc.path, err)
			}
			status = he.StatusCode
		}
		if status != tc.wantStatus {
			t.Errorf("Test %d (%s): expected status %d, got %d (body %q)", i, tc.path, tc.wantStatus, status, w.Body.String())
		}
	}
}

// Check to make sure that we don't serve ETag and Last-Modified headers
// for files with invalid modification times
func TestModTimeHeaders(t *testing.T) {
	check_validator_headers(time.Now(), true, t)
	check_validator_headers(time.Unix(0, 0), false, t)
	check_validator_headers(time.Unix(1, 0), false, t)
	check_validator_headers(time.Unix(2, 0), true, t)
}

func check_validator_headers(modTime time.Time, expect_headers bool, t *testing.T) {
	f := false
	fsrv := FileServer{
		Root:          "./testdata",
		CanonicalURIs: &f,
	}
	w := httptest.NewRecorder()
	r, err := http.NewRequest("GET", "/modtime.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	repl := caddy.NewReplacer()
	ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
	r = r.WithContext(ctx)

	ctx2, _ := caddy.NewContext(caddy.Context{Context: context.Background()}) // module will be nil by default
	fsrv.Provision(ctx2)

	path := "testdata/modtime.txt"
	os.Chtimes(path, modTime, modTime)

	fsrv.ServeHTTP(w, r, nil)

	if expect_headers {
		if w.Header().Get("ETag") == "" {
			t.Errorf("Didn't get ETag header for file with valid mod time %s", modTime)
		}
		if w.Header().Get("Last-Modified") == "" {
			t.Errorf("Didn't get Last-Modified header for file with valid mod time %s", modTime)
		}
	} else {
		if w.Header().Get("ETag") != "" {
			t.Errorf("Got ETag header for file with invalid mod time %s", modTime)
		}
		if w.Header().Get("Last-Modified") != "" {
			t.Errorf("Got Last-Modified header for file with invalid mod time %s", modTime)
		}
	}
}

// calculateEtag concatenates the base-36 mtime and size with no separator,
// so distinct (mtime, size) pairs can produce the same digit string and
// therefore the same ETag.
func TestCalculateEtagCollision(t *testing.T) {
	fileA := fakeFileInfo{size: 75, modTime: time.Unix(2, 0)}
	fileB := fakeFileInfo{size: 3, modTime: time.Unix(72, 2)}

	etagA := calculateEtag(fileA)
	etagB := calculateEtag(fileB)

	if etagA == etagB {
		t.Fatalf("etag collision: distinct files (size=%d mtime=%s) and (size=%d mtime=%s) both produced ETag %s",
			fileA.size, fileA.modTime, fileB.size, fileB.modTime, etagA)
	}
}

type fakeFileInfo struct {
	size    int64
	modTime time.Time
}

func (f fakeFileInfo) Name() string       { return "fake" }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return 0 }
func (f fakeFileInfo) ModTime() time.Time { return f.modTime }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func TestPrecompressedRangeResponse(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "range.txt"), []byte("original response body"), 0o600); err != nil {
		t.Fatal(err)
	}

	sidecar := gzipBytes(t, []byte("original response body"))
	if err := os.WriteFile(filepath.Join(root, "range.txt.gz"), sidecar, 0o600); err != nil {
		t.Fatal(err)
	}

	fsrv := FileServer{
		Root:               root,
		CanonicalURIs:      new(bool),
		PrecompressedOrder: []string{"gzip"},
	}

	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	if err := fsrv.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	fsrv.precompressors = map[string]encode.Precompressed{
		"gzip": testPrecompressed{encoding: "gzip", suffix: ".gz"},
	}

	t.Run("full response", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := newPrecompressedRequest(t, "/range.txt")
		r.Header.Set("Accept-Encoding", "gzip")

		if err := fsrv.ServeHTTP(w, r, nil); err != nil {
			t.Fatal(err)
		}

		if got := w.Code; got != http.StatusOK {
			t.Fatalf("status = %d, want %d", got, http.StatusOK)
		}
		if got := w.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		if got := w.Header().Get("Content-Length"); got != fmt.Sprintf("%d", len(sidecar)) {
			t.Fatalf("Content-Length = %q, want %d", got, len(sidecar))
		}
		if got := w.Header().Get("Vary"); got != "Accept-Encoding" {
			t.Fatalf("Vary = %q, want Accept-Encoding", got)
		}
		if got := w.Body.Bytes(); !bytes.Equal(got, sidecar) {
			t.Fatalf("body len = %d, want len = %d", len(got), len(sidecar))
		}
	})

	t.Run("range response", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := newPrecompressedRequest(t, "/range.txt")
		r.Header.Set("Accept-Encoding", "gzip")
		r.Header.Set("Range", "bytes=2-5")

		if err := fsrv.ServeHTTP(w, r, nil); err != nil {
			t.Fatal(err)
		}

		if got := w.Code; got != http.StatusPartialContent {
			t.Fatalf("status = %d, want %d", got, http.StatusPartialContent)
		}
		if got := w.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		wantContentRange := fmt.Sprintf("bytes 2-5/%d", len(sidecar))
		if got := w.Header().Get("Content-Range"); got != wantContentRange {
			t.Fatalf("Content-Range = %q, want %q", got, wantContentRange)
		}
		if got := w.Header().Get("Content-Length"); got != "4" {
			t.Fatalf("Content-Length = %q, want 4", got)
		}
		if got := w.Header().Get("Vary"); got != "Accept-Encoding" {
			t.Fatalf("Vary = %q, want Accept-Encoding", got)
		}
		if got, want := w.Body.Bytes(), sidecar[2:6]; !bytes.Equal(got, want) {
			t.Fatalf("body = %x, want %x", got, want)
		}
	})
}

// Only responses with the precompressed file may have its headers.
func TestPrecompressedHeaders(t *testing.T) {
	root := t.TempDir()
	body := []byte("original response body")
	sidecar := gzipBytes(t, body)
	for name, content := range map[string][]byte{"f.txt": body, "f.txt.gz": sidecar, "g.txt": body, "g.txt.gz": sidecar} {
		if err := os.WriteFile(filepath.Join(root, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a directory can't be read as an etag file
	if err := os.Mkdir(filepath.Join(root, "g.txt.gz.etag"), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name          string
		method        string // default: GET
		target        string // default: /f.txt
		header, value string
		statusCode    caddyhttp.WeakString
		encoding      string // set by an earlier handler
		expectedCode  int
		expectSidecar bool
	}{
		{name: "GET", expectedCode: 200, expectSidecar: true},
		{name: "HEAD", method: http.MethodHead, expectedCode: 200, expectSidecar: true},
		{name: "status override", statusCode: "404", expectedCode: 404, expectSidecar: true},
		{name: "earlier encoding", encoding: "br", expectedCode: 200, expectSidecar: true},
		{name: "method not allowed", method: http.MethodPost, expectedCode: 405},
		{name: "invalid status override", target: "/f.txt?code=abc", statusCode: "{http.request.uri.query.code}", expectedCode: 500},
		{name: "unreadable etag file", target: "/g.txt", expectedCode: 500},
		{name: "failed precondition", header: "If-Match", value: `"other"`, expectedCode: 412},
		{name: "failed precondition with status override", header: "If-Match", value: `"other"`, statusCode: "200", expectedCode: 200},
		{name: "not modified", header: "If-None-Match", value: "*", expectedCode: 304},
		{name: "unsatisfiable range", header: "Range", value: "bytes=1000-2000", expectedCode: 416},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			fsrv := FileServer{
				Root:               root,
				CanonicalURIs:      new(bool),
				PrecompressedOrder: []string{"gzip"},
				EtagFileExtensions: []string{".etag"},
				StatusCode:         tc.statusCode,
			}
			if err := fsrv.Provision(ctx); err != nil {
				t.Fatal(err)
			}
			fsrv.precompressors = map[string]encode.Precompressed{
				"gzip": testPrecompressed{encoding: "gzip", suffix: ".gz"},
			}

			r := newPrecompressedRequest(t, cmp.Or(tc.target, "/f.txt"))
			r.Method = cmp.Or(tc.method, http.MethodGet)
			r.Header.Set("Accept-Encoding", "gzip")
			if tc.header != "" {
				r.Header.Set(tc.header, tc.value)
			}
			w := httptest.NewRecorder()
			if tc.encoding != "" {
				w.Header().Set("Content-Encoding", tc.encoding)
			}
			code := http.StatusInternalServerError // for errors without a status
			if err := fsrv.ServeHTTP(w, r, nil); err == nil {
				code = w.Code
			} else if herr, ok := errors.AsType[caddyhttp.HandlerError](err); ok {
				code = herr.StatusCode
			}
			if code != tc.expectedCode {
				t.Errorf("expected status %d, got %d", tc.expectedCode, code)
			}

			var encoding, length string
			if tc.expectSidecar {
				encoding, length = "gzip", strconv.Itoa(len(sidecar))
			}
			if actual := w.Header().Get("Content-Encoding"); actual != encoding {
				t.Errorf("expected Content-Encoding %q, got %q", encoding, actual)
			}
			if actual := w.Header().Get("Content-Length"); actual != length {
				t.Errorf("expected Content-Length %q, got %q", length, actual)
			}
		})
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newPrecompressedRequest(t *testing.T, target string) *http.Request {
	t.Helper()

	r := httptest.NewRequest(http.MethodGet, target, nil)
	repl := caddy.NewReplacer()
	ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
	return r.WithContext(ctx)
}

type testPrecompressed struct {
	encoding string
	suffix   string
}

func (p testPrecompressed) AcceptEncoding() string {
	return p.encoding
}

func (p testPrecompressed) Suffix() string {
	return p.suffix
}

// A path below a regular file does not exist, so it is a 404 that pass_thru
// falls through, while a path containing a NUL byte is malformed and is a 400.
func TestServeHTTPStatErrors(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	fsrv := FileServer{Root: root}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := fsrv.Provision(ctx); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		path       string
		passThru   bool
		wantStatus int
		wantNext   bool
	}{
		{path: "/file.txt/child", wantStatus: http.StatusNotFound},
		{path: "/file.txt/child", passThru: true, wantNext: true},
		{path: "/file.txt%00", wantStatus: http.StatusBadRequest},
	} {
		fsrv.PassThru = tc.passThru
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		var calledNext bool
		next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			calledNext = true
			return nil
		})

		err := fsrv.ServeHTTP(httptest.NewRecorder(), r, next)
		if tc.wantNext {
			if err != nil || !calledNext {
				t.Errorf("Test %d: expected the next handler, got called=%t err=%v", i, calledNext, err)
			}
			continue
		}
		if he, ok := errors.AsType[caddyhttp.HandlerError](err); !ok || he.StatusCode != tc.wantStatus {
			t.Errorf("Test %d: expected status %d, got %v", i, tc.wantStatus, err)
		}
	}
}

// A trailing slash denotes a directory, so path matchers don't treat
// "/secret.env/" as "*.env"; the file server must not serve the file either.
func TestServeHTTPTrailingSlashOnFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret.env"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.env.gz"), gzipBytes(t, []byte("secret")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dir", "index.html"), []byte("index"), 0o600); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		path           string
		canonical      bool
		acceptEncoding string
		passThru       bool
		wantStatus     int
		wantLocation   string
		wantNext       bool
	}{
		{path: "/secret.env", wantStatus: http.StatusOK},
		{path: "/secret.env/", wantStatus: http.StatusNotFound},
		{path: "/secret.env/./", wantStatus: http.StatusNotFound},
		{path: "/secret.env//", wantStatus: http.StatusNotFound},
		{path: "/secret.env%2F", wantStatus: http.StatusNotFound},
		{path: "/secret.env%5c", wantStatus: http.StatusNotFound},
		{path: "/secret.env%5C", wantStatus: http.StatusNotFound},
		{path: `/secret.env\`, wantStatus: http.StatusNotFound},
		{path: "/secret.env%5c", canonical: true, wantStatus: http.StatusNotFound},
		{path: "/secret.env%5C", canonical: true, wantStatus: http.StatusNotFound},
		{path: `/secret.env\`, canonical: true, wantStatus: http.StatusNotFound},
		{path: "/secret.env/", acceptEncoding: "gzip", wantStatus: http.StatusNotFound},
		{path: "/secret.env/", passThru: true, wantNext: true},
		{path: "/secret.env/", canonical: true, wantStatus: http.StatusPermanentRedirect, wantLocation: "/secret.env"},
		{path: "/dir/", wantStatus: http.StatusOK},
		{path: "/dir", wantStatus: http.StatusOK},
		{path: "/dir/index.html/", wantStatus: http.StatusNotFound},
	} {
		fsrv := FileServer{
			Root:               root,
			CanonicalURIs:      &tc.canonical,
			PassThru:           tc.passThru,
			PrecompressedOrder: []string{"gzip"},
		}
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		if err := fsrv.Provision(ctx); err != nil {
			t.Fatal(err)
		}
		fsrv.precompressors = map[string]encode.Precompressed{
			"gzip": testPrecompressed{encoding: "gzip", suffix: ".gz"},
		}

		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.Header.Set("Accept-Encoding", tc.acceptEncoding)
		reqCtx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
		reqCtx = context.WithValue(reqCtx, caddyhttp.OriginalRequestCtxKey, *r)
		r = r.WithContext(reqCtx)

		var calledNext bool
		next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			calledNext = true
			return nil
		})

		w := httptest.NewRecorder()
		err := fsrv.ServeHTTP(w, r, next)
		cancel()

		if tc.wantNext {
			if err != nil || !calledNext {
				t.Errorf("Test %d (%s): expected the next handler, got called=%t err=%v", i, tc.path, calledNext, err)
			}
			continue
		}
		status := w.Code
		if he, ok := errors.AsType[caddyhttp.HandlerError](err); ok {
			status = he.StatusCode
		} else if err != nil {
			t.Errorf("Test %d (%s): unexpected error: %v", i, tc.path, err)
			continue
		}
		if status != tc.wantStatus {
			t.Errorf("Test %d (%s): expected status %d, got %d", i, tc.path, tc.wantStatus, status)
		}
		if got := w.Header().Get("Location"); got != tc.wantLocation {
			t.Errorf("Test %d (%s): expected Location %q, got %q", i, tc.path, tc.wantLocation, got)
		}
	}
}

func TestRedirectEscapesBackslash(t *testing.T) {
	for i, tc := range []struct {
		toPath string
		query  string
		want   string
	}{
		{toPath: `/\evil.com/`, want: "/%5Cevil.com/"},
		{toPath: `/\\evil.com/`, want: "/%5C%5Cevil.com/"},
		{toPath: `/\evil.com/`, query: "x=1", want: "/%5Cevil.com/?x=1"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/?"+tc.query, nil)
		w := httptest.NewRecorder()
		if err := redirect(w, r, tc.toPath); err != nil {
			t.Fatal(err)
		}
		if got := w.Header().Get("Location"); got != tc.want {
			t.Errorf("Test %d (%s): expected Location %q, got %q", i, tc.toPath, tc.want, got)
		}
	}
}

// The trailing separator of a filesystem root such as "/" or `C:\` must be
// kept, else `C:` resolves to the current directory of the drive.
func TestServeHTTPFilesystemRoot(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	volume := filepath.VolumeName(wd)
	// top-level directory leading to wd, listed only if the root is served
	topDir := strings.Split(strings.TrimPrefix(wd[len(volume):], separator), separator)[0]

	roots := []string{volume + separator}
	if runtime.GOOS == "windows" {
		roots = append(roots, separator)
	}
	for _, root := range roots {
		t.Run(root, func(t *testing.T) {
			fsrv := FileServer{Root: root, Browse: &Browse{}}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			if err := fsrv.Provision(ctx); err != nil {
				t.Fatal(err)
			}

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			reqCtx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
			reqCtx = context.WithValue(reqCtx, caddyhttp.OriginalRequestCtxKey, *r)
			r = r.WithContext(reqCtx)
			r.Header.Set("Accept", "application/json")
			w := httptest.NewRecorder()
			if err := fsrv.ServeHTTP(w, r, nil); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
			}

			var items []struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
				t.Fatal(err)
			}
			for _, item := range items {
				if strings.TrimSuffix(item.Name, "/") == topDir {
					return
				}
			}
			t.Errorf("listing of %q doesn't contain %q: %s", root, topDir, w.Body.String())
		})
	}
}

func TestPreferPrecompressedWithoutBase(t *testing.T) {
	root := t.TempDir()
	helloGZ := gzipBytes(t, []byte("hello compressed world"))
	if err := os.WriteFile(filepath.Join(root, "hello.txt.gz"), helloGZ, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.txt.gz"), gzipBytes(t, []byte("secret")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	indexGZ := gzipBytes(t, []byte("<h1>index</h1>"))
	if err := os.WriteFile(filepath.Join(root, "dir", "index.html.gz"), indexGZ, 0o600); err != nil {
		t.Fatal(err)
	}

	newReq := func(method, target, acceptEncoding string) *http.Request {
		r := httptest.NewRequest(method, target, nil)
		if acceptEncoding != "" {
			r.Header.Set("Accept-Encoding", acceptEncoding)
		}
		reqCtx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
		reqCtx = context.WithValue(reqCtx, caddyhttp.OriginalRequestCtxKey, *r)
		return r.WithContext(reqCtx)
	}

	newServer := func(prefer bool, canonical *bool, passThru bool) *FileServer {
		fsrv := &FileServer{
			Root:                root,
			Hide:                []string{"secret.txt"},
			CanonicalURIs:       canonical,
			PassThru:            passThru,
			PrecompressedOrder:  []string{"gzip"},
			PreferPrecompressed: prefer,
		}
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		t.Cleanup(cancel)
		if err := fsrv.Provision(ctx); err != nil {
			t.Fatal(err)
		}
		fsrv.precompressors = map[string]encode.Precompressed{
			"gzip": testPrecompressed{encoding: "gzip", suffix: ".gz"},
		}
		return fsrv
	}

	t.Run("disabled by default returns 404 without base file", func(t *testing.T) {
		fsrv := newServer(false, nil, false)
		w := httptest.NewRecorder()
		err := fsrv.ServeHTTP(w, newReq(http.MethodGet, "/hello.txt", "gzip"), nil)
		if he, ok := errors.AsType[caddyhttp.HandlerError](err); !ok || he.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404, got %v", err)
		}
	})

	t.Run("serves precompressed file without base file", func(t *testing.T) {
		fsrv := newServer(true, nil, false)
		w := httptest.NewRecorder()
		if err := fsrv.ServeHTTP(w, newReq(http.MethodGet, "/hello.txt", "gzip"), nil); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got := w.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
			t.Fatalf("Content-Type = %q, want text/plain*", got)
		}
		if got := w.Header().Get("Content-Length"); got != fmt.Sprintf("%d", len(helloGZ)) {
			t.Fatalf("Content-Length = %q, want %d", got, len(helloGZ))
		}
		if !bytes.Equal(w.Body.Bytes(), helloGZ) {
			t.Fatalf("body mismatch")
		}
	})

	t.Run("head and range requests", func(t *testing.T) {
		fsrv := newServer(true, nil, false)

		hw := httptest.NewRecorder()
		if err := fsrv.ServeHTTP(hw, newReq(http.MethodHead, "/hello.txt", "gzip"), nil); err != nil {
			t.Fatal(err)
		}
		if hw.Code != http.StatusOK || hw.Body.Len() != 0 {
			t.Fatalf("HEAD status=%d bodyLen=%d", hw.Code, hw.Body.Len())
		}

		rr := newReq(http.MethodGet, "/hello.txt", "gzip")
		rr.Header.Set("Range", "bytes=0-3")
		rw := httptest.NewRecorder()
		if err := fsrv.ServeHTTP(rw, rr, nil); err != nil {
			t.Fatal(err)
		}
		if rw.Code != http.StatusPartialContent || !bytes.Equal(rw.Body.Bytes(), helloGZ[:4]) {
			t.Fatalf("Range status=%d body=%x want %x", rw.Code, rw.Body.Bytes(), helloGZ[:4])
		}
	})

	t.Run("unaccepted encoding returns 404 or falls through", func(t *testing.T) {
		fsrv := newServer(true, nil, false)
		err := fsrv.ServeHTTP(httptest.NewRecorder(), newReq(http.MethodGet, "/hello.txt", ""), nil)
		if he, ok := errors.AsType[caddyhttp.HandlerError](err); !ok || he.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404, got %v", err)
		}

		fsrvPass := newServer(true, nil, true)
		var called bool
		next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			called = true
			return nil
		})
		if err := fsrvPass.ServeHTTP(httptest.NewRecorder(), newReq(http.MethodGet, "/hello.txt", "br"), next); err != nil || !called {
			t.Fatalf("expected pass_thru next call, called=%v err=%v", called, err)
		}
	})

	t.Run("directory index and canonical redirect", func(t *testing.T) {
		fsrv := newServer(true, nil, false)

		wRedir := httptest.NewRecorder()
		if err := fsrv.ServeHTTP(wRedir, newReq(http.MethodGet, "/dir", "gzip"), nil); err != nil {
			t.Fatal(err)
		}
		if wRedir.Code != http.StatusPermanentRedirect || wRedir.Header().Get("Location") != "/dir/" {
			t.Fatalf("redirect status=%d loc=%q", wRedir.Code, wRedir.Header().Get("Location"))
		}

		wIdx := httptest.NewRecorder()
		if err := fsrv.ServeHTTP(wIdx, newReq(http.MethodGet, "/dir/", "gzip"), nil); err != nil {
			t.Fatal(err)
		}
		if wIdx.Code != http.StatusOK || !bytes.Equal(wIdx.Body.Bytes(), indexGZ) {
			t.Fatalf("index status=%d body mismatch", wIdx.Code)
		}
		if got := wIdx.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
			t.Fatalf("Content-Type = %q, want text/html*", got)
		}
	})

	t.Run("respects hidden files and trailing slash", func(t *testing.T) {
		fsrv := newServer(true, new(bool), false)

		err := fsrv.ServeHTTP(httptest.NewRecorder(), newReq(http.MethodGet, "/secret.txt", "gzip"), nil)
		if he, ok := errors.AsType[caddyhttp.HandlerError](err); !ok || he.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for hidden file, got %v", err)
		}

		err = fsrv.ServeHTTP(httptest.NewRecorder(), newReq(http.MethodGet, "/hello.txt/", "gzip"), nil)
		if he, ok := errors.AsType[caddyhttp.HandlerError](err); !ok || he.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for trailing slash on file, got %v", err)
		}
	})
}
