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
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/internal/filesystems"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/encode"
)

const (
	// directories in the tree of newAppDirsTree
	testDataHome   = "home/.local/share"
	testConfigHome = "home/.config"
	testDataDir    = testDataHome + "/caddy"
	testConfigDir  = testConfigHome + "/caddy"

	// request paths if "home" is the root
	testKeyURI      = "/.local/share/caddy/certificates/site.key"
	testAutosaveURI = "/.config/caddy/autosave.json"
)

// newAppDirsTree returns a temporary directory and makes Caddy use a data and a
// config directory in it, which do not exist until writeAppDirs is called.
func newAppDirsTree(tb testing.TB) string {
	tb.Helper()
	base := tb.TempDir()
	tb.Setenv("XDG_DATA_HOME", testPath(base, testDataHome))
	tb.Setenv("XDG_CONFIG_HOME", testPath(base, testConfigHome))
	writeTestFiles(tb, base, "home/pub.txt", "site/pub.txt", "site/caddy/pub.txt", "site/dl/caddy")
	return base
}

func writeAppDirs(tb testing.TB, base string) {
	tb.Helper()
	writeTestFiles(tb, base,
		testDataDir+"/certificates/site.key",
		testDataDir+"/certificates/site.key.gz",
		testDataDir+"/pki/authorities/local/root.crt",
		testConfigDir+"/autosave.json",
	)
}

func writeTestFiles(tb testing.TB, base string, names ...string) {
	tb.Helper()
	for _, name := range names {
		path := testPath(base, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
}

// makeTestLink creates a link in base. A target with a leading slash is in base
// too, any other is relative to the link. Windows needs to know whether a link
// leads to a directory, so the target should exist.
func makeTestLink(tb testing.TB, base, name, target string) {
	tb.Helper()
	if after, ok := strings.CutPrefix(target, "/"); ok {
		target = testPath(base, after)
	}
	path := testPath(base, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		tb.Skipf("symlinks are not supported: %v", err)
	}
}

// testPath returns the path of the slash-separated name in base. Unlike
// filepath.Join, it does not clean the name.
func testPath(base, name string) string {
	return base + separator + filepath.FromSlash(name)
}

func provisionTestServer(tb testing.TB, fsrv *FileServer) *FileServer {
	tb.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	tb.Cleanup(cancel)
	if err := fsrv.Provision(ctx); err != nil {
		tb.Fatal(err)
	}
	fsrv.logger = zap.NewNop()
	return fsrv
}

func newTestRequest(method, uri string) *http.Request {
	r := httptest.NewRequest(method, uri, nil)
	ctx := context.WithValue(r.Context(), caddyhttp.VarsCtxKey, make(map[string]any))
	ctx = context.WithValue(ctx, caddyhttp.OriginalRequestCtxKey, *r)
	r = r.WithContext(ctx)
	caddyhttp.NewTestReplacer(r)
	return r
}

// serveTestRequest returns the response to r. An error becomes its status, and
// calling the next handler becomes 418.
func serveTestRequest(tb testing.TB, fsrv *FileServer, r *http.Request) *httptest.ResponseRecorder {
	tb.Helper()
	w := httptest.NewRecorder()
	err := fsrv.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusTeapot)
		return nil
	}))
	if handlerErr, ok := errors.AsType[caddyhttp.HandlerError](err); ok {
		w.WriteHeader(handlerErr.StatusCode)
	} else if err != nil {
		tb.Errorf("%s %s: unexpected error: %v", r.Method, r.URL, err)
	}
	return w
}

func expectStatus(tb testing.TB, fsrv *FileServer, uri string, want int) {
	tb.Helper()
	if got := serveTestRequest(tb, fsrv, newTestRequest(http.MethodGet, uri)).Code; got != want {
		tb.Errorf("root %s: GET %s: status = %d, want %d", fsrv.Root, uri, got, want)
	}
}

func TestAppDirsInRoot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		link   string // created if not empty, and leads to linkTo
		linkTo string
		root   string
		uri    string
		want   int
	}{
		{name: "root contains the data directory", root: "home", uri: testKeyURI, want: http.StatusNotFound},
		{name: "root contains the config directory", root: "home", uri: testAutosaveURI, want: http.StatusNotFound},
		{name: "root is far above", root: ".", uri: "/home" + testKeyURI, want: http.StatusNotFound},
		{name: "other file in that root", root: "home", uri: "/pub.txt", want: http.StatusOK},

		{name: "root is the data directory", root: testDataDir, uri: "/certificates/site.key", want: http.StatusNotFound},
		{name: "root is the config directory", root: testConfigDir, uri: "/autosave.json", want: http.StatusNotFound},
		{name: "root has a trailing slash", root: testDataDir + "/", uri: "/certificates/site.key", want: http.StatusNotFound},
		{name: "root is inside of the data directory", root: testDataDir + "/pki/authorities/local", uri: "/root.crt", want: http.StatusOK},

		{name: "root links to a parent", link: "www", linkTo: "/home", root: "www", uri: testKeyURI, want: http.StatusNotFound},
		{name: "root links to the data directory", link: "www/caddy", linkTo: "/" + testDataDir, root: "www/caddy", uri: "/certificates/site.key", want: http.StatusNotFound},
		{name: "link in root to a parent", link: "site/link", linkTo: "/home", root: "site", uri: "/link" + testKeyURI, want: http.StatusNotFound},
		{name: "link in root to the data directory", link: "site/link/caddy", linkTo: "/" + testDataDir, root: "site", uri: "/link/caddy/certificates/site.key", want: http.StatusNotFound},

		// these are considered to be deliberate
		{name: "root is a renamed link to the data directory", link: "www", linkTo: "/" + testDataDir, root: "www", uri: "/certificates/site.key", want: http.StatusOK},
		{name: "renamed link in root to the data directory", link: "site/link", linkTo: "/" + testDataDir, root: "site", uri: "/link/certificates/site.key", want: http.StatusOK},
		{name: "link in root to a file", link: "site/root.crt", linkTo: "/" + testDataDir + "/pki/authorities/local/root.crt", root: "site", uri: "/root.crt", want: http.StatusOK},

		{name: "unrelated directory with the name", root: "site", uri: "/caddy/pub.txt", want: http.StatusOK},
		{name: "unrelated root with the name", root: "site/caddy", uri: "/pub.txt", want: http.StatusOK},
		{name: "unrelated file with the name", root: "site", uri: "/dl/caddy", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := newAppDirsTree(t)
			writeAppDirs(t, base)
			if tc.link != "" {
				makeTestLink(t, base, tc.link, tc.linkTo)
			}

			root := testPath(base, tc.root)
			expectStatus(t, provisionTestServer(t, &FileServer{Root: root}), tc.uri, tc.want)

			// the root directive of the Caddyfile sets a variable
			r := newTestRequest(http.MethodGet, tc.uri)
			caddyhttp.SetVar(r.Context(), "root", root)
			if got := serveTestRequest(t, provisionTestServer(t, &FileServer{}), r).Code; got != tc.want {
				t.Errorf("root from a variable: status = %d, want %d", got, tc.want)
			}
		})
	}
}

// caddy.FastAbs caches the working directory, so the test cannot change it, and
// takes directories around it for those of Caddy instead.
func TestAppDirsContain(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	parent, wdName := filepath.Split(wd)
	top := filepath.VolumeName(wd) + separator

	for i, tc := range []struct {
		dir      string
		root     string
		filename string
		want     bool
	}{
		{dir: wd, root: ".", filename: ".", want: true},
		{dir: wd, root: ".", filename: "appdirs.go", want: true},
		{dir: wd, root: "..", filename: filepath.Join("..", wdName, "appdirs.go"), want: true},
		{dir: wd, root: top, filename: filepath.Join(wd, "appdirs.go"), want: true},
		{dir: wd, root: "testdata", filename: filepath.Join("testdata", "foo.txt"), want: false},

		{dir: parent, root: "..", filename: filepath.Join("..", wdName, "appdirs.go"), want: true},
		{dir: parent, root: ".", filename: "appdirs.go", want: false},
		{dir: top, root: top, filename: filepath.Join(wd, "appdirs.go"), want: true},

		{dir: "testdata", root: ".", filename: filepath.Join("testdata", "foo.txt"), want: true},
		{dir: "testdata", root: wd, filename: filepath.Join(wd, "testdata", "foo.txt"), want: true},
		{dir: "testdata", root: wd, filename: filepath.Join(wd, "appdirs.go"), want: false},
	} {
		info, err := os.Stat(tc.filename)
		if err != nil {
			t.Fatal(err)
		}
		if got := newAppDirs(tc.dir).contain(filesystems.OsFS{}, tc.root, tc.filename, info); got != tc.want {
			t.Errorf("Test %d (directory %s, root %s, file %s): got %t, want %t", i, tc.dir, tc.root, tc.filename, got, tc.want)
		}
	}
}

// If the data directory is a link, its real name has to be recognized too.
func TestAppDirsLinkedDataDir(t *testing.T) {
	for _, tc := range []struct {
		name  string
		links [][2]string // names and their targets
	}{
		{name: "absolute", links: [][2]string{{testDataDir, "/vol/real"}}},
		{name: "relative", links: [][2]string{{testDataDir, "../../../vol/real"}}},
		{name: "two links", links: [][2]string{{"link", "/vol/real"}, {testDataDir, "/link"}}},
		{name: "two links, trailing slash", links: [][2]string{{"link", "/vol/real"}, {testDataDir, "/link/"}}},
		{name: "relative to a linked parent", links: [][2]string{{"disk/link", "/vol/real"}, {"disk/share/caddy", "../link"}, {testDataHome, "/disk/share"}}},
		{name: "linked parent itself", links: [][2]string{{"vol/real/caddy", "."}, {testDataHome, "/vol/real"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := newAppDirsTree(t)
			writeTestFiles(t, base, "vol/real/certificates/site.key", "vol/pub.txt")
			for _, link := range tc.links {
				makeTestLink(t, base, link[0], link[1])
			}
			if _, err := os.Stat(testPath(base, "home"+testKeyURI)); err != nil {
				t.Skipf("the operating system does not follow these links: %v", err)
			}

			expectStatus(t, provisionTestServer(t, &FileServer{Root: testPath(base, "home")}), testKeyURI, http.StatusNotFound)
			fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "vol")})
			expectStatus(t, fsrv, "/real/certificates/site.key", http.StatusNotFound)
			expectStatus(t, fsrv, "/pub.txt", http.StatusOK)
		})
	}

	t.Run("loop", func(t *testing.T) {
		base := t.TempDir()
		makeTestLink(t, base, "a", "b")
		makeTestLink(t, base, "b", "a")
		if got, want := newAppDirs(testPath(base, "a")).names, []string{"a", "b"}; !slices.Equal(got, want) {
			t.Errorf("names = %q, want %q", got, want)
		}
	})
}

// Nothing that was found out during provisioning or an earlier request may be
// taken for granted.
func TestAppDirsRuntimeChanges(t *testing.T) {
	move := func(t *testing.T, base, from, to string) {
		t.Helper()
		if err := os.Rename(testPath(base, from), testPath(base, to)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, base string)
		after  func(t *testing.T, base string)
		root   string
		uri    string
	}{
		{
			name:   "data directory in root is created",
			before: func(*testing.T, string) {},
			after:  func(t *testing.T, base string) { writeAppDirs(t, base) },
			root:   "home",
			uri:    testKeyURI,
		},
		{
			name:   "root is created as the data directory",
			before: func(*testing.T, string) {},
			after:  func(t *testing.T, base string) { writeAppDirs(t, base) },
			root:   testDataDir,
			uri:    "/certificates/site.key",
		},
		{
			name: "root link is repointed",
			before: func(t *testing.T, base string) {
				writeAppDirs(t, base)
				makeTestLink(t, base, "current", "/site")
			},
			after: func(t *testing.T, base string) {
				move(t, base, "current", "previous")
				makeTestLink(t, base, "current", "/home")
			},
			root: "current",
			uri:  testKeyURI,
		},
		{
			name: "linked data directory is mounted later",
			before: func(t *testing.T, base string) {
				writeTestFiles(t, base, "vol/real/certificates/site.key")
				makeTestLink(t, base, testDataDir, "/vol/real")
				move(t, base, "vol", "unmounted")
			},
			after: func(t *testing.T, base string) { move(t, base, "unmounted", "vol") },
			root:  "vol",
			uri:   "/real/certificates/site.key",
		},
		{
			name: "data directory is moved to root and linked",
			before: func(t *testing.T, base string) {
				writeAppDirs(t, base)
				writeTestFiles(t, base, "vol/pub.txt")
			},
			after: func(t *testing.T, base string) {
				move(t, base, testDataDir, "vol/caddy")
				makeTestLink(t, base, testDataDir, "/vol/caddy")
			},
			root: "vol",
			uri:  "/caddy/certificates/site.key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := newAppDirsTree(t)
			tc.before(t, base)
			fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, tc.root)})
			for _, uri := range []string{tc.uri, "/pub.txt"} {
				serveTestRequest(t, fsrv, newTestRequest(http.MethodGet, uri))
			}

			tc.after(t, base)
			if _, err := os.Stat(testPath(base, tc.root+tc.uri)); err != nil {
				t.Fatalf("test setup: %v", err)
			}
			expectStatus(t, fsrv, tc.uri, http.StatusNotFound)
		})
	}
}

// overlayFS falls back to the local disk for what is not in FS.
type overlayFS struct{ fs.FS }

func (o overlayFS) Open(name string) (fs.File, error) {
	if file, err := o.FS.Open(name); err == nil {
		return file, nil
	}
	return os.Open(name)
}

func TestAppDirsFileSystems(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	writeTestFiles(t, base, testDataHome+"/pub.txt")
	dataHome := testPath(base, testDataHome)
	osRoot, err := os.OpenRoot(dataHome)
	if err != nil {
		t.Fatal(err)
	}
	defer osRoot.Close()
	virtual := fstest.MapFS{"caddy/pub.txt": &fstest.MapFile{}, "pub.txt": &fstest.MapFile{}}

	for _, tc := range []struct {
		name string
		fsys fs.FS
		root string
		want int
	}{
		{name: "local disk", fsys: filesystems.OsFS{}, root: dataHome, want: http.StatusNotFound},
		{name: "os.DirFS", fsys: os.DirFS(dataHome), root: ".", want: http.StatusNotFound},
		{name: "os.Root", fsys: osRoot.FS(), root: ".", want: http.StatusNotFound},
		{name: "overlay of the local disk", fsys: overlayFS{virtual}, root: dataHome, want: http.StatusNotFound},
		{name: "virtual", fsys: virtual, root: ".", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the default file system can be replaced too
			for _, name := range []string{"", "named"} {
				fsrv := provisionTestServer(t, &FileServer{FileSystem: name, Root: tc.root, Browse: &Browse{}})
				fsrv.fsmap.Register(name, tc.fsys)
				// most of these don't take the separator of Windows, so make do
				// with a single path element
				expectStatus(t, fsrv, "/caddy/", tc.want)
				expectStatus(t, fsrv, "/pub.txt", http.StatusOK)
			}
		})
	}
}

// statCountingFS is a virtual file system that counts calls of Stat, which can
// be expensive if it is a remote one.
type statCountingFS struct {
	fstest.MapFS
	stats int
}

func (s *statCountingFS) Stat(name string) (fs.FileInfo, error) {
	s.stats++
	return s.MapFS.Stat(name)
}

func TestAppDirsVirtualFileSystemStats(t *testing.T) {
	newAppDirsTree(t)
	stats := func(dir string) int {
		fsys := &statCountingFS{MapFS: fstest.MapFS{dir + "/" + dir + "/pub.txt": &fstest.MapFile{}}}
		fsrv := provisionTestServer(t, &FileServer{Root: dir, Browse: &Browse{}})
		fsrv.fsmap.Register("", fsys)
		expectStatus(t, fsrv, "/", http.StatusOK)
		return fsys.stats
	}
	if got, want := stats("caddy"), stats("other"); got != want {
		t.Errorf("%d calls of Stat with the name of the data directory, but %d with another", got, want)
	}
}

func TestAppDirsBrowse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		link   string // created if not empty, and leads to linkTo
		linkTo string
		root   string
		uri    string
		want   []string // nil if not found
	}{
		{name: "root above", root: "home", uri: "/", want: []string{".config/", ".local/", "pub.txt"}},
		{name: "parent of the data directory", root: "home", uri: "/.local/share/", want: []string{}},
		{name: "parent of the config directory", root: "home", uri: "/.config/", want: []string{}},
		{name: "data directory", root: "home", uri: "/.local/share/caddy/"},
		{name: "inside of the data directory", root: "home", uri: "/.local/share/caddy/certificates/"},
		{name: "root is the data directory", root: testDataDir, uri: "/"},
		{name: "root is inside of the data directory", root: testDataDir + "/pki", uri: "/", want: []string{"authorities/"}},
		{name: "link", link: "site/links/caddy", linkTo: "/" + testDataDir, root: "site", uri: "/links/", want: []string{}},
		{name: "renamed link", link: "site/links/data", linkTo: "/" + testDataDir, root: "site", uri: "/links/", want: []string{"data/"}},
		{name: "unrelated directory with the name", root: "site", uri: "/", want: []string{"caddy/", "dl/", "pub.txt"}},
		{name: "unrelated file with the name", root: "site", uri: "/dl/", want: []string{"caddy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := newAppDirsTree(t)
			writeAppDirs(t, base)
			if tc.link != "" {
				makeTestLink(t, base, tc.link, tc.linkTo)
			}

			fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, tc.root), Browse: &Browse{}})
			r := newTestRequest(http.MethodGet, tc.uri)
			r.Header.Set("Accept", "application/json")
			w := serveTestRequest(t, fsrv, r)
			if tc.want == nil {
				if w.Code != http.StatusNotFound {
					t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
				}
				return
			}

			var items []fileInfo
			if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
				t.Fatalf("status = %d, body = %q: %v", w.Code, w.Body, err)
			}
			got := []string{}
			for _, item := range items {
				got = append(got, item.Name)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("listing = %q, want %q", got, tc.want)
			}
		})
	}
}

// The response must be that for something which does not exist, whatever the
// request is.
func TestAppDirsRespondLikeMissing(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)

	for _, tc := range []struct {
		passThru bool
		want     int
	}{
		{passThru: false, want: http.StatusNotFound},
		{passThru: true, want: http.StatusTeapot},
	} {
		fsrv := provisionTestServer(t, &FileServer{
			Root:               testPath(base, "home"),
			Browse:             &Browse{},
			PassThru:           tc.passThru,
			PrecompressedOrder: []string{"gzip"},
		})
		fsrv.precompressors = map[string]encode.Precompressed{
			"gzip": testPrecompressed{encoding: "gzip", suffix: ".gz"},
		}
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodOptions} {
			respond := func(uri string) *httptest.ResponseRecorder {
				r := newTestRequest(method, uri)
				r.Header.Set("Accept-Encoding", "gzip")
				return serveTestRequest(t, fsrv, r)
			}
			for _, uri := range []string{
				"/.local/share/caddy",
				"/.local/share/caddy/",
				testKeyURI,
				testKeyURI + "/",
				testKeyURI + ".gz",
			} {
				got, missing := respond(uri), respond(strings.Replace(uri, "/caddy", "/missing", 1))
				if got.Code != tc.want || missing.Code != tc.want {
					t.Errorf("%s %s: status = %d, and %d if missing, want %d", method, uri, got.Code, missing.Code, tc.want)
				}
				if !reflect.DeepEqual(got.Header(), missing.Header()) {
					t.Errorf("%s %s: header = %v, but %v if missing", method, uri, got.Header(), missing.Header())
				}
			}
		}
	}
}

// The name of an index file can come from the request.
func TestAppDirsIndexFile(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	fsrv := provisionTestServer(t, &FileServer{
		Root:       testPath(base, "home"),
		IndexNames: []string{"{http.request.uri.query.page}"},
	})
	expectStatus(t, fsrv, "/?page="+testAutosaveURI, http.StatusNotFound)
	expectStatus(t, fsrv, "/?page=/pub.txt", http.StatusOK)
}

// lenientFS is the local disk, but treats names below dir as some file systems
// do that are not available on every system that runs the tests.
type lenientFS struct{ dir string }

func (l lenientFS) Open(name string) (fs.File, error)     { return os.Open(l.resolve(name)) }
func (l lenientFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(l.resolve(name)) }

func (l lenientFS) resolve(name string) string {
	below, ok := strings.CutPrefix(name, l.dir)
	if !ok {
		return name
	}
	below = strings.NewReplacer("\u200c", "", "\ufeff", "").Replace(strings.ToLower(below))
	elems := strings.Split(below, separator)
	for i := range elems {
		elems[i] = strings.TrimRight(elems[i], ". ")
	}
	return l.dir + strings.Join(elems, separator)
}

func TestAppDirsOtherSpellings(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	root := testPath(base, "home")
	disk := provisionTestServer(t, &FileServer{Root: root})
	lenient := provisionTestServer(t, &FileServer{Root: root})
	lenient.fsmap.Register("", lenientFS{root})
	expectStatus(t, lenient, "/PUB%E2%80%8C.txt.", http.StatusOK)

	for _, spelling := range []string{"caddy", "CADDY", "Caddy.", "caddy%20.%20", "cad%E2%80%8Cdy", "%EF%BB%BFcaDDy"} {
		uri := "/.local/share/" + spelling + "/certificates/site.key"
		r := newTestRequest(http.MethodGet, uri)
		if _, err := fs.Stat(lenientFS{root}, caddyhttp.SanitizedPathJoin(root, r.URL.Path)); err != nil {
			t.Fatalf("test setup: %v", err)
		}
		expectStatus(t, lenient, uri, http.StatusNotFound)
		expectStatus(t, disk, uri, http.StatusNotFound)
	}
}

func TestFoldName(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		path string
		want string
	}{
		{path: "caddy", want: "caddy"},
		{path: filepath.Join("data", "caddy"), want: "caddy"},
		{path: filepath.Join("data", "caddy") + separator, want: "caddy"},
		{path: "CaDDy", want: "caddy"},
		{path: "caddy. .", want: "caddy"},
		{path: "\ufeffcad\u200cdy\u200d. ", want: "caddy"},
		{path: "\u212aEYS", want: "keys"}, // Kelvin sign
		{path: ".caddy", want: ".caddy"},
		{path: "caddy2", want: "caddy2"},
		{path: ".", want: filepath.Base(wd)},
		{path: "..", want: filepath.Base(filepath.Dir(wd))},
		{path: separator, want: separator},
	} {
		if got := foldName(tc.path); got != tc.want {
			t.Errorf("Test %d (%q): got %q, want %q", i, tc.path, got, tc.want)
		}
	}
}

// Clients must not be able to flood the log.
func TestAppDirsWarnOnce(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "home")})
	core, logs := observer.New(zapcore.DebugLevel)
	fsrv.logger = zap.New(core)

	expectStatus(t, fsrv, "/pub.txt", http.StatusOK)
	if got := logs.FilterLevelExact(zapcore.WarnLevel).Len(); got != 0 {
		t.Errorf("%d warnings about another file, want none", got)
	}

	const requests = 50
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() { expectStatus(t, fsrv, testKeyURI, http.StatusNotFound) })
	}
	wg.Wait()

	warnings := logs.FilterLevelExact(zapcore.WarnLevel).All()
	if len(warnings) != 1 {
		t.Fatalf("%d warnings, want 1: %v", len(warnings), warnings)
	}
	if got := logs.FilterMessage(warnings[0].Message).Len(); got != requests {
		t.Errorf("message was logged %d times on all levels, want %d", got, requests)
	}
}

// discardResponseWriter keeps the cost of recording a response out of a benchmark.
type discardResponseWriter struct{ header http.Header }

func (d discardResponseWriter) Header() http.Header         { return d.header }
func (d discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d discardResponseWriter) WriteHeader(int)             {}

func BenchmarkServeHTTP(b *testing.B) {
	base := newAppDirsTree(b)
	writeAppDirs(b, base)
	for _, bc := range []struct {
		name string
		root string
	}{
		{name: "normal", root: "www"},
		{name: "contains-data-dir", root: "home"},
		{name: "named-caddy", root: "share/caddy"}, // such as the packaged /usr/share/caddy
	} {
		b.Run("root="+bc.name, func(b *testing.B) {
			writeTestFiles(b, base, bc.root+"/assets/js/app.js")
			fsrv := provisionTestServer(b, &FileServer{Root: testPath(base, bc.root)})
			r := newTestRequest(http.MethodGet, "/assets/js/app.js")
			b.ReportAllocs()
			for b.Loop() {
				if err := fsrv.ServeHTTP(discardResponseWriter{make(http.Header)}, r, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
