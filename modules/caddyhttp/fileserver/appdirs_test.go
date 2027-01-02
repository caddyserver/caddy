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
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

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
		testDataDir+"/instance.uuid",
		testDataDir+"/certificates/site.key",
		testDataDir+"/certificates/site.key.gz",
		testDataDir+"/pki/authorities/local/root.crt",
		testConfigDir+"/autosave.json",
	)
}

// writeTestFiles creates files in base that have their name as content.
func writeTestFiles(tb testing.TB, base string, names ...string) {
	tb.Helper()
	for _, name := range names {
		path := testPath(base, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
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

// moveTestLink makes the link in base lead to another target.
func moveTestLink(tb testing.TB, base, name, target string) {
	tb.Helper()
	if err := os.Remove(testPath(base, name)); err != nil {
		tb.Fatal(err)
	}
	makeTestLink(tb, base, name, target)
}

func moveTestDir(tb testing.TB, base, from, to string) {
	tb.Helper()
	if err := os.MkdirAll(filepath.Dir(testPath(base, to)), 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.Rename(testPath(base, from), testPath(base, to)); err != nil {
		tb.Fatal(err)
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

// listTestDir returns the names in the listing at uri, or nil if it is not found.
func listTestDir(tb testing.TB, fsrv *FileServer, uri string) []string {
	tb.Helper()
	r := newTestRequest(http.MethodGet, uri)
	r.Header.Set("Accept", "application/json")
	w := serveTestRequest(tb, fsrv, r)
	if w.Code == http.StatusNotFound {
		return nil
	}
	var items []fileInfo
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
		tb.Fatalf("GET %s: status = %d, body = %q: %v", uri, w.Code, w.Body, err)
	}
	names := []string{}
	for _, item := range items {
		names = append(names, item.Name)
	}
	slices.Sort(names)
	return names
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

// All paths can be relative. The test takes directories around the working
// directory for those of Caddy.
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
		{dir: wd, root: "./", filename: "appdirs.go", want: true},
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

// rootedFS is a directory of the local disk. Unlike os.DirFS, it takes any path
// and cleans it first.
type rootedFS struct{ dir string }

func (r rootedFS) Open(name string) (fs.File, error) { return os.Open(filepath.Join(r.dir, name)) }

// A root such as "." does not tell the name of the directory that it is. In
// particular, it is not that of the working directory.
func TestAppDirsNamelessRoot(t *testing.T) {
	if wd, err := os.Getwd(); err != nil || foldName(filepath.Base(wd)) == "caddy" {
		t.Fatalf("test setup: working directory is %q, error is %v", wd, err)
	}
	synctest.Test(t, func(t *testing.T) {
		base := newAppDirsTree(t)
		fsrv := provisionTestServer(t, &FileServer{Root: "."})
		fsrv.fsmap.Register("", os.DirFS(testPath(base, testDataDir)))
		expectStatus(t, fsrv, "/instance.uuid", http.StatusNotFound)
		writeAppDirs(t, base)
		expectStatus(t, fsrv, "/instance.uuid", http.StatusNotFound)
	})

	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	osRoot, err := os.OpenRoot(testPath(base, testDataDir))
	if err != nil {
		t.Fatal(err)
	}
	defer osRoot.Close()
	sub, err := fs.Sub(os.DirFS(base), testDataDir)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		fsys  fs.FS
		roots []string // those that every file system takes if nil
		uri   string
		want  int
	}{
		{name: "os.DirFS of the data directory", fsys: os.DirFS(testPath(base, testDataDir)), uri: "/instance.uuid", want: http.StatusNotFound},
		{name: "os.DirFS of the config directory", fsys: os.DirFS(testPath(base, testConfigDir)), uri: "/autosave.json", want: http.StatusNotFound},
		{name: "os.Root", fsys: osRoot.FS(), uri: "/instance.uuid", want: http.StatusNotFound},
		{name: "fs.Sub", fsys: sub, uri: "/instance.uuid", want: http.StatusNotFound},
		{name: "other", fsys: rootedFS{testPath(base, testDataDir)}, roots: []string{"", ".", "/"}, uri: "/instance.uuid", want: http.StatusNotFound},
		{name: "other, root above", fsys: rootedFS{testPath(base, testDataDir+"/pki")}, roots: []string{"..", "../", "x/../.."}, uri: "/instance.uuid", want: http.StatusNotFound},

		{name: "inside of the data directory", fsys: os.DirFS(testPath(base, testDataDir+"/pki/authorities/local")), uri: "/root.crt", want: http.StatusOK},
		{name: "unrelated directory", fsys: os.DirFS(testPath(base, "site")), uri: "/pub.txt", want: http.StatusOK},
		{name: "unrelated directory with the name", fsys: os.DirFS(testPath(base, "site/caddy")), uri: "/pub.txt", want: http.StatusOK},
	} {
		roots := tc.roots
		if roots == nil {
			roots = []string{"", ".", "./", "x/.."}
		}
		for _, root := range roots {
			t.Run(tc.name+", root "+root, func(t *testing.T) {
				fsrv := provisionTestServer(t, &FileServer{Root: root, Browse: &Browse{}})
				fsrv.fsmap.Register("", tc.fsys)
				expectStatus(t, fsrv, tc.uri, tc.want)
				expectStatus(t, fsrv, "/", tc.want)
			})
		}
	}
}

// The working directory is a root without a name on the local disk.
func TestAppDirsWorkingDirectory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		link   string // created if not empty, and leads to linkTo
		linkTo string
		wd     string
		root   string
		uri    string
		want   int
	}{
		{name: "data directory", wd: testDataDir, root: ".", uri: "/certificates/site.key", want: http.StatusNotFound},
		{name: "config directory", wd: testConfigDir, root: ".", uri: "/autosave.json", want: http.StatusNotFound},
		{name: "no root", wd: testDataDir, root: "", uri: "/certificates/site.key", want: http.StatusNotFound},
		{name: "inside of the data directory, root above", wd: testDataDir + "/pki/authorities", root: "../..", uri: "/certificates/site.key", want: http.StatusNotFound},
		{name: "above the data directory", wd: testDataHome, root: ".", uri: "/caddy/certificates/site.key", want: http.StatusNotFound},
		{name: "renamed link", link: "www", linkTo: "/" + testDataDir, wd: "www", root: ".", uri: "/certificates/site.key", want: http.StatusNotFound},

		{name: "inside of the data directory", wd: testDataDir + "/pki/authorities/local", root: ".", uri: "/root.crt", want: http.StatusOK},
		{name: "unrelated directory with the name", wd: "site/caddy", root: ".", uri: "/pub.txt", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := newAppDirsTree(t)
			writeAppDirs(t, base)
			if tc.link != "" {
				makeTestLink(t, base, tc.link, tc.linkTo)
			}
			t.Chdir(testPath(base, tc.wd))
			expectStatus(t, provisionTestServer(t, &FileServer{Root: tc.root}), tc.uri, tc.want)
		})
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
		{name: "parent of another link", links: [][2]string{{"link", "/vol/real/certificates"}, {testDataDir, "/link/.."}}},
		{name: "above another link", links: [][2]string{{"link", "/vol/real/certificates"}, {"vol/link", "real"}, {testDataDir, "/link/../../link"}}},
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
}

// The names of a directory that does not exist have to be known too, because its
// disk can be mounted later.
func TestAppDirsLinkNames(t *testing.T) {
	chain := func(length int) (links [][2]string, names []string) {
		for i := range length {
			links = append(links, [2]string{fmt.Sprintf("link%d", i), fmt.Sprintf("link%d", i+1)})
			names = append(names, links[i][0])
		}
		return links, append(names, links[length-1][1])
	}
	longest, longestNames := chain(40)
	tooLong, tooLongNames := chain(41)

	for _, tc := range []struct {
		name    string
		links   [][2]string // names and their targets, of which the first one is the directory
		want    []string
		notOnNT bool // Windows takes "link/.." for the directory with the link
	}{
		{name: "no link", want: []string{"own"}},
		{name: "loop", links: [][2]string{{"own", "other"}, {"other", "own"}}, want: []string{"own", "other"}},
		{name: "as many links as Linux follows", links: longest, want: longestNames},
		{name: "more links", links: tooLong, want: tooLongNames[:41]},
		{name: "trailing slashes and dots", links: [][2]string{{"own", "/vol/link/.//./"}, {"vol/link", "missing//"}}, want: []string{"own", "link", "missing"}},
		{name: "parent of another link", links: [][2]string{{"own", "/link/.."}, {"link", "/vol/a/b"}}, want: []string{"own", "a"}, notOnNT: true},
		{name: "next to the target of another link", links: [][2]string{{"own", "/link/../next"}, {"link", "/vol/a/b"}, {"vol/a/next", "missing"}}, want: []string{"own", "next", "missing"}, notOnNT: true},
		{name: "the same, but relative", links: [][2]string{{"own", "link/../next"}, {"link", "vol/a/b"}, {"vol/a/next", "../missing"}}, want: []string{"own", "next", "missing"}, notOnNT: true},
		{name: "relative to where a link before leads", links: [][2]string{{"own", "/link/../next"}, {"link", "/vol/a/b"}, {"vol/a/next", "b/../up"}, {"vol/a/up", "../missing"}}, want: []string{"own", "next", "up", "missing"}, notOnNT: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.notOnNT && runtime.GOOS == "windows" {
				t.Skip("does not apply to Windows")
			}
			base := t.TempDir()
			writeTestFiles(t, base, "vol/a/b/file")
			own := "own"
			for i, link := range tc.links {
				makeTestLink(t, base, link[0], link[1])
				if i == 0 {
					own = link[0]
				}
			}
			if got := newAppDirs(testPath(base, own))[0].snapshot.Load().names; !slices.Equal(got, tc.want) {
				t.Errorf("names = %q, want %q", got, tc.want)
			}
		})
	}
}

// Nothing that was found out during provisioning or an earlier request may be
// taken for granted.
func TestAppDirsRuntimeChanges(t *testing.T) {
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
				moveTestLink(t, base, "current", "/home")
			},
			root: "current",
			uri:  testKeyURI,
		},
		{
			name: "linked data directory is mounted later",
			before: func(t *testing.T, base string) {
				writeTestFiles(t, base, "vol/real/certificates/site.key")
				makeTestLink(t, base, testDataDir, "/vol/real")
				moveTestDir(t, base, "vol", "unmounted")
			},
			after: func(t *testing.T, base string) { moveTestDir(t, base, "unmounted", "vol") },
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
				moveTestDir(t, base, testDataDir, "vol/caddy")
				makeTestLink(t, base, testDataDir, "/vol/caddy")
			},
			root: "vol",
			uri:  "/caddy/certificates/site.key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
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
		})
	}
}

// A request can come in while another one is already looking for a directory that
// does not exist, but too early to see that it is created meanwhile.
func TestAppDirsCreatedDuringRefresh(t *testing.T) {
	for i, uri := range []string{testKeyURI, testAutosaveURI} {
		t.Run(uri, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := newAppDirsTree(t)
				writeTestFiles(t, base, "home/caddy/pub.txt")
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "home")})
				missing, resume := make(chan struct{}), make(chan struct{})
				var first sync.Once
				fsrv.appDirs[i].stat = func(name string) (fs.FileInfo, error) {
					info, err := os.Stat(name)
					first.Do(func() {
						close(missing)
						<-resume
					})
					return info, err
				}
				var wg sync.WaitGroup
				wg.Go(func() { expectStatus(t, fsrv, "/caddy/pub.txt", http.StatusOK) })
				<-missing

				writeAppDirs(t, base)
				wg.Go(func() { expectStatus(t, fsrv, uri, http.StatusNotFound) })
				synctest.Wait()
				close(resume)
				wg.Wait()
			})
		})
	}
}

// A directory that takes the place of another one has the same names, so this
// must not take as long to be noticed as a new name.
func TestAppDirsReplaced(t *testing.T) {
	for _, tc := range []struct {
		dir string
		uri string
	}{
		{dir: testDataDir, uri: testKeyURI},
		{dir: testConfigDir, uri: testAutosaveURI},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := newAppDirsTree(t)
				writeAppDirs(t, base)
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "home")})
				expectStatus(t, fsrv, tc.uri, http.StatusNotFound)

				moveTestDir(t, base, tc.dir, "backup")
				writeAppDirs(t, base)
				time.Sleep(appDirsMaxInfoAge)
				expectStatus(t, fsrv, tc.uri, http.StatusNotFound)
			})
		})
	}
}

// File systems can give the identity of a removed directory to a new one, which
// must not be mistaken for the old one.
func TestAppDirsRemoved(t *testing.T) {
	for _, dir := range []string{testDataDir, testConfigDir} {
		t.Run(dir, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := newAppDirsTree(t)
				writeTestFiles(t, base, dir+"/pub.txt")
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "site")})

				// a move has the same effect, but on every file system
				moveTestDir(t, base, dir, "site/new/caddy")
				time.Sleep(appDirsMaxInfoAge)
				expectStatus(t, fsrv, "/new/caddy/pub.txt", http.StatusOK)
			})
		})
	}
}

// The links that the directories are can change too, which must be noticed
// without a reload even if that gives a directory a new name.
func TestAppDirsLinkChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, base, dir string)
		after  func(t *testing.T, base, dir string) // creates vol/new/secret
	}{
		{
			name:   "link is created",
			before: func(*testing.T, string, string) {},
			after: func(t *testing.T, base, dir string) {
				writeTestFiles(t, base, "vol/new/secret")
				makeTestLink(t, base, dir, "/vol/new")
			},
		},
		{
			name:   "directory is moved and linked",
			before: func(t *testing.T, base, dir string) { writeTestFiles(t, base, dir+"/secret") },
			after: func(t *testing.T, base, dir string) {
				moveTestDir(t, base, dir, "vol/new")
				makeTestLink(t, base, dir, "/vol/new")
			},
		},
		{
			name: "link is repointed",
			before: func(t *testing.T, base, dir string) {
				writeTestFiles(t, base, "vol/old/secret")
				makeTestLink(t, base, dir, "/vol/old")
			},
			after: func(t *testing.T, base, dir string) {
				writeTestFiles(t, base, "vol/new/secret")
				moveTestLink(t, base, dir, "/vol/new")
			},
		},
		{
			name: "link in between is repointed",
			before: func(t *testing.T, base, dir string) {
				writeTestFiles(t, base, "vol/old/secret")
				makeTestLink(t, base, "link", "/vol/old")
				makeTestLink(t, base, dir, "/link")
			},
			after: func(t *testing.T, base, dir string) {
				writeTestFiles(t, base, "vol/new/secret")
				moveTestLink(t, base, "link", "/vol/new")
			},
		},
	} {
		for _, dir := range []string{testDataDir, testConfigDir} {
			t.Run(tc.name+", "+dir, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					base := newAppDirsTree(t)
					writeTestFiles(t, base, "vol/pub.txt")
					tc.before(t, base, dir)
					above := provisionTestServer(t, &FileServer{Root: testPath(base, "vol"), Browse: &Browse{}})
					exact := provisionTestServer(t, &FileServer{Root: testPath(base, "vol/new"), Browse: &Browse{}})
					expectStatus(t, above, "/pub.txt", http.StatusOK)
					expectStatus(t, exact, "/secret", http.StatusNotFound)

					tc.after(t, base, dir)
					if _, err := os.Stat(testPath(base, dir+"/secret")); err != nil {
						t.Fatalf("test setup: %v", err)
					}
					// other requests must not put it off
					for range 10 {
						time.Sleep(appDirsMaxAge / 10)
						expectStatus(t, above, "/pub.txt", http.StatusOK)
					}
					for _, uri := range []string{"/new", "/new/", "/new/secret"} {
						expectStatus(t, above, uri, http.StatusNotFound)
					}
					for _, uri := range []string{"/", "/secret"} {
						expectStatus(t, exact, uri, http.StatusNotFound)
					}
					if got := listTestDir(t, above, "/"); !slices.Contains(got, "pub.txt") || slices.Contains(got, "new/") {
						t.Errorf("listing = %q, want all but the directory", got)
					}
				})
			})
		}
	}
}

// The links have to be read again even if they lead nowhere, or else the name would
// not be known when the directory appears.
func TestAppDirsDanglingLinkChanges(t *testing.T) {
	// Windows only creates a directory symlink when the target directory exists
	// at link creation time; create and remove it so the link is a dangling
	// directory symlink (as with an unmounted volume) rather than a file symlink.
	makeDanglingDirLink := func(t *testing.T, base, name, target string, replace bool) {
		t.Helper()
		targetPath := testPath(base, strings.TrimPrefix(target, "/"))
		if err := os.MkdirAll(targetPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if replace {
			moveTestLink(t, base, name, target)
		} else {
			makeTestLink(t, base, name, target)
		}
		if err := os.Remove(targetPath); err != nil {
			t.Fatal(err)
		}
	}

	for _, dir := range []string{testDataDir, testConfigDir} {
		t.Run(dir, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := newAppDirsTree(t)
				writeTestFiles(t, base, "vol/pub.txt", "unmounted/secret")
				makeDanglingDirLink(t, base, dir, "/vol/old", false)
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "vol")})

				makeDanglingDirLink(t, base, dir, "/vol/new", true)
				time.Sleep(appDirsMaxAge)
				expectStatus(t, fsrv, "/pub.txt", http.StatusOK)
				moveTestDir(t, base, "unmounted", "vol/new")
				if _, err := os.Stat(testPath(base, dir+"/secret")); err != nil {
					t.Fatalf("test setup: %v", err)
				}
				expectStatus(t, fsrv, "/new/secret", http.StatusNotFound)
			})
		})
	}
}

// Requests that come in while another one reads the links must wait for it.
func TestAppDirsLinkChangeConcurrentRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := newAppDirsTree(t)
		writeTestFiles(t, base, "vol/0/secret")
		makeTestLink(t, base, testDataDir, "/vol/0")
		fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "vol")})

		for i := range 5 {
			name := fmt.Sprintf("%d", i)
			writeTestFiles(t, base, "vol/"+name+"/secret")
			moveTestLink(t, base, testDataDir, "/vol/"+name)
			time.Sleep(appDirsMaxAge)

			var wg sync.WaitGroup
			for range 100 {
				wg.Go(func() { expectStatus(t, fsrv, "/"+name+"/secret", http.StatusNotFound) })
			}
			wg.Wait()
		}
	})
}

// If the disk of a directory hangs, then a site on another disk must not. What
// was known about the directory before still counts.
func TestAppDirsHungDisk(t *testing.T) {
	for _, tc := range []struct {
		name string
		dir  string // of the file system
		root string
		uri  string
		want int
	}{
		{name: "unrelated root", dir: ".", root: "site", uri: "/pub.txt", want: http.StatusOK},
		{name: "unrelated root with the name", dir: ".", root: "site/caddy", uri: "/pub.txt", want: http.StatusOK},
		{name: "unrelated root without a name", dir: "site", root: ".", uri: "/pub.txt", want: http.StatusOK},
		{name: "unrelated root of a disk", dir: "site", root: "/", uri: "/pub.txt", want: http.StatusOK},
		{name: "unrelated directory with the name", dir: ".", root: "site", uri: "/caddy/pub.txt", want: http.StatusOK},

		{name: "root contains the data directory", dir: ".", root: "home", uri: testKeyURI, want: http.StatusNotFound},
		{name: "root contains the config directory", dir: ".", root: "home", uri: testAutosaveURI, want: http.StatusNotFound},
		{name: "root without a name is the data directory", dir: testDataDir, root: ".", uri: "/instance.uuid", want: http.StatusNotFound},
		{name: "root without a name is the config directory", dir: testConfigDir, root: ".", uri: "/autosave.json", want: http.StatusNotFound},
	} {
		for _, hung := range [][]string{{testDataDir}, {testConfigDir}, {testDataDir, testConfigDir}} {
			t.Run(fmt.Sprintf("%s, hung %v", tc.name, hung), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					base := newAppDirsTree(t)
					writeAppDirs(t, base)
					fsrv := provisionTestServer(t, &FileServer{Root: tc.root})
					fsrv.fsmap.Register("", rootedFS{testPath(base, tc.dir)})

					var stats atomic.Int32
					released := make(chan struct{})
					for _, d := range fsrv.appDirs {
						if slices.ContainsFunc(hung, func(dir string) bool { return d.path == testPath(base, dir) }) {
							d.stat = func(name string) (fs.FileInfo, error) {
								stats.Add(1)
								<-released
								return os.Stat(name)
							}
						}
					}
					request := func() (took time.Duration) {
						start := time.Now()
						var wg sync.WaitGroup
						for range 10 {
							wg.Go(func() { expectStatus(t, fsrv, tc.uri, tc.want) })
						}
						wg.Wait()
						return time.Since(start)
					}

					// only the first ones have to find out
					var took time.Duration
					for range 10 {
						time.Sleep(appDirsMaxAge / 4)
						took += request()
					}
					if took != appDirsMaxWait {
						t.Errorf("requests waited for %v altogether, want %v", took, appDirsMaxWait)
					}
					if got := int(stats.Load()); got != len(hung) {
						t.Errorf("%d goroutines got stuck, want %d", got, len(hung))
					}

					close(released)
					synctest.Wait()
					time.Sleep(appDirsMaxAge)
					if took := request(); took != 0 {
						t.Errorf("requests waited for %v after the disk responded, want 0", took)
					}
				})
			})
		}
	}
}

// If the disk of one directory hangs, then changes of the other one must still be
// noticed.
func TestAppDirsHungDiskOtherDirectory(t *testing.T) {
	for i, dir := range []string{testDataDir, testConfigDir} {
		t.Run(dir, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := newAppDirsTree(t)
				writeTestFiles(t, base, "vol/start/secret")
				makeTestLink(t, base, dir, "/vol/start")
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "vol")})
				released := make(chan struct{})
				defer close(released)
				fsrv.appDirs[1-i].stat = func(string) (fs.FileInfo, error) {
					<-released
					return nil, fs.ErrNotExist
				}

				for _, name := range []string{"next", "last"} {
					writeTestFiles(t, base, "vol/"+name+"/secret")
					moveTestLink(t, base, dir, "/vol/"+name)
					time.Sleep(appDirsMaxAge)
					expectStatus(t, fsrv, "/"+name+"/secret", http.StatusNotFound)
				}
			})
		})
	}
}

// Something new about a directory must not be outdated right away because it took
// long to find that out, or else a slow disk would be busy with this all the time.
func TestAppDirsSlowDisk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := newAppDirsTree(t)
		writeAppDirs(t, base)
		fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "home")})
		const (
			interval = appDirsMaxAge / 10
			slow     = 3*appDirsMaxAge - interval/2 // so the disk responds between two requests
		)
		var stats atomic.Int32
		fsrv.appDirs[0].stat = func(name string) (fs.FileInfo, error) {
			stats.Add(1)
			time.Sleep(slow)
			return os.Stat(name)
		}

		for want := range int32(3) {
			for start := time.Now(); time.Since(start) < 4*appDirsMaxAge; time.Sleep(interval) {
				expectStatus(t, fsrv, "/pub.txt", http.StatusOK)
			}
			if got := stats.Load(); got != want+1 {
				t.Errorf("directory was accessed %d times, want %d", got, want+1)
			}
		}
		// if that was too often, then it may still be going on
		time.Sleep(slow)
	})
}

// Only once in a while may a request have to access the directories, no matter
// whether they exist.
func TestAppDirsAccesses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		root   string
		exist  bool
		maxAge time.Duration
	}{
		{name: "existing directories", root: "site", exist: true, maxAge: appDirsMaxAge},
		{name: "missing directories", root: "site", exist: false, maxAge: appDirsMaxAge},
		{name: "existing directories, root with the name", root: "site/caddy", exist: true, maxAge: appDirsMaxInfoAge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := newAppDirsTree(t)
				if tc.exist {
					writeAppDirs(t, base)
				}
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, tc.root)})
				var stats atomic.Int32
				for _, d := range fsrv.appDirs {
					d.stat = func(name string) (fs.FileInfo, error) {
						stats.Add(1)
						return os.Stat(name)
					}
				}
				for i := range 3 {
					for range 10 {
						expectStatus(t, fsrv, "/pub.txt", http.StatusOK)
					}
					if got, want := int(stats.Load()), i*len(fsrv.appDirs); got != want {
						t.Errorf("%d accesses after %v, want %d", got, time.Duration(i)*tc.maxAge, want)
					}
					time.Sleep(tc.maxAge)
				}
			})
		})
	}
}

// overlayFS falls back to another file system for what is not in FS.
type overlayFS struct {
	fs.FS
	below fs.FS
}

func (o overlayFS) Open(name string) (fs.File, error) {
	if file, err := o.FS.Open(name); err == nil {
		return file, nil
	}
	return o.below.Open(name)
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
		{name: "overlay of the local disk", fsys: overlayFS{virtual, filesystems.OsFS{}}, root: dataHome, want: http.StatusNotFound},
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
				listing := []string{"caddy/", "pub.txt"}
				if tc.want == http.StatusNotFound {
					listing = listing[1:]
				}
				if got := listTestDir(t, fsrv, "/"); !slices.Equal(got, listing) {
					t.Errorf("listing = %q, want %q", got, listing)
				}
			}
		})
	}
}

// statCountingFS counts calls of Stat, which can be expensive if the file system
// is a remote one.
type statCountingFS struct {
	fs.FS
	stats int
}

func (s *statCountingFS) Stat(name string) (fs.FileInfo, error) {
	s.stats++
	return fs.Stat(s.FS, name)
}

func TestAppDirsVirtualFileSystemStats(t *testing.T) {
	newAppDirsTree(t)
	stats := func(dir string) int {
		fsys := &statCountingFS{FS: fstest.MapFS{dir + "/" + dir + "/pub.txt": &fstest.MapFile{}}}
		fsrv := provisionTestServer(t, &FileServer{Root: dir, Browse: &Browse{}})
		fsrv.fsmap.Register("", fsys)
		expectStatus(t, fsrv, "/", http.StatusOK)
		return fsys.stats
	}
	if got, want := stats("caddy"), stats("other"); got != want {
		t.Errorf("%d calls of Stat with the name of the data directory, but %d with another", got, want)
	}
}

// Only what can be one of the directories by its name may take more calls of
// Stat than the request or the listing needs anyway.
func TestAppDirsLocalDiskStats(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	writeTestFiles(t, base, "site/a/b/c.txt")
	makeTestLink(t, base, "links/caddy", "/"+testDataDir)
	inListing := 0
	if runtime.GOOS == "windows" {
		inListing = 1
	}

	for _, tc := range []struct {
		name string
		root string
		uri  string
		want int
	}{
		{name: "file", root: "site", uri: "/a/b/c.txt", want: 1},
		{name: "file in a root with the name", root: "site/caddy", uri: "/pub.txt", want: 2},
		{name: "root with the name", root: "site/caddy", uri: "/", want: 1},
		{name: "listing", root: "site", uri: "/a/", want: 1},
		{name: "listing with an unrelated directory with the name", root: "site", uri: "/", want: 1 + inListing},
		{name: "listing with the data directory", root: testDataHome, uri: "/", want: 1 + inListing},
		{name: "listing with a link to the data directory", root: "links", uri: "/", want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := &statCountingFS{FS: filesystems.OsFS{}}
			fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, tc.root), IndexNames: []string{}, Browse: &Browse{}})
			fsrv.fsmap.Register("", fsys)
			expectStatus(t, fsrv, tc.uri, http.StatusOK)
			if fsys.stats != tc.want {
				t.Errorf("%d calls of Stat, want %d", fsys.stats, tc.want)
			}
		})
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
		{name: "dangling link with the name", link: "site/links/caddy", linkTo: "/missing", root: "site", uri: "/links/", want: []string{"caddy"}},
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
			if got := listTestDir(t, fsrv, tc.uri); !reflect.DeepEqual(got, tc.want) {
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

// An index file in one of the directories is like one that does not exist, so
// others are still tried, and then the listing.
func TestAppDirsIndexFile(t *testing.T) {
	const placeholder = "{http.request.uri.query.page}"
	for _, tc := range []struct {
		name         string
		link         string // where the data directory is moved to and linked, if not empty
		root         string
		uri          string
		index        []string // default if nil
		want         string   // file with the expected content, "listing", or empty if not found
		wantWarnings int
	}{
		{name: "next one", root: "home", uri: "/", index: []string{".config/caddy/autosave.json", "pub.txt"}, want: "home/pub.txt", wantWarnings: 1},
		{name: "one before", root: "home", uri: "/", index: []string{"pub.txt", ".config/caddy/autosave.json"}, want: "home/pub.txt"},
		{name: "directory itself", root: "home/.config", uri: "/", index: []string{"caddy", "pub.txt"}, want: "home/.config/pub.txt", wantWarnings: 1},
		{name: "directory with a default name", link: "site/index.html", root: "site", uri: "/", want: "site/index.txt", wantWarnings: 1},
		{name: "directory with a default name, listing", link: "site/dl/index.html", root: "site", uri: "/dl/", want: "listing", wantWarnings: 1},
		{name: "no other one", root: "home", uri: "/", index: []string{".config/caddy/autosave.json"}, want: "listing", wantWarnings: 1},
		{name: "from the request", root: "home", uri: "/?page=" + testAutosaveURI, index: []string{placeholder}, want: "listing", wantWarnings: 1},
		{name: "from the request, next one", root: "home", uri: "/?page=" + testKeyURI, index: []string{placeholder, "pub.txt"}, want: "home/pub.txt", wantWarnings: 1},
		{name: "from the request, unrelated", root: "home", uri: "/?page=/pub.txt", index: []string{placeholder}, want: "home/pub.txt"},

		{name: "in the requested directory", root: "home", uri: "/.config/caddy/", index: []string{"autosave.json"}, wantWarnings: 1},
		{name: "in the root", root: testConfigDir, uri: "/", index: []string{"autosave.json"}, wantWarnings: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := newAppDirsTree(t)
			writeAppDirs(t, base)
			writeTestFiles(t, base, "site/index.txt", "home/.config/pub.txt")
			if tc.link != "" {
				moveTestDir(t, base, testDataDir, tc.link)
				makeTestLink(t, base, testDataDir, "/"+tc.link)
			}

			for _, browse := range []*Browse{nil, {}} {
				fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, tc.root), IndexNames: tc.index, Browse: browse})
				core, logs := observer.New(zapcore.WarnLevel)
				fsrv.logger = zap.New(core)

				r := newTestRequest(http.MethodGet, tc.uri)
				r.Header.Set("Accept", "application/json")
				w := serveTestRequest(t, fsrv, r)
				wantStatus := http.StatusOK
				if tc.want == "" || tc.want == "listing" && browse == nil {
					wantStatus = http.StatusNotFound
				}
				if w.Code != wantStatus {
					t.Fatalf("browse %t: status = %d, want %d", browse != nil, w.Code, wantStatus)
				}
				switch {
				case wantStatus != http.StatusOK:
				case tc.want == "listing":
					var items []fileInfo
					if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
						t.Errorf("body = %q, want a listing: %v", w.Body, err)
					}
				case w.Body.String() != tc.want:
					t.Errorf("browse %t: content is that of %q, want %q", browse != nil, w.Body, tc.want)
				}

				if got := logs.Len(); got != tc.wantWarnings {
					t.Errorf("browse %t: %d warnings, want %d", browse != nil, got, tc.wantWarnings)
				}
			}
		})
	}
}

// Sidecar files in one of the directories are like ones that do not exist. They
// are only there if their suffix is a path, such as "/../caddy/x.gz". Windows
// takes such a path, and so do file systems that clean it first.
func TestAppDirsSidecarFiles(t *testing.T) {
	const (
		ownKey      = "/../.local/share/caddy/certificates/site.key.gz"
		ownAutosave = "/../.config/caddy/autosave.json"
	)
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	writeTestFiles(t, base, "home/pub.txt.gz", "home/pub.txt.etag", "home/pub.txt.gz.etag")

	for _, tc := range []struct {
		name         string
		br           string // suffixes of precompressed files
		gzip         string
		etag         []string
		wantFile     string
		wantEncoding string
		wantEtag     string // file with the expected Etag, or that of wantFile if empty
		wantWarnings int
	}{
		{name: "no sidecar files", wantFile: "home/pub.txt"},
		{name: "sidecar files", gzip: ".gz", etag: []string{".etag"}, wantFile: "home/pub.txt.gz", wantEncoding: "gzip", wantEtag: "home/pub.txt.gz.etag"},

		{name: "precompressed", gzip: ownKey, wantFile: "home/pub.txt", wantWarnings: 1},
		{name: "precompressed, next one", br: ownKey, gzip: ".gz", wantFile: "home/pub.txt.gz", wantEncoding: "gzip", wantWarnings: 1},
		{name: "etag", etag: []string{ownAutosave}, wantFile: "home/pub.txt", wantWarnings: 1},
		{name: "etag, next one", etag: []string{ownAutosave, ".etag"}, wantFile: "home/pub.txt", wantEtag: "home/pub.txt.etag", wantWarnings: 1},
		{name: "etag of precompressed", gzip: ".gz", etag: []string{ownAutosave}, wantFile: "home/pub.txt.gz", wantEncoding: "gzip", wantWarnings: 1},
		{name: "both", gzip: ownKey, etag: []string{ownAutosave, ownKey}, wantFile: "home/pub.txt", wantWarnings: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsrv := provisionTestServer(t, &FileServer{Root: "home", EtagFileExtensions: tc.etag, PrecompressedOrder: []string{"br", "gzip"}})
			fsrv.fsmap.Register("", rootedFS{base})
			fsrv.precompressors = map[string]encode.Precompressed{}
			if tc.br != "" {
				fsrv.precompressors["br"] = testPrecompressed{encoding: "br", suffix: tc.br}
			}
			if tc.gzip != "" {
				fsrv.precompressors["gzip"] = testPrecompressed{encoding: "gzip", suffix: tc.gzip}
			}
			core, logs := observer.New(zapcore.WarnLevel)
			fsrv.logger = zap.New(core)

			for _, suffix := range append(tc.etag, tc.br, tc.gzip) {
				if _, err := fs.Stat(rootedFS{base}, "home/pub.txt"+suffix); err != nil {
					t.Fatalf("test setup: %v", err)
				}
			}
			info, err := os.Stat(testPath(base, tc.wantFile))
			if err != nil {
				t.Fatal(err)
			}
			wantEtag := tc.wantEtag
			if wantEtag == "" {
				wantEtag = calculateEtag(info)
			}

			r := newTestRequest(http.MethodGet, "/pub.txt")
			r.Header.Set("Accept-Encoding", "br, gzip")
			w := serveTestRequest(t, fsrv, r)
			if got := w.Body.String(); w.Code != http.StatusOK || got != tc.wantFile {
				t.Errorf("status = %d, content is that of %q, want %q", w.Code, got, tc.wantFile)
			}
			if got := w.Header().Get("Content-Encoding"); got != tc.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tc.wantEncoding)
			}
			if got := w.Header().Get("Etag"); got != wantEtag {
				t.Errorf("Etag = %q, want %q", got, wantEtag)
			}
			if got := logs.Len(); got != tc.wantWarnings {
				t.Errorf("%d warnings, want %d", got, tc.wantWarnings)
			}
		})
	}

	// this also works on the local disk
	t.Run("directory named like a sidecar file", func(t *testing.T) {
		moveTestDir(t, base, testDataDir, "site/pub.txt.etag")
		makeTestLink(t, base, testDataDir, "/site/pub.txt.etag")
		fsrv := provisionTestServer(t, &FileServer{Root: testPath(base, "site"), EtagFileExtensions: []string{".etag"}})
		w := serveTestRequest(t, fsrv, newTestRequest(http.MethodGet, "/pub.txt"))
		if got := w.Header().Get("Etag"); w.Code != http.StatusOK || got == "" {
			t.Errorf("status = %d, Etag = %q, want a computed one", w.Code, got)
		}
	})
}

// A sidecar file can be on the local disk even if the file that it belongs to is
// not.
func TestAppDirsSidecarFileInOverlay(t *testing.T) {
	base := newAppDirsTree(t)
	writeAppDirs(t, base)
	writeTestFiles(t, base, "home/virtual.txt.etag")
	virtual := fstest.MapFS{"virtual.txt": &fstest.MapFile{Data: []byte("virtual"), ModTime: time.Unix(1e9, 0)}}
	info, err := virtual.Stat("virtual.txt")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name         string
		suffixes     []string
		want         string
		wantWarnings int
	}{
		{name: "unrelated", suffixes: []string{".etag"}, want: "home/virtual.txt.etag"},
		{name: "data directory", suffixes: []string{"/.." + testKeyURI}, want: calculateEtag(info), wantWarnings: 1},
		{name: "config directory", suffixes: []string{"/.." + testAutosaveURI}, want: calculateEtag(info), wantWarnings: 1},
		{name: "next one", suffixes: []string{"/.." + testAutosaveURI, ".etag"}, want: "home/virtual.txt.etag", wantWarnings: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := overlayFS{virtual, rootedFS{testPath(base, "home")}}
			for _, suffix := range tc.suffixes {
				if _, err := fs.Stat(fsys, "virtual.txt"+suffix); err != nil {
					t.Fatalf("test setup: %v", err)
				}
			}
			fsrv := provisionTestServer(t, &FileServer{Root: ".", EtagFileExtensions: tc.suffixes})
			fsrv.fsmap.Register("", fsys)
			core, logs := observer.New(zapcore.WarnLevel)
			fsrv.logger = zap.New(core)

			w := serveTestRequest(t, fsrv, newTestRequest(http.MethodGet, "/virtual.txt"))
			if got := w.Body.String(); w.Code != http.StatusOK || got != "virtual" {
				t.Errorf("status = %d, body = %q, want the virtual file", w.Code, got)
			}
			if got := w.Header().Get("Etag"); got != tc.want {
				t.Errorf("Etag = %q, want %q", got, tc.want)
			}
			if got := logs.Len(); got != tc.wantWarnings {
				t.Errorf("%d warnings, want %d", got, tc.wantWarnings)
			}
		})
	}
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
	for i, tc := range []struct {
		name string
		want string
	}{
		{name: "caddy", want: "caddy"},
		{name: "CaDDy", want: "caddy"},
		{name: "caddy. .", want: "caddy"},
		{name: "\ufeffcad\u200cdy\u200d. ", want: "caddy"},
		{name: "\u212aEYS", want: "keys"}, // Kelvin sign
		{name: ".caddy", want: ".caddy"},
		{name: "caddy2", want: "caddy2"},
	} {
		if got := foldName(tc.name); got != tc.want {
			t.Errorf("Test %d (%q): got %q, want %q", i, tc.name, got, tc.want)
		}
	}
}

func TestAppDirsNamed(t *testing.T) {
	dirs := newAppDirs(filepath.Join("data", "Caddy"))
	for i, tc := range []struct {
		path string
		want bool
	}{
		{path: "caddy", want: true},
		{path: filepath.Join("www", "CADDY"), want: true},
		{path: filepath.Join("www", "caddy") + separator, want: true},
		{path: filepath.Join("caddy", "www"), want: false},
		{path: "caddy2", want: false},
		{path: "\u8cc7\u6599", want: false},

		{path: ".", want: true},
		{path: "..", want: true},
		{path: filepath.Join("..", ".."), want: true},
		{path: separator, want: true},
		{path: "...", want: false},
	} {
		if got := dirs.named(tc.path); got != tc.want {
			t.Errorf("Test %d (%q): got %t, want %t", i, tc.path, got, tc.want)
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
		dir  string
		root string // path of dir if empty
	}{
		{name: "normal", dir: "www"},
		{name: "contains-data-dir", dir: "home"},
		{name: "named-caddy", dir: "share/caddy"}, // such as the packaged /usr/share/caddy
		{name: "dot", dir: "www", root: "."},
	} {
		b.Run("root="+bc.name, func(b *testing.B) {
			writeTestFiles(b, base, bc.dir+"/assets/js/app.js")
			root := testPath(base, bc.dir)
			if bc.root != "" {
				b.Chdir(root)
				root = bc.root
			}
			fsrv := provisionTestServer(b, &FileServer{Root: root})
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
