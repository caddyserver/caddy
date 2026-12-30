package caddyhttp

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSanitizedPathJoin(t *testing.T) {
	// For reference:
	// %2e = .
	// %2f = /
	// %5c = \
	for i, tc := range []struct {
		inputRoot     string
		inputPath     string
		expect        string
		expectWindows string
	}{
		{
			inputPath: "",
			expect:    ".",
		},
		{
			inputPath: "/",
			expect:    ".",
		},
		{
			// fileserver.MatchFile passes an inputPath of "//" for some try_files values.
			// See https://github.com/caddyserver/caddy/issues/6352
			inputPath: "//",
			expect:    filepath.FromSlash("./"),
		},
		{
			inputPath: "/foo",
			expect:    "foo",
		},
		{
			inputPath: "/foo/",
			expect:    filepath.FromSlash("foo/"),
		},
		{
			inputPath: "/foo/bar",
			expect:    filepath.FromSlash("foo/bar"),
		},
		{
			inputRoot: "/a",
			inputPath: "/foo/bar",
			expect:    filepath.FromSlash("/a/foo/bar"),
		},
		{
			inputPath: "/foo/../bar",
			expect:    "bar",
		},
		{
			inputRoot: "/a/b",
			inputPath: "/foo/../bar",
			expect:    filepath.FromSlash("/a/b/bar"),
		},
		{
			inputRoot: "/a/b",
			inputPath: "/..%2fbar",
			expect:    filepath.FromSlash("/a/b/bar"),
		},
		{
			inputRoot: "/a/b",
			inputPath: "/%2e%2e%2fbar",
			expect:    filepath.FromSlash("/a/b/bar"),
		},
		{
			// inputPath fails the IsLocal test so only the root is returned,
			// but with a trailing slash since one was included in inputPath
			inputRoot: "/a/b",
			inputPath: "/%2e%2e%2f%2e%2e%2f",
			expect:    filepath.FromSlash("/a/b/"),
		},
		{
			inputRoot: "/a/b",
			inputPath: "/foo%2fbar",
			expect:    filepath.FromSlash("/a/b/foo/bar"),
		},
		{
			inputRoot: "/a/b",
			inputPath: "/foo%252fbar",
			expect:    filepath.FromSlash("/a/b/foo%2fbar"),
		},
		{
			inputRoot: "C:\\www",
			inputPath: "/foo/bar",
			expect:    filepath.Join("C:\\www", "foo", "bar"),
		},
		{
			inputRoot:     "C:\\www",
			inputPath:     "/D:\\foo\\bar",
			expect:        filepath.Join("C:\\www", "D:\\foo\\bar"),
			expectWindows: "C:\\www", // inputPath fails IsLocal on Windows
		},
		{
			inputRoot:     `C:\www`,
			inputPath:     `/..\windows\win.ini`,
			expect:        `C:\www/..\windows\win.ini`,
			expectWindows: `C:\www`,
		},
		{
			inputRoot:     `C:\www`,
			inputPath:     `/..\..\..\..\..\..\..\..\..\..\windows\win.ini`,
			expect:        `C:\www/..\..\..\..\..\..\..\..\..\..\windows\win.ini`,
			expectWindows: `C:\www`,
		},
		{
			inputRoot:     `C:\www`,
			inputPath:     `/..%5cwindows%5cwin.ini`,
			expect:        `C:\www/..\windows\win.ini`,
			expectWindows: `C:\www`,
		},
		{
			inputRoot:     `C:\www`,
			inputPath:     `/..%5c..%5c..%5c..%5c..%5c..%5c..%5c..%5c..%5c..%5cwindows%5cwin.ini`,
			expect:        `C:\www/..\..\..\..\..\..\..\..\..\..\windows\win.ini`,
			expectWindows: `C:\www`,
		},
		{
			// https://github.com/golang/go/issues/56336#issuecomment-1416214885
			inputRoot: "root",
			inputPath: "/a/b/../../c",
			expect:    filepath.FromSlash("root/c"),
		},
	} {
		// we don't *need* to use an actual parsed URL, but it
		// adds some authenticity to the tests since real-world
		// values will be coming in from URLs; thus, the test
		// corpus can contain paths as encoded by clients, which
		// more closely emulates the actual attack vector
		u, err := url.Parse("http://test:9999" + tc.inputPath)
		if err != nil {
			t.Fatalf("Test %d: invalid URL: %v", i, err)
		}
		actual := SanitizedPathJoin(tc.inputRoot, u.Path)
		if runtime.GOOS == "windows" && tc.expectWindows != "" {
			tc.expect = tc.expectWindows
		}
		if actual != tc.expect {
			t.Errorf("Test %d: SanitizedPathJoin('%s', '%s') =>  '%s' (expected '%s')",
				i, tc.inputRoot, tc.inputPath, actual, tc.expect)
		}
	}
}

func TestExpandRoot(t *testing.T) {
	t.Setenv("CADDY_TEST_ROOT", "../srv/../app")
	rootFile := filepath.Join(t.TempDir(), "root")
	if err := os.WriteFile(rootFile, []byte("../app"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, repl := newVarsTestRequest(t, "", nil, nil)

	for i, tc := range []struct {
		root    string
		value   any
		want    string
		wantErr bool
	}{
		{root: "/srv/{v}", value: "a", want: "/srv/a"},
		{root: "/srv/{v}", value: "a/b", want: "/srv/a/b"},
		{root: "/srv/{v}", value: "a..b", want: "/srv/a..b"},
		{root: "/srv/{v}", value: ".a", want: "/srv/.a"},
		{root: "/srv/{v}", value: "", want: "/srv/."},
		{root: "/srv/{unknown}", want: "/srv/."},
		{root: "/srv/../{v}", value: "a", want: "/srv/../a"},
		{root: "/srv/{v}", value: "..", wantErr: true},
		{root: "/srv/{v}", value: ".", want: "/srv/."},
		{root: "/srv/{v}", value: "../etc", wantErr: true},
		{root: "/srv/{v}", value: "a/../..", wantErr: true},
		{root: "/srv/{v}", value: "a/.", want: "/srv/a/."},
		{root: "/srv/{v}", value: "/..", wantErr: true},
		{root: "/srv/{v}", value: []byte(".."), wantErr: true},
		{root: "/srv/tenant-{v}", value: "/../x", wantErr: true},
		{root: "{v}", value: "/srv/app", want: "/srv/app"},
		{root: "{v}", value: "../../app", wantErr: true},
		{root: "{v}/public", value: "..", wantErr: true},
		{root: "{v}", value: "/srv/../etc", wantErr: true},
		{root: "{v}", value: "./..", wantErr: true},
		{root: "{v}/{v}", value: "..", wantErr: true},
		{root: "{env.CADDY_TEST_ROOT}/{v}", value: "a", want: "../srv/../app/a"},
		{root: "/srv/{env.CADDY_TEST_ROOT}", want: "/srv/../srv/../app"},
		{root: "/srv/{file." + rootFile + "}", want: "/srv/../app"},
		{root: "{http.vars.root}/public", value: "/srv/../app", want: "/srv/../app/public"},
	} {
		repl.Set("v", tc.value)
		repl.Set("http.vars.root", tc.value)
		got, err := ExpandRoot(r, tc.root, ".")
		if tc.wantErr {
			if err == nil {
				t.Errorf("Test %d: ExpandRoot(%q) with %q = %q, want error", i, tc.root, tc.value, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("Test %d: ExpandRoot(%q) with %q: unexpected error: %v", i, tc.root, tc.value, err)
		}
		if got != tc.want {
			t.Errorf("Test %d: ExpandRoot(%q) with %q = %q, want %q", i, tc.root, tc.value, got, tc.want)
		}
	}
}

func TestExpandRootWindowsDotSegments(t *testing.T) {
	r, repl := newVarsTestRequest(t, "", nil, nil)
	for _, value := range []string{"...", ".. ", `a\..`, `..\x`} {
		repl.Set("v", value)
		if got, err := ExpandRoot(r, "C:/srv/{v}", "."); err == nil {
			t.Errorf("ExpandRoot with %q = %q, want error", value, got)
		}
	}
}

func TestCleanPathPreservesBytes(t *testing.T) {
	for b := 0; b < 256; b++ {
		if b == '/' {
			continue
		}
		input := "/public//byte" + string([]byte{byte(b)}) + "/file"
		if got := CleanPath(input, false); got != input {
			t.Errorf("CleanPath(%q, false) = %q; want unchanged bytes", input, got)
		}
	}
	for _, tc := range []struct {
		input, want string
	}{
		{"/\xff//a/../\xfe/", "/\xff//\xfe/"},
		{"/Äpfel//./�/../\xff", "/Äpfel//\xff"},
		{"//", "//"},
		{"///", "///"},
		{"//.", "/"},
		{"//..", "/"},
		{"a/..//b", "/b"},
		{".//", "/"},
		{"a//../../..", ".."},
		{"", "."},
		{"./", "./"},
		{"../", "../"},
	} {
		if got := CleanPath(tc.input, false); got != tc.want {
			t.Errorf("CleanPath(%q, false) = %q; want %q", tc.input, got, tc.want)
		}
	}
}

func TestCleanPathSlashPreservingSemantics(t *testing.T) {
	var check func([]string, int)
	check = func(segments []string, depth int) {
		p := strings.Join(segments, "/")
		for _, input := range []string{p, "/" + p, p + "/", "/" + p + "/"} {
			var marked strings.Builder
			for i := 0; i < len(input); i++ {
				if input[i] == '/' && i > 0 && input[i-1] == '/' {
					marked.WriteByte(0)
				}
				marked.WriteByte(input[i])
			}
			want := strings.ReplaceAll(cleanPath(marked.String()), "\x00", "")
			if got := CleanPath(input, false); got != want {
				t.Errorf("CleanPath(%q, false) = %q; want %q", input, got, want)
			}
		}
		if depth == 0 {
			return
		}
		for _, segment := range []string{"", "a", ".", "..", "Ä", "%2f", "a\xff"} {
			check(append(segments, segment), depth-1)
		}
	}
	check(nil, 4)
}

func TestCleanPath(t *testing.T) {
	for i, tc := range []struct {
		input        string
		mergeSlashes bool
		expect       string
	}{
		{
			input:  "/foo",
			expect: "/foo",
		},
		{
			input:  "/foo/",
			expect: "/foo/",
		},
		{
			input:  "//foo",
			expect: "//foo",
		},
		{
			input:        "//foo",
			mergeSlashes: true,
			expect:       "/foo",
		},
		{
			input:        "/foo//bar/",
			mergeSlashes: true,
			expect:       "/foo/bar/",
		},
		{
			input:  "/foo/./.././bar",
			expect: "/bar",
		},
		{
			input:  "/foo//./..//./bar",
			expect: "/foo//bar",
		},
		{
			input:  "/foo///./..//./bar",
			expect: "/foo///bar",
		},
		{
			input:  "/foo///./..//.",
			expect: "/foo//",
		},
		{
			input:  "/foo//./bar",
			expect: "/foo//bar",
		},
	} {
		actual := CleanPath(tc.input, tc.mergeSlashes)
		if actual != tc.expect {
			t.Errorf("Test %d [input='%s' mergeSlashes=%t]: Got '%s', expected '%s'",
				i, tc.input, tc.mergeSlashes, actual, tc.expect)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	for _, input := range []string{
		"", ":", "::", ":80", "example.com", "example.com:", "example.com:443",
		"127.0.0.1", "127.0.0.1:80", "::1", "[::1]", "[::1]:", "[::1]:443",
		"[fe80::1%en0]:8080", "[", "]", "[]", "a:b:c", "[a]b:c", "[a:b]:c",
	} {
		host, port, err := splitHostPort(input)
		wantHost, wantPort, wantErr := net.SplitHostPort(input)
		if host != wantHost || port != wantPort || (err == nil) != (wantErr == nil) {
			t.Errorf("splitHostPort(%q) = (%q, %q, %v); want (%q, %q, %v)",
				input, host, port, err, wantHost, wantPort, wantErr)
		}
	}
}
