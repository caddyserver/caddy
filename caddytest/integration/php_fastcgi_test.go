package integration

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestPHPFastCGICanonicalPathRedirect(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"index.php", "dir/index.php", "both.php", "both/index.php", "hello.php", "robots.txt"} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("static"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		_ = fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, fcgi.ProcessEnv(r)["SCRIPT_FILENAME"])
		}))
	}()

	for name, subdirectives := range map[string]string{
		"default":            "",
		"glob index":         "index inde[x].php",
		"explicit try_files": "try_files {path} {path}/index.php index.php",
		"index after script": "try_files {path} {path}.php {path}/index.php index.php",
		"index first":        "try_files {path}/index.php index.php",
	} {
		t.Run(name, func(t *testing.T) {
			if name == "glob index" && runtime.GOOS == "windows" {
				t.Skip("the file matcher doesn't expand globs on Windows")
			}
			tester := caddytest.NewTester(t)
			tester.InitServer(fmt.Sprintf(`
				{
					skip_install_trust
					admin localhost:2999
					http_port 9080
				}
				http://localhost:9080 {
					root %q
					php_fastcgi %s {
						%s
					}
					file_server
				}
			`, filepath.ToSlash(root), ln.Addr(), subdirectives), "caddyfile")
			tester.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}

			// only redirect to a directory if its index is the entry that matched
			bothLocation, bothScript := "./both/", ""
			if name == "index after script" {
				bothLocation, bothScript = "", "both.php"
			}
			// without {path}, static files go to the front controller
			robotsScript := ""
			if name == "index first" {
				robotsScript = "index.php"
			}

			for path, want := range map[string]struct{ location, script string }{
				"/both":                  {location: bothLocation, script: bothScript},
				"/dir":                   {location: "./dir/"},
				"/dir?a=b":               {location: "./dir/?a=b"},
				"//example.com/..%2fdir": {location: "./..%2fdir/"},
				"/dir/index.php":         {script: "dir/index.php"},
				"/dir/index.php/info":    {script: "dir/index.php"},
				"/hello.php":             {script: "hello.php"},
				"/missing/path":          {script: "index.php"},
				"/robots.txt":            {script: robotsScript},
			} {
				resp, err := tester.Client.Get("http://localhost:9080" + path)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}

				if want.location != "" {
					if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != want.location {
						t.Errorf("%s: got %d to %q, want 308 to %q", path, resp.StatusCode, resp.Header.Get("Location"), want.location)
					}
					continue
				}
				wantBody := "static"
				if want.script != "" {
					wantBody = filepath.Join(root, filepath.FromSlash(want.script))
				}
				if resp.StatusCode != http.StatusOK || string(body) != wantBody {
					t.Errorf("%s: got %d %q, want 200 %q", path, resp.StatusCode, body, wantBody)
				}
			}
		})
	}
}
