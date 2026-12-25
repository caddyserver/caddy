package integration

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

// Path rules with an escape in their pattern must judge the file that
// file_server and php_fastcgi will use, however the request spells it.
func TestEscapedPathRulesMatchServedFile(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"uploads/shell.php", "adm panel/tool.php", "ok/page.php", "index.php"} {
		name = filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("content"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backend := startFakePHPFPM(t)

	for name, handler := range map[string]string{
		"file_server": "file_server",
		"php_fastcgi": "php_fastcgi " + backend,
	} {
		t.Run(name, func(t *testing.T) {
			tester := caddytest.NewTester(t)
			tester.InitServer(fmt.Sprintf(`
			{
				skip_install_trust
				admin localhost:2999
				http_port 9080
				grace_period 1ns
			}
			http://localhost:9080 {
				root * %[1]s
				@denied path /uploads/%%* /adm%%20panel/*
				respond @denied 403
				%[2]s
			}
			http://127.0.0.1:9080 {
				root * %[1]s
				@allowed path /ok/%%*
				handle @allowed {
					%[2]s
				}
				respond 403
			}
			`, filepath.ToSlash(root), handler), "caddyfile")

			for target, want := range map[string]int{
				"http://localhost:9080/ok/page.php":                                http.StatusOK,
				"http://localhost:9080/uploads/shell.php":                          http.StatusForbidden,
				"http://localhost:9080/x/%2e%2e/uploads/shell.php":                 http.StatusForbidden,
				"http://localhost:9080/dirindex/x%2f..%2f..%2fuploads%2fshell.php": http.StatusForbidden,
				"http://localhost:9080/uploads/shell.php/x":                        http.StatusForbidden,
				"http://localhost:9080/%2Fuploads/shell.php":                       http.StatusForbidden,
				"http://localhost:9080/%2Fadm%20panel/tool.php":                    http.StatusForbidden,
				"http://127.0.0.1:9080/ok/page.php":                                http.StatusOK,
				"http://127.0.0.1:9080/ok/x/..%2f..%2fuploads%2fshell.php":         http.StatusForbidden,
				"http://127.0.0.1:9080/ok/..%2fuploads%2fshell.php":                http.StatusForbidden,
			} {
				req, err := http.NewRequest(http.MethodGet, target, nil)
				if err != nil {
					t.Fatal(err)
				}
				tester.AssertResponseCode(req, want)
			}
		})
	}

	// front controllers still get paths that contain an escaped URL
	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	http://localhost:9080 {
		root * %s
		@denied path /uploads/%%*
		respond @denied 403
		php_fastcgi %s
	}
	`, filepath.ToSlash(root), backend), "caddyfile")
	tester.AssertGetResponse("http://localhost:9080/proxy/https%3A%2F%2Fexample.com%2Fx", http.StatusOK,
		"SCRIPT_FILENAME="+filepath.Join(root, "index.php"))
}
