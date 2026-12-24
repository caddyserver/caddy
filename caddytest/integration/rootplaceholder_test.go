package integration

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

// newTenantsDir creates base/tenants/a/index.txt and base/private/secret.txt.
func newTenantsDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	for name, content := range map[string]string{
		"tenants/a/index.txt": "tenant a",
		"private/secret.txt":  "secret",
	} {
		name = filepath.Join(base, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.ToSlash(base)
}

func tenantRequest(t *testing.T, uri, tenant string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, uri, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tenant != "" {
		req.Header.Set("X-Tenant", tenant)
	}
	return req
}

func TestRootPlaceholderRejectsDotSegments(t *testing.T) {
	base := newTenantsDir(t)

	for name, site := range map[string]string{
		"root directive": `root * %[1]s/tenants/{header.X-Tenant}
		file_server`,
		"file_server root": `file_server {
			root %[1]s/tenants/{header.X-Tenant}
		}`,
		"file matcher root": `@file file {
			root %[1]s/tenants/{header.X-Tenant}
			try_files {path}
		}
		respond @file "{http.matchers.file.absolute}"
		respond 404`,
		"templates file_root": `templates {
			root %[1]s/tenants/{header.X-Tenant}
		}
		respond "{{include .Req.URL.Path}}"`,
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
				`+site+`
			}
			`, base), "caddyfile")

			tester.AssertResponseCode(tenantRequest(t, "http://localhost:9080/index.txt", "a"), http.StatusOK)

			tester.AssertResponseCode(tenantRequest(t, "http://localhost:9080/index.txt", "./a"), http.StatusOK)

			for _, tenant := range []string{"..", "../private", "a/../../private"} {
				tester.AssertResponseCode(tenantRequest(t, "http://localhost:9080/secret.txt", tenant), http.StatusBadRequest)
			}
		})
	}
}

func TestRootPlaceholderRejectsDotSegmentsInQuery(t *testing.T) {
	base := newTenantsDir(t)

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	http://localhost:9080 {
		root * %s/tenants/{query.t}
		file_server
	}
	`, base), "caddyfile")

	tester.AssertGetResponse("http://localhost:9080/index.txt?t=a", http.StatusOK, "tenant a")
	tester.AssertResponseCode(tenantRequest(t, "http://localhost:9080/secret.txt?t=../private", ""), http.StatusBadRequest)
	tester.AssertResponseCode(tenantRequest(t, "http://localhost:9080/secret.txt?t=%2e%2e/private", ""), http.StatusBadRequest)
}

func TestRootPlaceholderKeepsOperatorDotSegments(t *testing.T) {
	base := newTenantsDir(t)
	t.Setenv("CADDY_TEST_TENANTS_ROOT", base+"/tenants/../private")

	for name, root := range map[string]string{
		"literal":    base + "/tenants/{header.X-Tenant}/../../private",
		"env":        "{env.CADDY_TEST_TENANTS_ROOT}",
		"env prefix": "{env.CADDY_TEST_TENANTS_ROOT}/../private",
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
				root * %s
				file_server
			}
			`, root), "caddyfile")

			tester.AssertResponse(tenantRequest(t, "http://localhost:9080/secret.txt", "a"), http.StatusOK, "secret")
		})
	}
}

func TestRootPlaceholderRejectsDotSegmentsFastCGI(t *testing.T) {
	base := newTenantsDir(t)
	backend := startFakePHPFPM(t)

	for name, site := range map[string]string{
		"root directive": `root * %[1]s/tenants/{header.X-Tenant}
		php_fastcgi %[2]s {
			index off
		}`,
		"transport root": `php_fastcgi %[2]s {
			root %[1]s/tenants/{header.X-Tenant}
			index off
		}`,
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
				`+site+`
			}
			`, base, backend), "caddyfile")

			tester.AssertResponse(tenantRequest(t, "http://localhost:9080/index.php", "a"), http.StatusOK,
				"SCRIPT_FILENAME="+filepath.Join(filepath.FromSlash(base), "tenants", "a", "index.php"))
			tester.AssertResponseCode(tenantRequest(t, "http://localhost:9080/secret.php", "../private"), http.StatusBadRequest)
		})
	}
}

// Error routes run with the request as it was before the root directive.
func TestRootPlaceholderOperatorDotSegmentsInErrorRoutes(t *testing.T) {
	base := newTenantsDir(t)

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	http://localhost:9080 {
		root * %s/tenants/../private
		file_server
		handle_errors {
			rewrite * /secret.txt
			file_server
		}
	}
	`, base), "caddyfile")

	tester.AssertGetResponse("http://localhost:9080/missing.txt", http.StatusNotFound, "secret")
}
