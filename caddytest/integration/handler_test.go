package integration

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestBrowse(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	http://localhost:9080 {
		file_server browse
	}
  `, "caddyfile")

	req, err := http.NewRequest(http.MethodGet, "http://localhost:9080/", nil)
	if err != nil {
		t.Fail()
		return
	}
	tester.AssertResponseCode(req, 200)
}

func TestRespondWithJSON(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	localhost {
		respond {http.request.body}
	}
  `, "caddyfile")

	res, _ := tester.AssertPostResponseBody("https://localhost:9443/",
		nil,
		bytes.NewBufferString(`{
		"greeting": "Hello, world!"
	}`), 200, `{
		"greeting": "Hello, world!"
	}`)
	if res.Header.Get("Content-Type") != "application/json" {
		t.Errorf("expected Content-Type to be application/json, but was %s", res.Header.Get("Content-Type"))
	}
}

func TestRequestBodyPlaceholderRespectsMaxSizeInTemplate(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	http://localhost:9080 {
		request_body {
			max_size 10
		}
		respond "{{placeholder \"http.request.body\"}}"
		templates
	}
  `, "caddyfile")

	res := tester.AssertResponseCode(newUnknownLengthPost(t, "abcdefghijklm"), http.StatusRequestEntityTooLarge)
	res.Body.Close()
}

func TestRequestBodyPlaceholderRespectsMaxSizeInVarsRegexp(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	http://localhost:9080 {
		request_body {
			max_size 10
		}
		@bigbody {
			vars_regexp {http.request.body} "^.{20}"
		}
		handle @bigbody {
			respond "the body was too long matched"
		}
		respond "no match"
	}
  `, "caddyfile")

	res := tester.AssertResponseCode(newUnknownLengthPost(t, "abcdefghijklmnopqrstuvwxyz"), http.StatusRequestEntityTooLarge)
	res.Body.Close()
}

func TestRequestBodyPlaceholderDirectRespondExpansion(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	http://localhost:9080 {
		request_body {
			max_size 10
		}
		respond "{http.request.body}"
	}
  `, "caddyfile")

	// direct placeholder consumers expand the sanitized request-body limit
	// marker to its text instead of failing the request with 413; only the
	// templates and vars matchers propagate the 413 status
	tester.AssertResponse(newUnknownLengthPost(t, "abcdefghijklm"), http.StatusOK, "request body: http: request body too large")
}

// newUnknownLengthPost sends no Content-Length, so the body gets past
// request_body's early check and max_size trips while handlers read it.
func newUnknownLengthPost(t *testing.T, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://localhost:9080/", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("creating request: %v", err)
	}
	req.ContentLength = -1
	return req
}

func TestRequestBodyMaxSizeLimitsErrorRoute(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	http://localhost:9080 {
		request_body {
			max_size 10
		}
		respond "next handler reached"
		handle_errors {
			respond "{http.request.body}" {err.status_code}
		}
	}
  `, "caddyfile")

	// the declared length is rejected before respond runs, and the error
	// route reading the body must still be held to max_size
	tester.AssertPostResponseBody("http://localhost:9080/", nil, bytes.NewBufferString("abcdefghijklm"), http.StatusRequestEntityTooLarge, "request body: http: request body too large")
}

func TestErrorRoutesDoNotServeInvalidHostPath(t *testing.T) {
	base := t.TempDir()
	sites := filepath.Join(base, "sites")
	if err := os.MkdirAll(filepath.Join(sites, "a.example"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sites, "a.example", "index.txt"), []byte("site a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "secret.txt"), []byte("OUTSIDE SITES ROOT"), 0o600); err != nil {
		t.Fatal(err)
	}

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	:9080 {
		root * %[1]q
		file_server
		handle_errors {
			root * %[1]q
			file_server
		}
	}
	`, filepath.ToSlash(sites)+"/{host}"), "caddyfile")

	get := func(host, path string) (int, string) {
		conn, err := net.Dial("tcp", "127.0.0.1:9080")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// raw request: http.Client won't send a dot-only Host
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}

	if code, body := get("a.example", "/index.txt"); code != http.StatusOK || body != "site a" {
		t.Fatalf("valid host: got %d %q", code, body)
	}
	for _, host := range []string{"..", "[..]:9080"} {
		code, body := get(host, "/secret.txt")
		if code != http.StatusBadRequest || strings.Contains(body, "OUTSIDE SITES ROOT") {
			t.Errorf("host %q: got %d %q", host, code, body)
		}
	}
	// a single dot would make the root the directory of all sites
	if code, body := get(".", "/a.example/index.txt"); code != http.StatusBadRequest || strings.Contains(body, "site a") {
		t.Errorf("host %q: got %d %q", ".", code, body)
	}
}
