package caddyhttp

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/caddyevents"
)

// A config that fails to start after binding some of its listeners must
// release them. Otherwise, where listeners are bound with SO_REUSEPORT, the
// kernel keeps routing connections to the rejected config.
func TestFailedStartReleasesListeners(t *testing.T) {
	reserve := func() (net.Listener, string) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln, ln.Addr().String()
	}
	free, addr := reserve()
	free.Close()
	busy, busyAddr := reserve() // no SO_REUSEPORT, so Caddy can't bind it
	defer busy.Close()

	config := func(body, listen string) []byte {
		return fmt.Appendf(nil, `{
			"admin": {"disabled": true, "config": {"persist": false}},
			"apps": {"http": {"servers": {"srv0": {
				"listen": [%s],
				"automatic_https": {"disable": true},
				"routes": [{"handle": [{"handler": "static_response", "body": %q}]}]
			}}}}
		}`, listen, body)
	}
	if err := caddy.Load(config("old", fmt.Sprintf("%q", addr)), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	if err := caddy.Load(config("rejected", fmt.Sprintf("%q, %q", addr, busyAddr)), true); err == nil {
		t.Fatal("expected the second config to fail to start")
	}

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	for range 50 {
		resp, err := client.Get("http://" + addr)
		if err != nil {
			t.Fatalf("running config stopped answering: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "old" {
			t.Fatalf("got response %q from the config that failed to start", body)
		}
	}
}
