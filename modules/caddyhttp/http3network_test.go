package caddyhttp

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

const noHTTP3Network = "noh3test"

// networks can only be registered once per process, but tests may run repeatedly
var registerNoHTTP3Network = sync.OnceFunc(func() {
	caddy.RegisterNetwork(noHTTP3Network, func(ctx context.Context, _, _, _ string, _ uint, cfg net.ListenConfig) (any, error) {
		return cfg.Listen(ctx, "tcp", "127.0.0.1:0")
	})
})

// TestStartNetworkWithoutHTTP3 checks that a network which has no HTTP/3
// network registered only loses HTTP/3, instead of failing the whole config.
// See https://github.com/caddyserver/caddy/issues/8597.
func TestStartNetworkWithoutHTTP3(t *testing.T) {
	registerNoHTTP3Network()

	for _, tc := range []struct {
		name      string
		protocols []string
		wantErr   string
	}{
		{name: "default protocols"},
		{name: "h1 and h3", protocols: []string{"h1", "h3"}},
		{name: "h2 and h3", protocols: []string{"h2", "h3"}},
		{name: "only h3", protocols: []string{"h3"}, wantErr: "cannot handle HTTP/3 connections"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := map[string]any{
				"listen":                  []string{noHTTP3Network + "/example:443"},
				"automatic_https":         map[string]any{"disable": true},
				"tls_connection_policies": []any{map[string]any{}},
			}
			if tc.protocols != nil {
				server["protocols"] = tc.protocols
			}
			config, err := json.Marshal(map[string]any{
				"admin": map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
				"apps": map[string]any{
					"http": map[string]any{"servers": map[string]any{"test": server}},
					"tls":  map[string]any{"disable_storage_clean": true},
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			err = caddy.Load(config, true)
			t.Cleanup(func() { _ = caddy.Stop() })
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected config to load, got: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}
