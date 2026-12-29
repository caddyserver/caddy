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

package caddyhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

const noHTTP3Network = "noh3test"

// address of the last listener on noHTTP3Network
var noHTTP3Addr string

// networks can only be registered once per process, but tests may run repeatedly
var registerNoHTTP3Network = sync.OnceFunc(func() {
	caddy.RegisterNetwork(noHTTP3Network, func(ctx context.Context, _, _, _ string, _ uint, cfg net.ListenConfig) (any, error) {
		ln, err := cfg.Listen(ctx, "tcp", "127.0.0.1:0")
		if err == nil {
			noHTTP3Addr = ln.Addr().String()
		}
		return ln, err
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
		wantProto string
		wantErr   string
	}{
		{name: "default protocols", wantProto: "HTTP/2.0"},
		{name: "h1 and h3", protocols: []string{"h1", "h3"}, wantProto: "HTTP/1.1"},
		{name: "h2 and h3", protocols: []string{"h2", "h3"}, wantProto: "HTTP/2.0"},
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
					"tls": map[string]any{
						"disable_storage_clean": true,
						"certificates": map[string]any{"load_files": []any{map[string]any{
							"certificate": "../../caddytest/a.caddy.localhost.crt",
							"key":         "../../caddytest/a.caddy.localhost.key",
						}}},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			err = caddy.Load(config, true)
			t.Cleanup(func() { _ = caddy.Stop() })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected config to load, got: %v", err)
			}

			transport := &http.Transport{
				TLSClientConfig:   &tls.Config{ServerName: "a.caddy.localhost", InsecureSkipVerify: true}, //nolint:gosec
				ForceAttemptHTTP2: true,
			}
			defer transport.CloseIdleConnections()
			resp, err := (&http.Client{Transport: transport}).Get("https://" + noHTTP3Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.Proto != tc.wantProto {
				t.Errorf("expected %s, got %s", tc.wantProto, resp.Proto)
			}
			if altSvc := resp.Header.Get("Alt-Svc"); altSvc != "" {
				t.Errorf("HTTP/3 must not be advertised, got Alt-Svc: %s", altSvc)
			}
		})
	}
}
