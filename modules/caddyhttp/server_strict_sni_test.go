package caddyhttp

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Strict SNI-Host enforcement is what keeps a handshake that matched a
// connection policy without client authentication from being used to reach a
// host whose policy requires one. caddytls matches those policies on
// ASCII-lowercased server names (and punycodes a server name that is not
// ASCII), so folding Unicode here would let the two layers disagree.
func TestStrictSNIHostFoldsASCIIOnly(t *testing.T) {
	strict := true
	server := &Server{StrictSNIHost: &strict}

	for _, tc := range []struct {
		name       string
		serverName string
		host       string
		wantServed bool
	}{
		{name: "same name", serverName: "secure.example.com", host: "secure.example.com", wantServed: true},
		{name: "ascii case and port", serverName: "Secure.Example.COM", host: "secure.example.com:443", wantServed: true},
		{name: "other name", serverName: "public.example.com", host: "secure.example.com", wantServed: false},
		{name: "latin small letter long s", serverName: "\u017Fecure.example.com", host: "secure.example.com", wantServed: false},
		{name: "kelvin sign", serverName: "\u212Aeys.example.com", host: "keys.example.com", wantServed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var served bool
			next := HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				served = true
				return nil
			})

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tc.host
			req.TLS = &tls.ConnectionState{ServerName: tc.serverName, HandshakeComplete: true}

			err := server.enforcementHandler(httptest.NewRecorder(), req, next)

			if served != tc.wantServed {
				t.Fatalf("request reached the handler chain: %v, want %v", served, tc.wantServed)
			}
			if tc.wantServed {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			handlerErr, ok := errors.AsType[HandlerError](err)
			if !ok || handlerErr.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("expected %d, got %v", http.StatusMisdirectedRequest, err)
			}
		})
	}
}
