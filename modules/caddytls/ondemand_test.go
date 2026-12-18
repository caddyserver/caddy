package caddytls

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

type nilRemoteAddrConn struct{ net.Conn }

func (nilRemoteAddrConn) RemoteAddr() net.Addr { return nil }

func TestPermissionByHTTP_NilConnAndRemoteAddr(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domain") != "example.com" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := PermissionByHTTP{
		Endpoint: srv.URL,
		logger:   zap.NewNop(),
		replacer: caddy.NewReplacer(),
	}

	cases := []struct {
		name string
		chi  *tls.ClientHelloInfo
	}{
		{name: "nil conn", chi: &tls.ClientHelloInfo{}},
		{name: "nil remote addr", chi: &tls.ClientHelloInfo{Conn: nilRemoteAddrConn{}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), certmagic.ClientHelloInfoCtxKey, tc.chi)
			if err := p.CertificateAllowed(ctx, "example.com"); err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}
		})
	}
}

func TestPermissionByHTTP_CancelledContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := PermissionByHTTP{
		Endpoint: srv.URL,
		logger:   zap.NewNop(),
		replacer: caddy.NewReplacer(),
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := p.CertificateAllowed(ctx, "example.com"); err == nil {
		t.Fatal("expected error for cancelled context, got nil")
	}
}
