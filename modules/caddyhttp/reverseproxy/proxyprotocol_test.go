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

package reverseproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pires/go-proxyproto"
	"github.com/pires/go-proxyproto/tlvparse"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestProxyProtocolTLSInfo(t *testing.T) {
	cert := &x509.Certificate{}
	const (
		ssl  = tlvparse.PP2_BITFIELD_CLIENT_SSL
		conn = tlvparse.PP2_BITFIELD_CLIENT_CERT_CONN
		sess = tlvparse.PP2_BITFIELD_CLIENT_CERT_SESS
	)

	type step struct {
		state    *tls.ConnectionState
		client   uint8 // zero if there should be no TLS info
		version  string
		verified bool
	}
	steps := []step{
		{state: nil},
		{state: &tls.ConnectionState{Version: tls.VersionTLS13}, client: ssl, version: "TLSv1.3"},
		{state: &tls.ConnectionState{Version: tls.VersionTLS12}, client: ssl, version: "TLSv1.2"},
		{
			state: &tls.ConnectionState{
				Version:          tls.VersionTLS13,
				PeerCertificates: []*x509.Certificate{cert},
				VerifiedChains:   [][]*x509.Certificate{{cert}},
			},
			client: ssl | conn | sess, version: "TLSv1.3", verified: true,
		},
		{
			state:  &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, DidResume: true},
			client: ssl | sess, version: "TLSv1.3",
		},
		// the client may be back without TLS
		{state: nil},
	}

	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			type connCtxKey struct{}
			headers := make(chan *proxyproto.Header, 1)
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				headers <- r.Context().Value(connCtxKey{}).(*proxyproto.Conn).ProxyHeader()
			}))
			backend.Listener.Close()
			backend.Listener = &proxyproto.Listener{Listener: ln}
			backend.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
				return context.WithValue(ctx, connCtxKey{}, c)
			}
			backend.Start()
			defer backend.Close()

			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			transport := &HTTPTransport{ProxyProtocol: version}
			transport.Transport, err = transport.NewTransport(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.Transport.CloseIdleConnections()
			h := minimalHandler(0, &Upstream{Host: new(Host), Dial: ln.Addr().String()})
			h.Transport = transport

			for i, s := range steps {
				req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				req.TLS = s.state
				req = prepareTestRequest(req)
				// a client IP from a header has no port, so
				// connections can't be told apart by it
				caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "192.0.2.1")
				rec := httptest.NewRecorder()
				if err := h.ServeHTTP(rec, req, nil); err != nil {
					t.Fatalf("Step %d: %v", i, err)
				}
				header := <-headers
				if header == nil || header.SourceAddr.(*net.TCPAddr).IP.String() != "192.0.2.1" {
					t.Fatalf("Step %d: unexpected header %+v", i, header)
				}
				tlvs, err := header.TLVs()
				if err != nil {
					t.Fatalf("Step %d: %v", i, err)
				}
				info, ok := tlvparse.FindSSL(tlvs)
				if want := version == "v2" && s.client != 0; ok != want {
					t.Fatalf("Step %d: TLS info present: %t, want %t", i, ok, want)
				}
				if !ok {
					continue
				}
				if actual, _ := info.SSLVersion(); actual != s.version {
					t.Errorf("Step %d: expected version %q, got %q", i, s.version, actual)
				}
				if info.Client != s.client || info.Verified() != s.verified {
					t.Errorf("Step %d: unexpected client %x, verified %t", i, info.Client, info.Verified())
				}
			}
		})
	}
}
