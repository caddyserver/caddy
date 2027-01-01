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

package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddytest"
)

func init() {
	caddy.RegisterModule(testTLSConnWrapper{})
}

// testTLSConnWrapper is a listener wrapper for after TLS. Its connections
// aren't *tls.Conn, and Mode decides which methods of it they have.
type testTLSConnWrapper struct {
	Mode string `json:"mode"`
}

func (testTLSConnWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.test_tls_conn",
		New: func() caddy.Module { return new(testTLSConnWrapper) },
	}
}

func (w *testTLSConnWrapper) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if !d.Args(&w.Mode) {
		return d.ArgErr()
	}
	return nil
}

func (w *testTLSConnWrapper) WrapListener(ln net.Listener) net.Listener {
	return testTLSConnListener{ln, w.Mode}
}

type testTLSConnListener struct {
	net.Listener
	mode string
}

type (
	connectionStater   interface{ ConnectionState() tls.ConnectionState }
	handshakeContexter interface{ HandshakeContext(context.Context) error }
)

func (l testTLSConnListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tlsConn := conn.(*tls.Conn)
	switch l.mode {
	case "handshake_context":
		return struct {
			net.Conn
			connectionStater
			handshakeContexter
		}{conn, tlsConn, tlsConn}, nil
	case "handshake_done":
		_ = tlsConn.Handshake() // the server gets the error when it reads
		fallthrough
	case "connection_state":
		return struct {
			net.Conn
			connectionStater
		}{conn, tlsConn}, nil
	default:
		return struct{ net.Conn }{conn}, nil
	}
}

// testProtocol makes a request using only the given protocol (h1, h2
// or h2c), and expects the connection to be refused if expected is empty.
func testProtocol(t *testing.T, tester *caddytest.Tester, url, protocol, expected string) {
	t.Helper()
	if t.Failed() {
		return
	}
	tr := tester.Client.Transport.(*http.Transport)
	tr.CloseIdleConnections()
	tr.Protocols = new(http.Protocols)
	switch protocol {
	case "h1":
		tr.Protocols.SetHTTP1(true)
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	case "h2":
		tr.Protocols.SetHTTP2(true)
		tr.TLSClientConfig.NextProtos = []string{"h2"}
	case "h2c":
		tr.Protocols.SetUnencryptedHTTP2(true)
	}
	if expected != "" {
		tester.AssertGetResponse(url, 200, expected)
		return
	}
	resp, err := tester.Client.Get(url)
	if err == nil {
		resp.Body.Close()
		t.Errorf("unexpected response: %d %s", resp.StatusCode, resp.Proto)
	} else if opErr := (*net.OpError)(nil); errors.As(err, &opErr) && opErr.Op == "dial" {
		t.Errorf("the server isn't listening: %v", err)
	}
}

func TestProtocolWithTLS(t *testing.T) {
	for _, wrapper := range []string{"", "handshake_context", "handshake_done", "connection_state", "hidden"} {
		for _, tc := range []struct {
			protocols, h1, h2 string
		}{
			{"h1", "http/1.1 HTTP/1.1", ""},
			{"h2", "", "h2 HTTP/2.0"},
			{"h1 h2", "http/1.1 HTTP/1.1", "h2 HTTP/2.0"},
		} {
			t.Run(wrapper+" "+tc.protocols, func(t *testing.T) {
				var wrappers string
				if wrapper != "" {
					wrappers = "listener_wrappers {\ntest_tls_conn " + wrapper + "\n}"
				}
				tester := caddytest.NewTester(t)
				tester.InitServer(fmt.Sprintf(`
				{
					skip_install_trust
					admin localhost:2999
					http_port  9080
					https_port 9443
					servers :9443 {
						protocols %s
						%s
					}
				}
				a.caddy.localhost {
					tls /a.caddy.localhost.crt /a.caddy.localhost.key
					respond "{http.request.tls.proto} {http.request.proto}"
				}
				`, tc.protocols, wrappers), "caddyfile")

				h1, h2 := tc.h1, tc.h2
				if wrapper == "hidden" {
					// the server can't know that the connection uses TLS
					if h1 != "" {
						h1 = " HTTP/1.1"
					}
					if h2 != "" {
						h2 = " HTTP/2.0"
					}
				}
				testProtocol(t, tester, "https://a.caddy.localhost:9443", "h1", h1)
				testProtocol(t, tester, "https://a.caddy.localhost:9443", "h2", h2)
			})
		}
	}
}

func TestProtocolWithoutTLS(t *testing.T) {
	// each server has two listeners, which can have different protocols
	for _, tc := range []struct {
		protocols string
		h1, h2c   string
		h1b, h2cb string
	}{
		{`"protocols": ["h1"]`, "HTTP/1.1", "", "HTTP/1.1", ""},
		{`"protocols": ["h1", "h2"]`, "HTTP/1.1", "", "HTTP/1.1", ""},
		{`"protocols": ["h2c"]`, "", "HTTP/2.0", "", "HTTP/2.0"},
		{`"protocols": ["h1", "h2c"]`, "HTTP/1.1", "HTTP/2.0", "HTTP/1.1", "HTTP/2.0"},
		{`"listen_protocols": [["h1"], ["h1", "h2c"]]`, "HTTP/1.1", "", "HTTP/1.1", "HTTP/2.0"},
		{`"listen_protocols": [["h2c"], ["h1", "h2c"]]`, "", "HTTP/2.0", "HTTP/1.1", "HTTP/2.0"},
	} {
		t.Run(tc.protocols, func(t *testing.T) {
			tester := caddytest.NewTester(t)
			tester.InitServer(fmt.Sprintf(`{
				"admin": {"listen": "localhost:2999"},
				"apps": {"http": {"servers": {"srv0": {
					"listen": [":9080", ":9081"],
					%s,
					"routes": [{"handle": [{"handler": "static_response", "body": "{http.request.proto}"}]}]
				}}}}
			}`, tc.protocols), "json")
			testProtocol(t, tester, "http://localhost:9080", "h1", tc.h1)
			testProtocol(t, tester, "http://localhost:9080", "h2c", tc.h2c)
			testProtocol(t, tester, "http://localhost:9081", "h1", tc.h1b)
			testProtocol(t, tester, "http://localhost:9081", "h2c", tc.h2cb)
		})
	}
}
