package integration

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddytest"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(TestProtocolListenerWrapper{})
}

type connectionStater interface {
	ConnectionState() tls.ConnectionState
}

type handshakeContexter interface {
	HandshakeContext(context.Context) error
}

// TestProtocolListenerWrapper is a Caddy module that wraps the listener and
// can optionally ignore some methods that are implemented one the tls connection to
// test the behavior of Caddy when those methods are not implemented.
type TestProtocolListenerWrapper struct {
	IgnoreConnectionState  bool `json:"ignore_connection_state,omitempty"`
	IgnoreHandshakeContext bool `json:"ignore_handshake_context,omitempty"`
	logger                 *zap.Logger
}

func (TestProtocolListenerWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.test_protocol_listener_wrapper",
		New: func() caddy.Module { return new(TestProtocolListenerWrapper) },
	}
}

func (tw *TestProtocolListenerWrapper) Provision(ctx caddy.Context) error {
	tw.logger = ctx.Logger()
	return nil
}

func (tw *TestProtocolListenerWrapper) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "ignore_connection_state":
				if d.NextArg() {
					val, err := strconv.ParseBool(d.Val())
					if err != nil {
						return d.Errf("invalid boolean for ignore_connection_state: %v", err)
					}
					tw.IgnoreConnectionState = val
				} else {
					tw.IgnoreConnectionState = true
				}
			case "ignore_handshake_context":
				if d.NextArg() {
					val, err := strconv.ParseBool(d.Val())
					if err != nil {
						return d.Errf("invalid boolean for ignore_handshake_context: %v", err)
					}
					tw.IgnoreHandshakeContext = val
				} else {
					tw.IgnoreHandshakeContext = true
				}
			}
		}
	}
	return nil
}

func (tw *TestProtocolListenerWrapper) WrapListener(l net.Listener) net.Listener {
	return &wrappedListener{Listener: l, tw: tw}
}

type wrappedListener struct {
	net.Listener
	tw *TestProtocolListenerWrapper
}

func (wl *wrappedListener) Accept() (net.Conn, error) {
	conn, err := wl.Listener.Accept()
	if err != nil {
		return nil, err
	}

	cs, hasCS := conn.(connectionStater)
	hc, hasHC := conn.(handshakeContexter)

	wl.tw.logger.Info("accepted",
		zap.Bool("has_connection_state", hasCS),
		zap.Bool("has_handshake_context", hasHC),
		zap.Bool("connection_state_ignored", wl.tw.IgnoreConnectionState),
		zap.Bool("handshake_context_ignored", wl.tw.IgnoreConnectionState),
	)

	if hasCS && !wl.tw.IgnoreConnectionState {
		if hasHC && !wl.tw.IgnoreHandshakeContext {
			return &tlsHandshakeWrappedConn{Conn: conn, connectionStater: cs, handshakeContexter: hc}, nil
		}
		return &tlsWrappedConn{Conn: conn, connectionStater: cs}, nil
	}

	return &plainWrappedConn{Conn: conn}, nil
}

type plainWrappedConn struct{ net.Conn }

type tlsWrappedConn struct {
	net.Conn
	connectionStater
}

type tlsHandshakeWrappedConn struct {
	net.Conn
	connectionStater
	handshakeContexter
}

func newProtocolWithTLSTester(t *testing.T, serverVersions []string, clientVersions []string, ignoreConnectionState bool, ignoreHandshakeContext bool) *caddytest.Tester {
	const baseConfig = `
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		servers :9443 {
            protocols %s
			listener_wrappers {
				test_protocol_listener_wrapper {
					ignore_connection_state %t
					ignore_handshake_context %t
				}
			}
        }
	}
	localhost {
		respond "{http.request.tls.proto} {http.request.proto}"
	}
	`
	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(baseConfig, strings.Join(serverVersions, " "), ignoreConnectionState, ignoreHandshakeContext), "caddyfile")

	tr := tester.Client.Transport.(*http.Transport)
	tr.TLSClientConfig.NextProtos = clientVersions
	tr.Protocols = new(http.Protocols)
	if slices.Contains(clientVersions, "h2") {
		tr.ForceAttemptHTTP2 = true
		tr.Protocols.SetHTTP2(true)
	}
	if !slices.Contains(clientVersions, "http/1.1") {
		tr.Protocols.SetHTTP1(false)
	}

	return tester
}

func TestProtocolWithTLS(t *testing.T) {
	// The wrapper exposes the ConnectionState and HandshakeContext methods, so http server should be able to detect the protocol correctly.
	tests := []struct {
		serverVersions []string
		clientVersions []string
		expectedBody   string
		failed         bool
	}{
		{[]string{"h2"}, []string{"h2"}, "h2 HTTP/2.0", false},
		{[]string{"h2"}, []string{"http/1.1"}, "", true},
		{[]string{"h1"}, []string{"http/1.1"}, "http/1.1 HTTP/1.1", false},
		{[]string{"h1"}, []string{"h2"}, "", true},
		{[]string{"h2", "h1"}, []string{"h2"}, "h2 HTTP/2.0", false},
		{[]string{"h2", "h1"}, []string{"http/1.1"}, "http/1.1 HTTP/1.1", false},
	}
	for _, tc := range tests {
		tester := newProtocolWithTLSTester(t, tc.serverVersions, tc.clientVersions, false, false)
		t.Logf("running with server versions %v and client versions %v:", tc.serverVersions, tc.clientVersions)
		if tc.failed {
			resp, err := tester.Client.Get("https://localhost:9443")
			if err == nil {
				t.Errorf("unexpected response: %d", resp.StatusCode)
			}
		} else {
			tester.AssertGetResponse("https://localhost:9443", 200, tc.expectedBody)
		}
	}
	// The wrapper ignores the HandshakeContext method, mostly used by listener wrapper that already handles the handshake.
	// In this test, handshake won't be completed, h1 requests will succeed, h2 will fail due to incompatible wire format.
	tests = []struct {
		serverVersions []string
		clientVersions []string
		expectedBody   string
		failed         bool
	}{
		{[]string{"h2"}, []string{"h2"}, "", true},
		{[]string{"h2"}, []string{"http/1.1"}, "", true},
		{[]string{"h1"}, []string{"http/1.1"}, " HTTP/1.1", false},
		{[]string{"h1"}, []string{"h2"}, "", true},
		{[]string{"h2", "h1"}, []string{"h2"}, "", true},
		{[]string{"h2", "h1"}, []string{"http/1.1"}, " HTTP/1.1", false},
	}
	for _, tc := range tests {
		tester := newProtocolWithTLSTester(t, tc.serverVersions, tc.clientVersions, false, true)
		t.Logf("running with server versions %v and client versions %v:", tc.serverVersions, tc.clientVersions)
		if tc.failed {
			resp, err := tester.Client.Get("https://localhost:9443")
			if err == nil {
				t.Errorf("unexpected response: %d", resp.StatusCode)
			}
		} else {
			tester.AssertGetResponse("https://localhost:9443", 200, tc.expectedBody)
		}
	}
	// The wrapper ignores both the ConnectionState and HandshakeContext methods, the results should be the same as the previous test.
	for _, tc := range tests {
		tester := newProtocolWithTLSTester(t, tc.serverVersions, tc.clientVersions, true, true)
		t.Logf("running with server versions %v and client versions %v:", tc.serverVersions, tc.clientVersions)
		if tc.failed {
			resp, err := tester.Client.Get("https://localhost:9443")
			if err == nil {
				t.Errorf("unexpected response: %d", resp.StatusCode)
			}
		} else {
			tester.AssertGetResponse("https://localhost:9443", 200, tc.expectedBody)
		}
	}
}

func newProtocolWithoutTLSTester(t *testing.T, serverVersions []string, clientVersions []string) *caddytest.Tester {
	const baseConfig = `
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		servers :9080 {
            protocols %s
        }
	}
	http://localhost {
		respond "{http.request.proto}"
	}
	`
	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(baseConfig, strings.Join(serverVersions, " ")), "caddyfile")

	tr := tester.Client.Transport.(*http.Transport)
	tr.Protocols = new(http.Protocols)
	if slices.Contains(clientVersions, "h2c") {
		tr.Protocols.SetHTTP1(false)
		tr.Protocols.SetUnencryptedHTTP2(true)
	} else if slices.Contains(clientVersions, "http/1.1") {
		tr.Protocols.SetHTTP1(true)
		tr.Protocols.SetUnencryptedHTTP2(false)
	}

	return tester
}

func TestProtocolWithoutTLS(t *testing.T) {
	tests := []struct {
		serverVersions []string
		clientVersions []string
		expectedBody   string
		failed         bool
	}{
		{[]string{"h2c"}, []string{"h2c"}, "HTTP/2.0", false},
		{[]string{"h2c"}, []string{"http/1.1"}, "", true},
		{[]string{"h1"}, []string{"http/1.1"}, "HTTP/1.1", false},
		{[]string{"h1"}, []string{"h2c"}, "", true},
		{[]string{"h2c", "h1"}, []string{"h2c"}, "HTTP/2.0", false},
		{[]string{"h2c", "h1"}, []string{"http/1.1"}, "HTTP/1.1", false},
	}
	for _, tc := range tests {
		tester := newProtocolWithoutTLSTester(t, tc.serverVersions, tc.clientVersions)
		t.Logf("running with server versions %v and client versions %v:", tc.serverVersions, tc.clientVersions)
		if tc.failed {
			resp, err := tester.Client.Get("http://localhost:9080")
			if err == nil {
				t.Errorf("unexpected response: %d", resp.StatusCode)
			}
		} else {
			tester.AssertGetResponse("http://localhost:9080", 200, tc.expectedBody)
		}
	}
}
