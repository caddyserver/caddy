package reverseproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestHTTPTransportUnmarshalCaddyFileWithCaPools(t *testing.T) {
	const test_der_1 = `MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==`
	type args struct {
		d *caddyfile.Dispenser
	}
	tests := []struct {
		name              string
		args              args
		expectedTLSConfig TLSConfig
		wantErr           bool
	}{
		{
			name: "tls_trust_pool without a module argument returns an error",
			args: args{
				d: caddyfile.NewTestDispenser(
					`http {
					tls_trust_pool
				}`),
			},
			wantErr: true,
		},
		{
			name: "providing both 'tls_trust_pool' and 'tls_trusted_ca_certs' returns an error",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(
					`http {
					tls_trust_pool inline %s
					tls_trusted_ca_certs %s
				}`, test_der_1, test_der_1)),
			},
			wantErr: true,
		},
		{
			name: "setting 'tls_trust_pool' and 'tls_trusted_ca_certs' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(
					`http {
					tls_trust_pool inline {
						trust_der	%s
					}
					tls_trusted_ca_certs %s
				}`, test_der_1, test_der_1)),
			},
			wantErr: true,
		},
		{
			name: "using 'inline' tls_trust_pool loads the module successfully",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(
					`http {
						tls_trust_pool inline {
							trust_der	%s
						}
					}
				`, test_der_1)),
			},
			expectedTLSConfig: TLSConfig{CARaw: json.RawMessage(fmt.Sprintf(`{"provider":"inline","trusted_ca_certs":["%s"]}`, test_der_1))},
		},
		{
			name: "setting 'tls_trusted_ca_certs' and 'tls_trust_pool' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(
					`http {
						tls_trusted_ca_certs %s
						tls_trust_pool inline {
							trust_der	%s
						}
				}`, test_der_1, test_der_1)),
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ht := &HTTPTransport{}
			if err := ht.UnmarshalCaddyfile(tt.args.d); (err != nil) != tt.wantErr {
				t.Errorf("HTTPTransport.UnmarshalCaddyfile() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && !reflect.DeepEqual(&tt.expectedTLSConfig, ht.TLS) {
				t.Errorf("HTTPTransport.UnmarshalCaddyfile() = %v, want %v", ht, tt.expectedTLSConfig)
			}
		})
	}
}

func TestHTTPTransport_RequestHeaderOps_TLS(t *testing.T) {
	var ht HTTPTransport
	// When TLS is nil, expect no header ops
	if ops := ht.RequestHeaderOps(); ops != nil {
		t.Fatalf("expected nil HeaderOps when TLS is nil, got: %#v", ops)
	}

	// When TLS is configured, expect a HeaderOps that sets Host
	ht.TLS = &TLSConfig{}
	ops := ht.RequestHeaderOps()
	if ops == nil {
		t.Fatal("expected non-nil HeaderOps when TLS is set")
	}
	if ops.Set == nil {
		t.Fatalf("expected ops.Set to be non-nil, got nil")
	}
	if got := ops.Set.Get("Host"); got != "{http.reverse_proxy.upstream.hostport}" {
		t.Fatalf("unexpected Host value; want placeholder, got: %s", got)
	}
}

// TestHTTPTransport_DialTLSContext_ProxyProtocol verifies that when TLS and
// ProxyProtocol are both enabled, DialTLSContext is set. This is critical because
// ProxyProtocol modifies req.URL.Host to include client info with "->" separator
// (e.g., "[2001:db8::1]:12345->127.0.0.1:443"), which breaks Go's address parsing.
// Without a custom DialTLSContext, Go's HTTP library would fail with
// "too many colons in address" when trying to parse the mangled host.
func TestHTTPTransport_DialTLSContext_ProxyProtocol(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	tests := []struct {
		name                     string
		tls                      *TLSConfig
		proxyProtocol            string
		serverNameHasPlaceholder bool
		expectDialTLSContext     bool
	}{
		{
			name:                 "no TLS, no proxy protocol",
			tls:                  nil,
			proxyProtocol:        "",
			expectDialTLSContext: false,
		},
		{
			name:                 "TLS without proxy protocol",
			tls:                  &TLSConfig{},
			proxyProtocol:        "",
			expectDialTLSContext: false,
		},
		{
			name:                 "TLS with proxy protocol v1",
			tls:                  &TLSConfig{},
			proxyProtocol:        "v1",
			expectDialTLSContext: true,
		},
		{
			name:                 "TLS with proxy protocol v2",
			tls:                  &TLSConfig{},
			proxyProtocol:        "v2",
			expectDialTLSContext: true,
		},
		{
			name:                     "TLS with placeholder ServerName",
			tls:                      &TLSConfig{ServerName: "{http.request.host}"},
			proxyProtocol:            "",
			serverNameHasPlaceholder: true,
			expectDialTLSContext:     true,
		},
		{
			name:                     "TLS with placeholder ServerName and proxy protocol",
			tls:                      &TLSConfig{ServerName: "{http.request.host}"},
			proxyProtocol:            "v2",
			serverNameHasPlaceholder: true,
			expectDialTLSContext:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ht := &HTTPTransport{
				TLS:           tt.tls,
				ProxyProtocol: tt.proxyProtocol,
			}

			rt, err := ht.NewTransport(ctx)
			if err != nil {
				t.Fatalf("NewTransport() error = %v", err)
			}

			hasDialTLSContext := rt.DialTLSContext != nil
			if hasDialTLSContext != tt.expectDialTLSContext {
				t.Errorf("DialTLSContext set = %v, want %v", hasDialTLSContext, tt.expectDialTLSContext)
			}
		})
	}
}

func TestHTTPTransport_DialContext_ProxyProtocolClosesConnectionOnError(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	validAddrPort := netip.MustParseAddrPort("192.0.2.1:1234")
	tests := []struct {
		name      string
		version   string
		proxyInfo *ProxyProtocolInfo
	}{
		{
			name:    "missing proxy protocol info",
			version: "v1",
		},
		{
			name:      "unexpected proxy protocol version",
			version:   "v3",
			proxyInfo: &ProxyProtocolInfo{AddrPort: validAddrPort},
		},
		{
			name:      "unexpected remote address type",
			version:   "v1",
			proxyInfo: &ProxyProtocolInfo{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { listener.Close() })

			readResult := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					readResult <- err
					return
				}
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				var buf [1]byte
				_, err = conn.Read(buf[:])
				readResult <- err
			}()

			dialCtx := context.WithValue(context.Background(), caddyhttp.VarsCtxKey, make(map[string]any))
			if tt.proxyInfo != nil {
				caddyhttp.SetVar(dialCtx, proxyProtocolInfoVarKey, *tt.proxyInfo)
			}

			rt, err := (&HTTPTransport{ProxyProtocol: tt.version}).NewTransport(ctx)
			if err != nil {
				t.Fatalf("NewTransport: %v", err)
			}
			conn, err := rt.DialContext(dialCtx, "tcp", listener.Addr().String())
			if err == nil {
				conn.Close()
				t.Fatal("DialContext succeeded, want error")
			}

			if readErr := <-readResult; !errors.Is(readErr, io.EOF) {
				t.Fatalf("server read error = %v, want EOF after client connection close", readErr)
			}
		})
	}
}

// TestHTTPTransport_DialContext_DialInfoOverride is a regression test for
// issue #6447: a `tcp4/`-prefixed upstream silently fell back to plain `tcp`
// because dialContext only honored DialInfo for unix networks. PR #7300 widened
// the condition so DialInfo is honored when no upstream HTTP proxy is in use,
// and skipped (for non-unix networks) when one is. Both halves are pinned here.
func TestHTTPTransport_DialContext_DialInfoOverride(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	ht := &HTTPTransport{}
	rt, err := ht.NewTransport(ctx)
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}

	proxyURL, err := url.Parse("http://proxy.example:8080")
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}

	tests := []struct {
		name        string
		proxy       bool
		dialInfo    string
		defaultAddr string
	}{
		{
			// no proxy: DialInfo should be applied, so the dial lands on
			// the live listener despite the bogus default address.
			name:        "honors DialInfo when no proxy",
			proxy:       false,
			dialInfo:    ln.Addr().String(),
			defaultAddr: "127.0.0.1:1",
		},
		{
			// proxy active: DialInfo must NOT be applied for non-unix
			// networks; the default address (the live listener) is used.
			name:        "skips DialInfo when proxy active",
			proxy:       true,
			dialInfo:    "127.0.0.1:1",
			defaultAddr: ln.Addr().String(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dialCtx := context.WithValue(context.Background(), caddyhttp.VarsCtxKey, make(map[string]any))
			dialCtx = context.WithValue(dialCtx, dialInfoCtxKey, DialInfo{
				Network: "tcp4",
				Address: tt.dialInfo,
			})
			if tt.proxy {
				caddyhttp.SetVar(dialCtx, proxyVarKey, proxyURL)
			}

			conn, err := rt.DialContext(dialCtx, "tcp", tt.defaultAddr)
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			t.Cleanup(func() { conn.Close() })
			if got := conn.RemoteAddr().String(); got != ln.Addr().String() {
				t.Fatalf("conn.RemoteAddr() = %s, want %s", got, ln.Addr().String())
			}
		})
	}
}

// TestHTTPTransportH3UsesConfiguredTrustPool ensures that when the transport
// is configured for HTTP/3, the h3 transport's TLS client config carries the
// trust pool configured via the CA module (tls_trust_pool), not nil root CAs
// which would fall back to the system trust store.
//
// Regression test: NewTransport used to call MakeTLSClientConfig twice, once for
// the HTTP/1.1+2 transport and once for the HTTP/3 transport. The first call
// loads the CA module through ctx.LoadModule, which zeroes the raw module bytes
// afterwards, so the second call built a config with RootCAs == nil.
func TestHTTPTransportH3UsesConfiguredTrustPool(t *testing.T) {
	const testDER = `MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==`

	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	h := &HTTPTransport{
		Versions: []string{"3"},
		TLS: &TLSConfig{
			ServerName: "backend",
			CARaw:      json.RawMessage(fmt.Sprintf(`{"provider":"inline","trusted_ca_certs":[%q]}`, testDER)),
		},
	}

	rt, err := h.NewTransport(caddyCtx)
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if rt.TLSClientConfig == nil || rt.TLSClientConfig.RootCAs == nil {
		t.Fatal("HTTP/1.1+2 transport: expected RootCAs to be set from the configured trust pool")
	}
	if h.h3Transport == nil {
		t.Fatal("expected h3Transport to be configured when versions is [\"3\"]")
	}
	h3cfg := h.h3Transport.TLSClientConfig
	if h3cfg == nil {
		t.Fatal("HTTP/3 transport: expected non-nil TLS client config")
	}
	if h3cfg.RootCAs == nil {
		t.Fatal("HTTP/3 transport: RootCAs is nil; the configured trust pool was lost and the system roots would be used instead")
	}
	if !h3cfg.RootCAs.Equal(rt.TLSClientConfig.RootCAs) {
		t.Fatal("HTTP/3 transport: RootCAs differs from the HTTP/1.1+2 transport's RootCAs")
	}
	if h3cfg.ServerName != "backend" {
		t.Errorf("HTTP/3 transport: ServerName = %q, want %q", h3cfg.ServerName, "backend")
	}
	// the h3 transport must own its own copy of the config, since both
	// transports mutate their TLS config independently
	if h3cfg == rt.TLSClientConfig {
		t.Fatal("HTTP/3 transport: TLS client config must be a clone, not the same pointer as the HTTP/1.1+2 transport's")
	}
}

func TestTLSConfigRejectsUnknownCurve(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	tc := &TLSConfig{Curves: []string{"X25519"}}
	if _, err := tc.MakeTLSClientConfig(ctx); err == nil {
		t.Fatal("expected an error for an unknown curve, got nil")
	}
}

// recordingReader records the capacity of the largest buffer it was given.
type recordingReader struct {
	io.Reader
	maxCap int
}

func (r *recordingReader) Read(p []byte) (int, error) {
	r.maxCap = max(r.maxCap, cap(p))
	return r.Reader.Read(p)
}

// syscallConnReader looks like a file or socket.
type syscallConnReader struct{ io.Reader }

func (syscallConnReader) SyscallConn() (syscall.RawConn, error) {
	return nil, errors.ErrUnsupported
}

// dialPooledTCPConn connects to a local listener with an HTTPTransport.
// The returned channel receives everything that was sent.
func dialPooledTCPConn(t *testing.T) (pooledTCPConn, <-chan []byte) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	received := make(chan []byte, 1)
	go func() {
		defer close(received)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b, _ := io.ReadAll(conn)
		received <- b
	}()

	rt, err := new(HTTPTransport).NewTransport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := rt.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	pooled, ok := conn.(pooledTCPConn)
	if !ok {
		t.Fatalf("connection is a %T, want pooledTCPConn", conn)
	}
	return pooled, received
}

func TestPooledTCPConnReadFrom(t *testing.T) {
	content := strings.Repeat("0123456789abcdef", 6000) // several buffers
	errRead := errors.New("read failed")

	for _, tc := range []struct {
		name    string
		src     io.Reader
		limit   int64 // no limit if 0
		want    string
		wantCap int // capacity of the copy buffer
		wantErr error
	}{
		{name: "no limit", src: strings.NewReader(content), want: content, wantCap: defaultBufferSize},
		{name: "large", src: strings.NewReader(content), limit: 70000, want: content[:70000], wantCap: defaultBufferSize},
		{name: "large but short", src: strings.NewReader("hello"), limit: 70000, want: "hello", wantCap: defaultBufferSize},
		{name: "small", src: strings.NewReader(content), limit: 1024, want: content[:1024], wantCap: 1024},
		{
			name: "large with read error", src: io.MultiReader(strings.NewReader("hello"), iotest.ErrReader(errRead)),
			limit: 70000, want: "hello", wantCap: defaultBufferSize, wantErr: errRead,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, received := dialPooledTCPConn(t)
			rec := &recordingReader{Reader: struct{ io.Reader }{tc.src}}
			var src io.Reader = rec
			if tc.limit > 0 {
				src = io.LimitReader(rec, tc.limit)
			}

			n, err := conn.ReadFrom(src)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
			// statusError depends on errors being wrapped like net.TCPConn does it
			if opErr, ok := err.(*net.OpError); err != nil && (!ok || opErr.Op != "readfrom") {
				t.Errorf("error is a %T (%v), want a readfrom *net.OpError", err, err)
			}
			if n != int64(len(tc.want)) {
				t.Errorf("copied %d bytes, want %d", n, len(tc.want))
			}
			if rec.maxCap != tc.wantCap {
				t.Errorf("copy buffer has a capacity of %d bytes, want %d", rec.maxCap, tc.wantCap)
			}
			conn.Close()
			if got := <-received; !bytes.Equal(got, []byte(tc.want)) {
				t.Errorf("backend received %d bytes that differ from the %d bytes sent", len(got), len(tc.want))
			}
		})
	}
}

func TestPooledTCPConnReusesBuffers(t *testing.T) {
	body := make([]byte, defaultBufferSize)
	for _, tc := range []struct {
		name      string
		wrap      func(io.Reader) io.Reader
		wantReuse bool
	}{
		{"request body", func(r io.Reader) io.Reader { return struct{ io.Reader }{r} }, true},
		{"file or socket", func(r io.Reader) io.Reader { return syscallConnReader{r} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if conn, err := ln.Accept(); err == nil {
					_, _ = io.Copy(io.Discard, conn)
					conn.Close()
				}
			}()
			tcpConn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer tcpConn.Close()
			conn := pooledTCPConn{tcpConn.(*net.TCPConn)}

			const runs = 200
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range runs {
				src := io.LimitReader(tc.wrap(bytes.NewReader(body)), int64(len(body)))
				if _, err := conn.ReadFrom(src); err != nil {
					t.Fatal(err)
				}
			}
			runtime.ReadMemStats(&after)

			// the race detector makes sync.Pool drop some buffers, so allow for that
			perRun := (after.TotalAlloc - before.TotalAlloc) / runs
			if reused := perRun < defaultBufferSize/2; reused != tc.wantReuse {
				t.Errorf("allocated %d bytes per call; buffers reused = %t, want %t", perRun, reused, tc.wantReuse)
			}
		})
	}
}
