package reverseproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/quic-go/quic-go/http3"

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

func TestHTTPTransport_DialContext_ProxyProtocolDestinationAddr(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	dir, err := os.MkdirTemp("", "") // short enough for Unix sockets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	for _, tc := range []struct {
		client, network, listen string
		family                  proxyproto.AddressFamilyAndProtocol
		want                    string // instead of the address of the upstream
	}{
		{client: "192.0.2.10:40000", network: "tcp4", listen: "127.0.0.1:0", family: proxyproto.TCPv4},
		{client: "[2001:db8::10]:40000", network: "tcp6", listen: "[::1]:0", family: proxyproto.TCPv6},
		{client: "[2001:db8::10]:40000", network: "tcp4", listen: "127.0.0.1:0", family: proxyproto.TCPv6},
		{client: "192.0.2.10:40000", network: "tcp6", listen: "[::1]:0", family: proxyproto.TCPv6},
		{client: "192.0.2.10:40000", network: "unix", listen: filepath.Join(dir, "s"), family: proxyproto.TCPv4, want: "0.0.0.0:0"},
		{client: "[2001:db8::10]:40000", network: "unix", listen: filepath.Join(dir, "s"), family: proxyproto.TCPv6, want: "[::]:0"},
	} {
		for _, version := range []string{"v1", "v2"} {
			t.Run(fmt.Sprintf("%s from %s to %s", version, tc.client, tc.network), func(t *testing.T) {
				ln, err := net.Listen(tc.network, tc.listen)
				if err != nil {
					t.Skipf("listen: %v", err)
				}
				t.Cleanup(func() { ln.Close() })

				type headerResult struct {
					hdr *proxyproto.Header
					err error
				}
				resultCh := make(chan headerResult, 1)
				go func() {
					srvConn, err := ln.Accept()
					if err != nil {
						resultCh <- headerResult{err: err}
						return
					}
					defer srvConn.Close()
					_ = srvConn.SetReadDeadline(time.Now().Add(2 * time.Second))
					hdr, err := proxyproto.Read(bufio.NewReader(srvConn))
					resultCh <- headerResult{hdr: hdr, err: err}
				}()

				dialCtx := context.WithValue(context.Background(), caddyhttp.VarsCtxKey, make(map[string]any))
				caddyhttp.SetVar(dialCtx, proxyProtocolInfoVarKey, ProxyProtocolInfo{AddrPort: netip.MustParseAddrPort(tc.client)})

				rt, err := (&HTTPTransport{ProxyProtocol: version}).NewTransport(ctx)
				if err != nil {
					t.Fatalf("NewTransport: %v", err)
				}
				conn, err := rt.DialContext(dialCtx, tc.network, ln.Addr().String())
				if err != nil {
					t.Fatalf("DialContext: %v", err)
				}
				t.Cleanup(func() { conn.Close() })

				res := <-resultCh
				if res.err != nil {
					t.Fatalf("proxyproto.Read: %v", res.err)
				}
				if res.hdr.TransportProtocol != tc.family {
					t.Errorf("TransportProtocol = %#x, want %#x", res.hdr.TransportProtocol, tc.family)
				}
				if res.hdr.SourceAddr.String() != tc.client {
					t.Errorf("SourceAddr = %v, want %v", res.hdr.SourceAddr, tc.client)
				}
				want := tc.want
				if want == "" {
					want = ln.Addr().String()
				}
				if res.hdr.DestinationAddr.String() != want {
					t.Errorf("DestinationAddr = %v, want %v", res.hdr.DestinationAddr, want)
				}
			})
		}
	}
}

// Cleanup runs as soon as the config changes, but active requests still need their
// HTTP/3 connection, which is only closed once the server is done with all of them.
func TestHTTPTransportH3CleanupKeepsActiveRequests(t *testing.T) {
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	release := make(chan struct{})
	h3 := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(certs.TLS),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "before ")
			_ = http.NewResponseController(w).Flush()
			<-release
			_, _ = io.WriteString(w, "after")
		}),
	}
	defer h3.Close()
	go func() { _ = h3.Serve(pc) }()

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.WithValue(context.Background(), caddyhttp.ServerCtxKey, new(caddyhttp.Server))})
	defer cancel()
	h := &HTTPTransport{Versions: []string{"3"}, TLS: &TLSConfig{InsecureSkipVerify: true}}
	if err := h.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	defer h.closeH3()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+pc.LocalAddr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.h3Transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if err := h.Cleanup(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "before after" {
		t.Errorf("got %q, error: %v", body, err)
	}
}
