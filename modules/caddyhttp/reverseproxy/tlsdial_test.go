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
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/quic-go/quic-go/http3"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/internal/network"
)

// testTLSUpstream is an upstream that records the connections to it.
type testTLSUpstream struct {
	addr   string
	h3Addr string // for HTTP/3
	cert   *x509.Certificate

	mu          sync.Mutex
	serverNames []string // of each TLS handshake
}

func newTestTLSUpstream(t *testing.T) *testTLSUpstream {
	u := new(testTLSUpstream)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Host, " via ", r.TLS.ServerName)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u.addr, u.cert = srv.Listener.Addr().String(), srv.Certificate()
	record := func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.serverNames = append(u.serverNames, hello.ServerName)
		return nil, nil
	}
	srv.TLS.GetConfigForClient = record

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u.h3Addr = udp.LocalAddr().String()
	h3 := &http3.Server{
		Handler:   srv.Config.Handler,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: srv.TLS.Certificates, GetConfigForClient: record}),
	}
	go h3.Serve(udp)
	t.Cleanup(func() { h3.Close(); udp.Close() })
	return u
}

func pipe(a, b net.Conn) {
	go func() { _, _ = io.Copy(a, b); a.Close() }()
	_, _ = io.Copy(b, a)
	b.Close()
}

// newTestConnectProxy returns the address of an HTTP
// proxy, and its certificate if it uses TLS.
func newTestConnectProxy(t *testing.T, useTLS bool, auth string) (string, *x509.Certificate) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "not a CONNECT request", http.StatusMethodNotAllowed)
			return
		}
		r.Header.Set("Authorization", r.Header.Get("Proxy-Authorization"))
		if user, password, _ := r.BasicAuth(); auth != "" && user+":"+password != auth {
			http.Error(w, "wrong password", http.StatusProxyAuthRequired)
			return
		}
		upstream, err := net.Dial("tcp", r.RequestURI)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		pipe(client, upstream)
	}))
	if useTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), srv.Certificate()
}

// newTestSOCKS5Proxy returns the address of a SOCKS5 proxy (see RFC 1928 and RFC 1929).
func newTestSOCKS5Proxy(t *testing.T, auth string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serve := func(conn net.Conn) error {
		rd := bufio.NewReader(conn)
		read := func(n byte) []byte {
			buf := make([]byte, n)
			_, _ = io.ReadFull(rd, buf)
			return buf
		}
		methods := read(read(2)[1])
		method := byte(0)
		if auth != "" {
			method = 2
		}
		if !slices.Contains(methods, method) {
			_, err := conn.Write([]byte{5, 0xff})
			return errors.Join(err, errors.New("no acceptable method"))
		}
		_, _ = conn.Write([]byte{5, method})
		if auth != "" {
			user := read(read(2)[1])
			password := read(read(1)[0])
			if string(user)+":"+string(password) != auth {
				_, err := conn.Write([]byte{1, 1})
				return errors.Join(err, errors.New("wrong password"))
			}
			_, _ = conn.Write([]byte{1, 0})
		}
		var host string
		switch read(4)[3] { // address type
		case 1:
			host = net.IP(read(4)).String()
		case 3:
			host = string(read(read(1)[0]))
		}
		port := read(2)
		upstream, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))))
		if err != nil {
			return err
		}
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		pipe(conn, upstream)
		return nil
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if serve(conn) != nil {
					conn.Close()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func newDynamicServerNameTransport(t *testing.T, version, proxyURL string, roots ...*x509.Certificate) *HTTPTransport {
	h := &HTTPTransport{
		TLS:             &TLSConfig{ServerName: "{http.request.host}"},
		NetworkProxyRaw: caddyconfig.JSONModuleObject(network.ProxyFromNone{}, "from", "none", nil),
		Versions:        []string{version},
	}
	if proxyURL != "" {
		h.NetworkProxyRaw = caddyconfig.JSONModuleObject(network.ProxyFromURL{URL: proxyURL}, "from", "url", nil)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	if err := h.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Cleanup() })
	pool := x509.NewCertPool()
	for _, root := range roots {
		if root != nil {
			pool.AddCert(root)
		}
	}
	h.Transport.TLSClientConfig.RootCAs = pool
	if h.h3Transport != nil {
		h.h3Transport.TLSClientConfig.RootCAs = pool
	}
	return h
}

func newDynamicServerNameRequest(t *testing.T, addr, host string) *http.Request {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	return caddyhttp.PrepareRequest(req, caddy.NewReplacer(), nil, new(caddyhttp.Server))
}

func TestDynamicServerName(t *testing.T) {
	httpProxy, _ := newTestConnectProxy(t, false, "")
	httpAuthProxy, _ := newTestConnectProxy(t, false, "user:p@ss")
	httpsProxy, proxyCert := newTestConnectProxy(t, true, "user:p@ss")
	socksProxy := newTestSOCKS5Proxy(t, "")
	socksAuthProxy := newTestSOCKS5Proxy(t, "user:p@ss")

	for _, tc := range []struct{ name, version, proxy string }{
		{"direct, HTTP/1.1", "1.1", ""},
		{"direct, HTTP/2", "2", ""},
		{"direct, HTTP/3", "3", ""},
		{"HTTP proxy, HTTP/1.1", "1.1", "http://" + httpProxy},
		{"HTTP proxy, HTTP/2", "2", "http://" + httpProxy},
		{"HTTP proxy with password", "1.1", "http://user:p%40ss@" + httpAuthProxy},
		{"HTTPS proxy, HTTP/1.1", "1.1", "https://user:p%40ss@" + httpsProxy},
		{"HTTPS proxy, HTTP/2", "2", "https://user:p%40ss@" + httpsProxy},
		{"SOCKS5 proxy, HTTP/1.1", "1.1", "socks5://" + socksProxy},
		{"SOCKS5 proxy, HTTP/2", "2", "socks5://" + socksProxy},
		{"SOCKS5 proxy with password", "1.1", "socks5h://user:p%40ss@" + socksAuthProxy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newTestTLSUpstream(t)
			h := newDynamicServerNameTransport(t, tc.version, tc.proxy, upstream.cert, proxyCert)
			addr := upstream.addr
			if tc.version == "3" {
				addr = upstream.h3Addr
			}

			// the certificate of the upstream is valid for both
			names := []string{"example.com", "www.example.com"}
			for range 2 {
				for _, name := range names {
					req := newDynamicServerNameRequest(t, addr, name)
					resp, err := h.RoundTrip(req)
					if err != nil {
						t.Fatal(err)
					}
					body, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if want := name + " via " + name; string(body) != want {
						t.Errorf("got %q, want %q", body, want)
					}
					if !strings.HasPrefix(resp.Proto, "HTTP/"+tc.version) {
						t.Errorf("got %s, want HTTP/%s", resp.Proto, tc.version)
					}
					if resp.Request != req || req.URL.Host != addr {
						t.Errorf("request was changed: %v", req.URL)
					}
				}
			}
			// each name has its own connection, which is used again
			if !slices.Equal(upstream.serverNames, names) {
				t.Errorf("got connections for %v, want %v", upstream.serverNames, names)
			}
		})
	}
}

func TestDynamicServerNameProxyErrors(t *testing.T) {
	upstream := newTestTLSUpstream(t)
	authProxy, _ := newTestConnectProxy(t, false, "user:secret")
	socksAuthProxy := newTestSOCKS5Proxy(t, "user:secret")
	closing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closing.Close()
	go func() {
		for {
			conn, err := closing.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(conn).ReadString('\n')
			conn.Close()
		}
	}()

	for _, tc := range []struct {
		name, proxy, wantErr string
		dialError            bool // whether any request can be retried
	}{
		{name: "unreachable HTTP proxy", proxy: "http://" + deadUpstreamAddr(t), wantErr: "proxyconnect tcp: dial tcp", dialError: true},
		{name: "unreachable SOCKS5 proxy", proxy: "socks5://" + deadUpstreamAddr(t), wantErr: "dial tcp", dialError: true},
		{name: "wrong password for HTTP proxy", proxy: "http://user:wrong@" + authProxy, wantErr: "proxy responded with status 407"},
		{name: "wrong password for SOCKS5 proxy", proxy: "socks5://user:wrong@" + socksAuthProxy, wantErr: "username/password authentication failed"},
		{name: "proxy closes the connection", proxy: "http://" + closing.Addr().String(), wantErr: "proxyconnect tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDynamicServerNameTransport(t, "1.1", tc.proxy, upstream.cert)
			resp, err := h.RoundTrip(newDynamicServerNameRequest(t, upstream.addr, "example.com"))
			if err == nil {
				resp.Body.Close()
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("got error %q, want %q", err, tc.wantErr)
			}
			if _, ok := errors.AsType[DialError](err); ok != tc.dialError {
				t.Errorf("error is a DialError: %t, want %t", ok, tc.dialError)
			}
			if u, _ := url.Parse(tc.proxy); u.User != nil && strings.Contains(err.Error(), "wrong@") {
				t.Errorf("error has the password: %v", err)
			}
		})
	}
}
