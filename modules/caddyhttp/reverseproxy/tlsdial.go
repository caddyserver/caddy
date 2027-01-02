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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	netproxy "golang.org/x/net/proxy"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// tlsDialInfo is how to connect to an upstream if the configured
// TLS server name has placeholders. See [HTTPTransport.withTLSDialInfo].
type tlsDialInfo struct {
	serverName string
	address    string   // of the upstream
	proxy      *url.URL // nil if the upstream is dialed directly
}

type tlsDialInfoCtxKey struct{}

// withTLSDialInfo returns a copy of req with a [tlsDialInfo] in its context.
//
// Transports share connections between requests to the same URL host. So the
// copy has the server name and the proxy in there as well, because connections
// are only meant for the server name they were made with.
func (h *HTTPTransport) withTLSDialInfo(req *http.Request) (*http.Request, error) {
	ctx := req.Context()
	repl := ctx.Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	info := tlsDialInfo{serverName: repl.ReplaceAll(h.TLS.ServerName, "")}
	key := info.serverName + "->" + req.URL.Host

	dialInfo, ok := GetDialInfo(ctx)
	if ok {
		info.address = dialInfo.Address
	} else if info.address = req.URL.Host; req.URL.Port() == "" {
		info.address = net.JoinHostPort(req.URL.Hostname(), "443")
	}

	// unix sockets can't be reached through a proxy, and those don't support HTTP/3
	if h.proxyFunc != nil && h.h3Transport == nil && !strings.HasPrefix(dialInfo.Network, "unix") {
		var err error
		info.proxy, err = h.proxyFunc(req)
		if err != nil {
			return nil, err
		}
		if info.proxy != nil {
			caddyhttp.SetVar(ctx, proxyVarKey, info.proxy)
			key = info.proxy.String() + "->" + key
		}
	}

	newReq := req.WithContext(context.WithValue(ctx, tlsDialInfoCtxKey{}, info))
	if newReq.Host == "" {
		newReq.Host = req.URL.Host
	}
	newURL := *req.URL
	newURL.Host = url.QueryEscape(key) // see directRequest for why it's escaped
	newReq.URL = &newURL
	return newReq, nil
}

type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (d dialContextFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d(ctx, network, address)
}

func (d dialContextFunc) Dial(network, address string) (net.Conn, error) {
	return d(context.Background(), network, address)
}

// dialThroughProxy opens a connection to address through an HTTP, HTTPS or SOCKS5 proxy.
// [http.Transport] can do that, too, but then it also does the TLS handshake with address.
func dialThroughProxy(ctx context.Context, dial dialContextFunc, proxyURL *url.URL, address string, tlsConfig *tls.Config) (net.Conn, error) {
	// the same limit that http.Transport has
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		port := map[string]string{"https": "443", "socks5": "1080", "socks5h": "1080"}[proxyURL.Scheme]
		if port == "" {
			port = "80"
		}
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), port)
	}
	username := proxyURL.User.Username()
	password, _ := proxyURL.User.Password()

	if proxyURL.Scheme == "socks5" || proxyURL.Scheme == "socks5h" {
		var auth *netproxy.Auth
		if proxyURL.User != nil {
			auth = &netproxy.Auth{User: username, Password: password}
		}
		dialer, err := netproxy.SOCKS5("tcp", proxyAddr, auth, dial)
		if err != nil {
			return nil, err
		}
		return dialer.(netproxy.ContextDialer).DialContext(ctx, "tcp", address)
	}

	conn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, proxyConnectError(err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	tunnel, err := connectTunnel(ctx, conn, proxyURL, username, password, address, tlsConfig)
	if !stop() {
		err = context.Cause(ctx)
	}
	if err != nil {
		conn.Close()
		return nil, proxyConnectError(err)
	}
	return tunnel, nil
}

// proxyConnectError wraps err like [http.Transport] does.
func proxyConnectError(err error) error {
	return &net.OpError{Op: "proxyconnect", Net: "tcp", Err: err}
}

// connectTunnel asks the HTTP proxy at the other end of conn to connect to address.
func connectTunnel(ctx context.Context, conn net.Conn, proxyURL *url.URL, username, password, address string, tlsConfig *tls.Config) (net.Conn, error) {
	if proxyURL.Scheme == "https" {
		tlsConfig = tlsConfig.Clone()
		tlsConfig.ServerName = proxyURL.Hostname()
		tlsConfig.NextProtos = nil
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tlsConn
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}

	// the buffer can't contain anything after the response,
	// since the upstream waits for the TLS handshake to start
	//nolint:bodyclose // the connection is closed if this fails, and there's no body otherwise
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, http.DefaultMaxHeaderBytes)), req)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errors.New("proxy closed the connection")
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy responded with status %s", resp.Status)
	}
	return conn, nil
}
