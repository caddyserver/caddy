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

package caddytls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestHTTPCertGetter(t *testing.T) {
	bundle := testCertBundlePEM(t)

	for i, tc := range []struct {
		name       string
		handler    http.HandlerFunc
		expectCert bool
		expectErr  bool
	}{
		{
			name: "certificate returned",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("server_name") != "example.com" {
					t.Errorf("expected server_name example.com, got %s", r.URL.Query().Get("server_name"))
				}
				if r.URL.Query().Get("local_ip") != "127.0.0.1" {
					t.Errorf("expected local_ip 127.0.0.1, got %s", r.URL.Query().Get("local_ip"))
				}
				if r.URL.Query().Get("signature_schemes") == "" {
					t.Error("expected signature_schemes query parameter to be set")
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(bundle)
			},
			expectCert: true,
		},
		{
			name: "no content means not managed",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			},
		},
		{
			name: "non-200 status is an error",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			expectErr: true,
		},
	} {
		srv := httptest.NewServer(tc.handler)
		hcg, cancel := provisionTestHTTPCertGetter(t, srv.URL)

		cert, err := hcg.GetCertificate(context.Background(), testClientHelloInfo("example.com"))
		cancel()
		srv.Close()

		if tc.expectErr {
			if err == nil {
				t.Errorf("test %d (%s): expected an error but got none", i, tc.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("test %d (%s): unexpected error: %v", i, tc.name, err)
			continue
		}
		if tc.expectCert {
			if cert == nil {
				t.Errorf("test %d (%s): expected a certificate but got nil", i, tc.name)
			} else if len(cert.Certificate) == 0 {
				t.Errorf("test %d (%s): certificate has no chain", i, tc.name)
			}
		} else if cert != nil {
			t.Errorf("test %d (%s): expected no certificate, got one", i, tc.name)
		}
	}
}

// TestHTTPCertGetterTimeout ensures that a lookup against an endpoint
// which accepts the connection but never responds fails within the
// client timeout instead of blocking the handshake indefinitely.
func TestHTTPCertGetterTimeout(t *testing.T) {
	oldClient := httpCertGetterClient
	httpCertGetterClient = &http.Client{Timeout: 100 * time.Millisecond}
	defer func() { httpCertGetterClient = oldClient }()

	srv, _, release := newStallingServer(t)
	defer release()

	hcg, cancel := provisionTestHTTPCertGetter(t, srv.URL)
	defer cancel()

	resCh := make(chan error, 1)
	go func() {
		_, err := hcg.GetCertificate(context.Background(), testClientHelloInfo("stall.example"))
		resCh <- err
	}()

	select {
	case err := <-resCh:
		if err == nil {
			t.Fatal("expected an error from a stalled endpoint, got nil")
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("expected a timeout error, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GetCertificate did not return; a stalled endpoint blocked the lookup")
	}
}

// TestHTTPCertGetterHandshakeContextCanceled ensures that canceling the
// context passed to GetCertificate aborts an in-flight lookup promptly.
func TestHTTPCertGetterHandshakeContextCanceled(t *testing.T) {
	srv, started, release := newStallingServer(t)
	defer release()

	hcg, cancelConfig := provisionTestHTTPCertGetter(t, srv.URL)
	defer cancelConfig()

	ctx, cancel := context.WithCancel(context.Background())
	resCh := make(chan error, 1)
	go func() {
		_, err := hcg.GetCertificate(ctx, testClientHelloInfo("cancel.example"))
		resCh <- err
	}()

	waitForRequest(t, started)
	cancel()

	select {
	case err := <-resCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GetCertificate did not return after the handshake context was canceled")
	}
}

// TestHTTPCertGetterConfigContextCanceled ensures that unloading the
// config cancels an in-flight lookup, so the lookup does not outlive
// the config that started it.
func TestHTTPCertGetterConfigContextCanceled(t *testing.T) {
	srv, started, release := newStallingServer(t)
	defer release()

	hcg, cancelConfig := provisionTestHTTPCertGetter(t, srv.URL)

	resCh := make(chan error, 1)
	go func() {
		_, err := hcg.GetCertificate(context.Background(), testClientHelloInfo("reload.example"))
		resCh <- err
	}()

	waitForRequest(t, started)
	cancelConfig()

	select {
	case err := <-resCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GetCertificate did not return after the config was canceled")
	}
}

// newStallingServer returns a server that accepts requests but never
// responds, a channel that is closed as soon as the first request
// arrives, and a function that unblocks the handler and shuts down the
// server. The handler also returns when the client cancels the request.
func newStallingServer(t *testing.T) (srv *httptest.Server, started <-chan struct{}, release func()) {
	t.Helper()
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	srv = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(startedCh)
		select {
		case <-r.Context().Done():
		case <-releaseCh:
		}
	}))
	return srv, startedCh, func() {
		close(releaseCh)
		srv.Close()
	}
}

func waitForRequest(t *testing.T, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive the request")
	}
}

func provisionTestHTTPCertGetter(t *testing.T, url string) (*HTTPCertGetter, context.CancelFunc) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	hcg := &HTTPCertGetter{URL: url}
	if err := hcg.Provision(ctx); err != nil {
		cancel()
		t.Fatalf("provisioning HTTPCertGetter: %v", err)
	}
	return hcg, cancel
}

func testClientHelloInfo(serverName string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:       serverName,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Conn:             testConn{addr: testAddr("127.0.0.1:443")},
	}
}

func testCertBundlePEM(t *testing.T) []byte {
	t.Helper()
	cert := issueTestCert(t, nil, 0)
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("marshaling private key: %v", err)
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}); err != nil {
		t.Fatalf("encoding certificate: %v", err)
	}
	if err := pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}); err != nil {
		t.Fatalf("encoding private key: %v", err)
	}
	return buf.Bytes()
}
