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
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestTLSServerCertPlaceholders(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
	{
		admin localhost:2999
		http_port 9080
		https_port 9443
		grace_period 1ns
		auto_https disable_redirects
		servers :9443 {
			protocols h1 h2 h3
		}
	}

	https://a.caddy.localhost:9443 {
		tls /caddy.localhost.crt /caddy.localhost.key
		header {
			X-Server-Fingerprint {tls_server_fingerprint}
			X-Server-Subject {tls_server_subject}
			X-Server-Issuer {tls_server_issuer}
			X-Server-Serial {tls_server_serial}
			X-Server-Cert-Der {tls_server_certificate_der_base64}
			X-Server-San-Dns {http.request.tls.server.san.dns_names.0}
			X-Server-San-Dns-All {http.request.tls.server.san.dns_names}
			X-Tls-Resumed {http.request.tls.resumed}
		}
		respond "{tls_server_certificate_pem}" 200
	}
	`, "caddyfile")

	assertCertHeaders := func(t *testing.T, resp *http.Response, body []byte) {
		t.Helper()
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("expected server peer certificate in response TLS state")
		}
		cert := resp.TLS.PeerCertificates[0]
		wantFingerprint := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
		wantDER := base64.StdEncoding.EncodeToString(cert.Raw)
		wantPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))

		if got := resp.Header.Get("X-Server-Fingerprint"); got != wantFingerprint {
			t.Errorf("X-Server-Fingerprint = %q, want %q", got, wantFingerprint)
		}
		if got := resp.Header.Get("X-Server-Subject"); got != cert.Subject.String() {
			t.Errorf("X-Server-Subject = %q, want %q", got, cert.Subject.String())
		}
		if got := resp.Header.Get("X-Server-Issuer"); got != cert.Issuer.String() {
			t.Errorf("X-Server-Issuer = %q, want %q", got, cert.Issuer.String())
		}
		if got := resp.Header.Get("X-Server-Serial"); got != cert.SerialNumber.String() {
			t.Errorf("X-Server-Serial = %q, want %q", got, cert.SerialNumber.String())
		}
		if got := resp.Header.Get("X-Server-Cert-Der"); got != wantDER {
			t.Errorf("X-Server-Cert-Der mismatch")
		}
		if len(cert.DNSNames) > 0 {
			if got := resp.Header.Get("X-Server-San-Dns"); got != cert.DNSNames[0] {
				t.Errorf("X-Server-San-Dns = %q, want %q", got, cert.DNSNames[0])
			}
		}
		if string(body) != wantPEM {
			t.Errorf("PEM body mismatch:\ngot:\n%s\nwant:\n%s", string(body), wantPEM)
		}
	}

	newRequest := func(t *testing.T) *http.Request {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:9443/", nil)
		if err != nil {
			t.Fatalf("building request: %v", err)
		}
		req.Host = "a.caddy.localhost:9443"
		return req
	}

	t.Run("h1", func(t *testing.T) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.caddy.localhost"}, //nolint:gosec
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Do(newRequest(t))
		if err != nil {
			t.Fatalf("GET h1: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("reading h1 body: %v", err)
		}
		if resp.ProtoMajor != 1 {
			t.Fatalf("expected HTTP/1, got %s", resp.Proto)
		}
		assertCertHeaders(t, resp, body)
	})

	t.Run("h2", func(t *testing.T) {
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: "a.caddy.localhost"}, //nolint:gosec
			ForceAttemptHTTP2: true,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Do(newRequest(t))
		if err != nil {
			t.Fatalf("GET h2: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("reading h2 body: %v", err)
		}
		if resp.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2, got %s", resp.Proto)
		}
		assertCertHeaders(t, resp, body)
	})

	t.Run("h3", func(t *testing.T) {
		tr := &http3.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.caddy.localhost"}, //nolint:gosec
		}
		defer tr.Close()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Do(newRequest(t))
		if err != nil {
			t.Fatalf("GET h3: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("reading h3 body: %v", err)
		}
		if resp.ProtoMajor != 3 {
			t.Fatalf("expected HTTP/3, got %s", resp.Proto)
		}
		assertCertHeaders(t, resp, body)
	})

	t.Run("resumed", func(t *testing.T) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec
				ServerName:         "a.caddy.localhost",
				ClientSessionCache: tls.NewLRUClientSessionCache(8),
			},
			TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
			DisableKeepAlives: true,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

		// Initial full handshake populates the session cache.
		resp1, err := client.Do(newRequest(t))
		if err != nil {
			t.Fatalf("first GET: %v", err)
		}
		body1, err := io.ReadAll(resp1.Body)
		resp1.Body.Close()
		if err != nil {
			t.Fatalf("reading first body: %v", err)
		}
		if resp1.TLS == nil || resp1.TLS.DidResume {
			t.Fatalf("expected initial full handshake, DidResume=%v", resp1.TLS != nil && resp1.TLS.DidResume)
		}
		assertCertHeaders(t, resp1, body1)

		// Second request resumes the TLS session; Go does not populate
		// LocalCertificate on resumed connections, so placeholders must
		// resolve cleanly to empty strings instead of literal placeholders.
		resp2, err := client.Do(newRequest(t))
		if err != nil {
			t.Fatalf("resumed GET: %v", err)
		}
		body2, err := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		if err != nil {
			t.Fatalf("reading resumed body: %v", err)
		}
		if resp2.TLS == nil || !resp2.TLS.DidResume {
			t.Fatalf("expected resumed TLS session, DidResume=%v", resp2.TLS != nil && resp2.TLS.DidResume)
		}
		if got := resp2.Header.Get("X-Tls-Resumed"); got != "true" {
			t.Errorf("X-Tls-Resumed = %q, want true", got)
		}
		for _, hdr := range []string{
			"X-Server-Fingerprint",
			"X-Server-Subject",
			"X-Server-Issuer",
			"X-Server-Serial",
			"X-Server-Cert-Der",
			"X-Server-San-Dns",
			"X-Server-San-Dns-All",
		} {
			if got := resp2.Header.Values(hdr); len(got) != 1 || got[0] != "" {
				t.Errorf("resumed %s = %q, want one empty value", hdr, got)
			}
		}
		if len(body2) != 0 {
			t.Errorf("resumed PEM body = %q, want empty", string(body2))
		}
	})
}
