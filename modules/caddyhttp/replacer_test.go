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

package caddyhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestMissingCookiePlaceholder(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
	repl := NewTestReplacer(req)
	if value, known := repl.Get("http.request.cookie.session"); !known || value != nil {
		t.Fatalf("Get(missing cookie) = %#v, %v; want nil, known", value, known)
	}
	const input = "before-{http.request.cookie.session}-after"
	if got := repl.ReplaceKnown(input, ""); got != "before--after" {
		t.Fatalf("missing cookie = %q, want %q", got, "before--after")
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: "present"})
	if got := repl.ReplaceKnown(input, ""); got != "before-present-after" {
		t.Fatalf("present cookie = %q, want %q", got, "before-present-after")
	}
}

func TestTLSPlaceholdersWithoutTLS(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
	repl := NewTestReplacer(req)
	for _, field := range []string{
		"version", "cipher_suite", "resumed", "proto", "proto_mutual", "server_name", "ech", "curve",
		"client.fingerprint", "client.public_key", "client.public_key_sha256",
		"client.issuer", "client.serial", "client.subject", "client.certificate_pem", "client.certificate_der_base64",
		"client.san.dns_names", "client.san.emails", "client.san.ips", "client.san.uris",
		"client.san.dns_names.0", "client.san.emails.0", "client.san.ips.0", "client.san.uris.0",
		"server.fingerprint", "server.public_key", "server.public_key_sha256",
		"server.issuer", "server.serial", "server.subject", "server.certificate_pem", "server.certificate_der_base64",
		"server.san.dns_names", "server.san.emails", "server.san.ips", "server.san.uris",
		"server.san.dns_names.0", "server.san.emails.0", "server.san.ips.0", "server.san.uris.0",
	} {
		t.Run(field, func(t *testing.T) {
			key := "http.request.tls." + field
			value, known := repl.Get(key)
			if !known || caddy.ToString(value) != "" {
				t.Fatalf("Get(%q) = %v, %v; want empty, known", key, value, known)
			}
			if got := repl.ReplaceKnown("before-{"+key+"}-after", ""); got != "before--after" {
				t.Fatalf("replacement = %q, want %q", got, "before--after")
			}
		})
	}
}

func TestTLSCurvePlaceholder(t *testing.T) {
	for curve, expected := range map[tls.CurveID]string{
		0:                  "", // no key exchange was recorded
		tls.X25519MLKEM768: "X25519MLKEM768",
		tls.X25519:         "X25519",
		tls.CurveP256:      "CurveP256",
		tls.CurveP384:      "CurveP384",
		tls.CurveP521:      "CurveP521",
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.TLS = &tls.ConnectionState{CurveID: curve}
		req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
		value, known := NewTestReplacer(req).Get("http.request.tls.curve")
		if !known || caddy.ToString(value) != expected {
			t.Errorf("curve %d: expected %q, got %v (known: %t)", curve, expected, value, known)
		}
	}
}

func TestUnknownTLSPlaceholdersRemainLiteral(t *testing.T) {
	for _, state := range []*tls.ConnectionState{nil, {ServerName: "example.com"}} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.TLS = state
		req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
		repl := NewTestReplacer(req)
		for _, field := range []string{
			"unknown", "client.unknown", "client.san.unknown",
			"client.san.dns_names_extra", "client.san.dns_names.-1", "client.san.dns_names.nope",
			"server.unknown", "server.san.unknown",
			"server.san.dns_names_extra", "server.san.dns_names.-1", "server.san.dns_names.nope",
		} {
			input := "{http.request.tls." + field + "}"
			if got := repl.ReplaceKnown(input, ""); got != input {
				t.Errorf("replacement = %q, want literal %q", got, input)
			}
		}
	}
}

func TestHTTPVarReplacement(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "/foo/bar.tar.gz?a=1&b=2", nil)
	repl := caddy.NewReplacer()
	localAddr, _ := net.ResolveTCPAddr("tcp", "192.168.159.1:80")
	ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
	ctx = context.WithValue(ctx, http.LocalAddrContextKey, localAddr)
	req = req.WithContext(ctx)
	req.Host = "example.com:80"
	req.RemoteAddr = "192.168.159.32:1234"

	clientCert := []byte(`-----BEGIN CERTIFICATE-----
MIIB9jCCAV+gAwIBAgIBAjANBgkqhkiG9w0BAQsFADAYMRYwFAYDVQQDDA1DYWRk
eSBUZXN0IENBMB4XDTE4MDcyNDIxMzUwNVoXDTI4MDcyMTIxMzUwNVowHTEbMBkG
A1UEAwwSY2xpZW50LmxvY2FsZG9tYWluMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB
iQKBgQDFDEpzF0ew68teT3xDzcUxVFaTII+jXH1ftHXxxP4BEYBU4q90qzeKFneF
z83I0nC0WAQ45ZwHfhLMYHFzHPdxr6+jkvKPASf0J2v2HDJuTM1bHBbik5Ls5eq+
fVZDP8o/VHKSBKxNs8Goc2NTsr5b07QTIpkRStQK+RJALk4x9QIDAQABo0swSTAJ
BgNVHRMEAjAAMAsGA1UdDwQEAwIHgDAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8A
AAEwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDQYJKoZIhvcNAQELBQADgYEANSjz2Sk+
eqp31wM9il1n+guTNyxJd+FzVAH+hCZE5K+tCgVDdVFUlDEHHbS/wqb2PSIoouLV
3Q9fgDkiUod+uIK0IynzIKvw+Cjg+3nx6NQ0IM0zo8c7v398RzB4apbXKZyeeqUH
9fNwfEi+OoXR6s+upSKobCmLGLGi9Na5s5g=
-----END CERTIFICATE-----`)

	block, _ := pem.Decode(clientCert)
	if block == nil {
		t.Fatalf("failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to decode PEM certificate: %v", err)
	}

	req.TLS = &tls.ConnectionState{
		Version:                    tls.VersionTLS13,
		HandshakeComplete:          true,
		ServerName:                 "example.com",
		CipherSuite:                tls.TLS_AES_256_GCM_SHA384,
		CurveID:                    tls.X25519MLKEM768,
		PeerCertificates:           []*x509.Certificate{cert},
		NegotiatedProtocol:         "h2",
		NegotiatedProtocolIsMutual: true,
	}

	res := httptest.NewRecorder()
	addHTTPVarsToReplacer(repl, req, res)

	for i, tc := range []struct {
		get    string
		expect string
	}{
		{
			get:    "http.request.scheme",
			expect: "https",
		},
		{
			get:    "http.request.method",
			expect: http.MethodGet,
		},
		{
			get:    "http.request.host",
			expect: "example.com",
		},
		{
			get:    "http.request.port",
			expect: "80",
		},
		{
			get:    "http.request.hostport",
			expect: "example.com:80",
		},
		{
			get:    "http.request.local.host",
			expect: "192.168.159.1",
		},
		{
			get:    "http.request.local.port",
			expect: "80",
		},
		{
			get:    "http.request.local",
			expect: "192.168.159.1:80",
		},
		{
			get:    "http.request.remote.host",
			expect: "192.168.159.32",
		},
		{
			get:    "http.request.remote.host/24",
			expect: "192.168.159.0/24",
		},
		{
			get:    "http.request.remote.host/24,32",
			expect: "192.168.159.0/24",
		},
		{
			get:    "http.request.remote.host/999",
			expect: "",
		},
		{
			get:    "http.request.remote.port",
			expect: "1234",
		},
		{
			get:    "http.request.host.labels.0",
			expect: "com",
		},
		{
			get:    "http.request.host.labels.1",
			expect: "example",
		},
		{
			get:    "http.request.host.labels.2",
			expect: "",
		},
		{
			get:    "http.request.uri",
			expect: "/foo/bar.tar.gz?a=1&b=2",
		},
		{
			get:    "http.request.uri_escaped",
			expect: "%2Ffoo%2Fbar.tar.gz%3Fa%3D1%26b%3D2",
		},
		{
			get:    "http.request.uri.path",
			expect: "/foo/bar.tar.gz",
		},
		{
			get:    "http.request.uri.path_escaped",
			expect: "%2Ffoo%2Fbar.tar.gz",
		},
		{
			get:    "http.request.uri.path.file",
			expect: "bar.tar.gz",
		},
		{
			get:    "http.request.uri.path.file.base",
			expect: "bar.tar",
		},
		{
			// not ideal, but also most correct, given that files can have dots (example: index.<SHA>.html) TODO: maybe this isn't right..
			get:    "http.request.uri.path.file.ext",
			expect: ".gz",
		},
		{
			get:    "http.request.uri.query",
			expect: "a=1&b=2",
		},
		{
			get:    "http.request.uri.query_escaped",
			expect: "a%3D1%26b%3D2",
		},
		{
			get:    "http.request.uri.query.a",
			expect: "1",
		},
		{
			get:    "http.request.uri.query.b",
			expect: "2",
		},
		{
			get:    "http.request.uri.prefixed_query",
			expect: "?a=1&b=2",
		},
		{
			get:    "http.request.tls.cipher_suite",
			expect: "TLS_AES_256_GCM_SHA384",
		},
		{
			get:    "http.request.tls.curve",
			expect: "X25519MLKEM768",
		},
		{
			get:    "http.request.tls.proto",
			expect: "h2",
		},
		{
			get:    "http.request.tls.proto_mutual",
			expect: "true",
		},
		{
			get:    "http.request.tls.resumed",
			expect: "false",
		},
		{
			get:    "http.request.tls.server_name",
			expect: "example.com",
		},
		{
			get:    "http.request.tls.version",
			expect: "tls1.3",
		},
		{
			get:    "http.request.tls.client.fingerprint",
			expect: "9f57b7b497cceacc5459b76ac1c3afedbc12b300e728071f55f84168ff0f7702",
		},
		{
			get:    "http.request.tls.client.issuer",
			expect: "CN=Caddy Test CA",
		},
		{
			get:    "http.request.tls.client.serial",
			expect: "2",
		},
		{
			get:    "http.request.tls.client.subject",
			expect: "CN=client.localdomain",
		},
		{
			get:    "http.request.tls.client.san.dns_names",
			expect: "[localhost]",
		},
		{
			get:    "http.request.tls.client.san.dns_names.0",
			expect: "localhost",
		},
		{
			get:    "http.request.tls.client.san.dns_names.1",
			expect: "",
		},
		{
			get:    "http.request.tls.client.san.ips",
			expect: "[127.0.0.1]",
		},
		{
			get:    "http.request.tls.client.san.ips.0",
			expect: "127.0.0.1",
		},
		{
			get:    "http.request.tls.client.certificate_pem",
			expect: string(clientCert) + "\n", // returned value comes with a newline appended to it
		},
	} {
		actual, got := repl.GetString(tc.get)
		if !got {
			t.Errorf("Test %d: Expected to recognize the placeholder name, but didn't", i)
		}
		if actual != tc.expect {
			t.Errorf("Test %d: Expected %s to be '%s' but got '%s'",
				i, tc.get, tc.expect, actual)
		}
	}
}

func TestHTTPProtoNameNormalization(t *testing.T) {
	for _, tc := range []struct {
		proto      string
		major      int
		expectRaw  string
		expectName string
	}{
		{proto: "HTTP/1.0", major: 1, expectRaw: "HTTP/1.0", expectName: "HTTP/1.0"},
		{proto: "HTTP/1.1", major: 1, expectRaw: "HTTP/1.1", expectName: "HTTP/1.1"},
		{proto: "HTTP/2.0", major: 2, expectRaw: "HTTP/2.0", expectName: "HTTP/2"},
		{proto: "HTTP/3.0", major: 3, expectRaw: "HTTP/3.0", expectName: "HTTP/3"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Proto = tc.proto
		req.ProtoMajor = tc.major
		repl := caddy.NewReplacer()
		addHTTPVarsToReplacer(repl, req, nil)

		gotRaw, okRaw := repl.GetString("http.request.proto")
		if !okRaw || gotRaw != tc.expectRaw {
			t.Errorf("proto=%s: expected http.request.proto to be %q, got %q (ok=%t)", tc.proto, tc.expectRaw, gotRaw, okRaw)
		}

		gotName, okName := repl.GetString("http.request.proto_name")
		if !okName || gotName != tc.expectName {
			t.Errorf("proto=%s: expected http.request.proto_name to be %q, got %q (ok=%t)", tc.proto, tc.expectName, gotName, okName)
		}
	}
}

// BenchmarkAddHTTPVarsToReplacer measures the per-request replacer setup, which
// is the common path where the request UUID is never referenced.
func BenchmarkAddHTTPVarsToReplacer(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/foo?a=b", nil)
	req.Header.Set("User-Agent", "test-agent")
	ctx := context.WithValue(req.Context(), VarsCtxKey, make(map[string]any))
	ctx = context.WithValue(ctx, ExtraLogFieldsCtxKey, new(ExtraLogFields))
	req = req.WithContext(ctx)

	b.ReportAllocs()
	for b.Loop() {
		repl := caddy.NewReplacer()
		addHTTPVarsToReplacer(repl, req, nil)
	}
}

// TestHTTPVarReplacementUUID verifies the lazily-allocated request UUID is
// generated on first access and stays stable across references.
func TestHTTPVarReplacementUUID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	repl := caddy.NewReplacer()
	ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
	ctx = context.WithValue(ctx, VarsCtxKey, make(map[string]any))
	ctx = context.WithValue(ctx, ExtraLogFieldsCtxKey, new(ExtraLogFields))
	req = req.WithContext(ctx)
	addHTTPVarsToReplacer(repl, req, nil)

	first, ok := repl.GetString("http.request.uuid")
	if !ok || first == "" {
		t.Fatalf("expected a non-empty uuid, got %q (ok=%t)", first, ok)
	}

	second, _ := repl.GetString("http.request.uuid")
	if first != second {
		t.Errorf("expected stable uuid across references: %q != %q", first, second)
	}
}

// failingBodyReader serves some bytes and then returns a fixed error, to
// exercise the read failure path of the request body placeholders.
type failingBodyReader struct {
	data []byte
	pos  int
	err  error
}

func (b *failingBodyReader) Read(p []byte) (int, error) {
	if b.pos < len(b.data) {
		n := copy(p, b.data[b.pos:])
		b.pos += n
		return n, nil
	}
	return 0, b.err
}

func (b *failingBodyReader) Close() error { return nil }

// TestRequestBodyPlaceholderErrorScoping verifies that only a max_size-driven
// handler error from the request body read becomes a RequestBodyLimitError,
// while every other error keeps the placeholder's old ignore-and-truncate
// behavior.
func TestRequestBodyPlaceholderErrorScoping(t *testing.T) {
	maxBytes := &http.MaxBytesError{Limit: 10}
	for _, tc := range []struct {
		name       string
		readErr    error
		wantMarker bool
	}{
		{name: "max_size handler error becomes the marker", readErr: HandlerError{Err: maxBytes, StatusCode: http.StatusRequestEntityTooLarge}, wantMarker: true},
		{name: "unrelated handler error keeps old behavior", readErr: HandlerError{Err: errors.New("boom"), StatusCode: http.StatusInternalServerError}},
		{name: "raw max bytes error keeps old behavior", readErr: maxBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.Body = &failingBodyReader{data: []byte("abc"), err: tc.readErr}

			body, err := readRequestBodyForPlaceholder(req)

			if !tc.wantMarker {
				if err != nil {
					t.Fatalf("unrelated errors must be ignored like before but got %v", err)
				}
				if string(body) != "abc" {
					t.Errorf("expected the truncated prefix %q but got %q", "abc", body)
				}
				return
			}
			if err == nil {
				t.Fatal("expected the body limit marker but got none")
			}
			var marker RequestBodyLimitError
			if !errors.As(err, &marker) {
				t.Fatalf("expected RequestBodyLimitError but got %T", err)
			}
			var handlerErr HandlerError
			if errors.As(err, &handlerErr) {
				t.Error("the marker must not be detectable as a HandlerError")
			}
			if marker.StatusCode() != http.StatusRequestEntityTooLarge {
				t.Errorf("expected status 413 but got %d", marker.StatusCode())
			}
			var maxErr *http.MaxBytesError
			if !errors.As(err, &maxErr) {
				t.Error("the marker must unwrap to the MaxBytesError")
			}
		})
	}
}

func TestTLSClientPlaceholdersWithoutClientCert(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		ServerName:        "example.com",
		CipherSuite:       tls.TLS_AES_256_GCM_SHA384,
	}
	req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
	repl := NewTestReplacer(req)
	for _, field := range []string{
		"client.fingerprint", "client.public_key", "client.public_key_sha256",
		"client.issuer", "client.serial", "client.subject",
		"client.certificate_pem", "client.certificate_der_base64",
		"client.san.dns_names", "client.san.emails", "client.san.ips", "client.san.uris",
		"client.san.dns_names.0", "client.san.emails.0", "client.san.ips.0", "client.san.uris.0",
	} {
		t.Run(field, func(t *testing.T) {
			key := "http.request.tls." + field
			value, known := repl.Get(key)
			if !known || caddy.ToString(value) != "" {
				t.Fatalf("Get(%q) = %v, %v; want empty, known", key, value, known)
			}
			if got := repl.ReplaceKnown("before-{"+key+"}-after", ""); got != "before--after" {
				t.Fatalf("replacement = %q, want %q", got, "before--after")
			}
		})
	}
}

func TestTLSServerPlaceholders(t *testing.T) {
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Caddy Test Server CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	uri, err := url.Parse("https://server.example.test/id")
	if err != nil {
		t.Fatalf("parsing URI: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(42),
		Subject:        pkix.Name{CommonName: "server.example.test"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
		DNSNames:       []string{"server.example.test", "alt.example.test"},
		EmailAddresses: []string{"ops@example.test"},
		IPAddresses:    []net.IP{net.ParseIP("127.0.0.1").To4()},
		URIs:           []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &priv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing certificate: %v", err)
	}
	pubKeyBytes, err := marshalPublicKey(parsed.PublicKey)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	wantPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	req := httptest.NewRequest(http.MethodGet, "https://server.example.test/", nil)
	req.TLS = &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		ServerName:        "server.example.test",
		CipherSuite:       tls.TLS_AES_256_GCM_SHA384,
		LocalCertificate:  [][]byte{der},
	}
	req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
	repl := NewTestReplacer(req)

	for _, tc := range []struct {
		key    string
		expect string
	}{
		{"http.request.tls.server.fingerprint", fmt.Sprintf("%x", sha256.Sum256(der))},
		{"http.request.tls.server.public_key", fmt.Sprintf("%x", pubKeyBytes)},
		{"http.request.tls.server.public_key_sha256", fmt.Sprintf("%x", sha256.Sum256(pubKeyBytes))},
		{"http.request.tls.server.issuer", "CN=Caddy Test Server CA"},
		{"http.request.tls.server.serial", "42"},
		{"http.request.tls.server.subject", "CN=server.example.test"},
		{"http.request.tls.server.certificate_pem", wantPEM},
		{"http.request.tls.server.certificate_der_base64", base64.StdEncoding.EncodeToString(der)},
		{"http.request.tls.server.san.dns_names", "[server.example.test alt.example.test]"},
		{"http.request.tls.server.san.dns_names.0", "server.example.test"},
		{"http.request.tls.server.san.dns_names.1", "alt.example.test"},
		{"http.request.tls.server.san.dns_names.2", ""},
		{"http.request.tls.server.san.emails", "[ops@example.test]"},
		{"http.request.tls.server.san.emails.0", "ops@example.test"},
		{"http.request.tls.server.san.ips", "[127.0.0.1]"},
		{"http.request.tls.server.san.ips.0", "127.0.0.1"},
		{"http.request.tls.server.san.uris", "[https://server.example.test/id]"},
		{"http.request.tls.server.san.uris.0", "https://server.example.test/id"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			got, ok := repl.GetString(tc.key)
			if !ok {
				t.Fatalf("expected placeholder %q to be known", tc.key)
			}
			if got != tc.expect {
				t.Fatalf("GetString(%q) = %q, want %q", tc.key, got, tc.expect)
			}
		})
	}
}

func TestTLSServerPlaceholdersWithoutLocalCert(t *testing.T) {
	cases := []struct {
		name  string
		state *tls.ConnectionState
	}{
		{
			name: "resumed session without LocalCertificate",
			state: &tls.ConnectionState{
				Version:           tls.VersionTLS13,
				HandshakeComplete: true,
				DidResume:         true,
				ServerName:        "example.com",
				CipherSuite:       tls.TLS_AES_256_GCM_SHA384,
			},
		},
		{
			name: "corrupt LocalCertificate DER",
			state: &tls.ConnectionState{
				Version:           tls.VersionTLS13,
				HandshakeComplete: true,
				ServerName:        "example.com",
				CipherSuite:       tls.TLS_AES_256_GCM_SHA384,
				LocalCertificate:  [][]byte{[]byte("not-a-valid-der-cert")},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			req.TLS = tc.state
			req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, map[string]any{}))
			repl := NewTestReplacer(req)
			for _, field := range []string{
				"server.fingerprint", "server.public_key", "server.public_key_sha256",
				"server.issuer", "server.serial", "server.subject",
				"server.certificate_pem", "server.certificate_der_base64",
				"server.san.dns_names", "server.san.emails", "server.san.ips", "server.san.uris",
				"server.san.dns_names.0", "server.san.emails.0", "server.san.ips.0", "server.san.uris.0",
			} {
				key := "http.request.tls." + field
				value, known := repl.Get(key)
				if !known || caddy.ToString(value) != "" {
					t.Fatalf("Get(%q) = %v, %v; want empty, known", key, value, known)
				}
				if got := repl.ReplaceKnown("before-{"+key+"}-after", ""); got != "before--after" {
					t.Fatalf("replacement = %q, want %q", got, "before--after")
				}
			}
		})
	}
}
