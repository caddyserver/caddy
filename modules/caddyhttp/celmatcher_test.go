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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

var (
	clientCert = []byte(`-----BEGIN CERTIFICATE-----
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

	matcherTests = []struct {
		name                 string
		expression           *MatchExpression
		urlTarget            string
		httpMethod           string
		httpHeader           *http.Header
		wantErr              bool
		wantResult           bool
		clientCertificate    []byte
		tlsHandshakeComplete *bool
	}{
		{
			name: "boolean matches succeed for placeholder http.request.tls.client.subject",
			expression: &MatchExpression{
				Expr: "{http.request.tls.client.subject} == 'CN=client.localdomain'",
			},
			clientCertificate: clientCert,
			urlTarget:         "https://example.com/foo",
			wantResult:        true,
		},
		{
			name: "client fingerprint is empty without a client certificate",
			expression: &MatchExpression{
				Expr: "{http.request.tls.client.fingerprint} != ''",
			},
			urlTarget:  "https://example.com/foo",
			wantResult: false,
		},
		{
			name: "client fingerprint is not empty with a client certificate",
			expression: &MatchExpression{
				Expr: "{http.request.tls.client.fingerprint} != ''",
			},
			clientCertificate: clientCert,
			urlTarget:         "https://example.com/foo",
			wantResult:        true,
		},
		{
			name: "missing cookie placeholder is null",
			expression: &MatchExpression{
				Expr: "{http.request.cookie.foo} != null",
			},
			urlTarget:  "https://example.com/foo",
			wantResult: false,
		},
		{
			name: "present cookie placeholder is not null",
			expression: &MatchExpression{
				Expr: "{http.request.cookie.foo} != null",
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Cookie": []string{"foo=bar"}},
			wantResult: true,
		},
		{
			name: "empty cookie placeholder is not null",
			expression: &MatchExpression{
				Expr: "{http.request.cookie.foo} != null",
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Cookie": []string{"foo="}},
			wantResult: true,
		},
		{
			name: "header matches (MatchHeader)",
			expression: &MatchExpression{
				Expr: `header({'Field': 'foo'})`,
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Field": []string{"foo", "bar"}},
			wantResult: true,
		},
		{
			name: "header matches an escaped placeholder value (MatchHeader)",
			expression: &MatchExpression{
				Expr: `header({'Field': '\\\{foobar}'})`,
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Field": []string{"{foobar}"}},
			wantResult: true,
		},
		{
			name: "header matches a placeholder replaced during the header matcher (MatchHeader)",
			expression: &MatchExpression{
				Expr: `header({'Field': '\{http.request.uri.path}'})`,
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Field": []string{"/foo"}},
			wantResult: true,
		},
		{
			name: "header error, invalid escape sequence (MatchHeader)",
			expression: &MatchExpression{
				Expr: `header({'Field': '\\{foobar}'})`,
			},
			wantErr: true,
		},
		{
			name: "header error, needs to be JSON syntax with field as key (MatchHeader)",
			expression: &MatchExpression{
				Expr: `header('foo')`,
			},
			wantErr: true,
		},
		{
			name: "header_regexp matches (MatchHeaderRE)",
			expression: &MatchExpression{
				Expr: `header_regexp('Field', 'fo{2}')`,
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Field": []string{"foo", "bar"}},
			wantResult: true,
		},
		{
			name: "header_regexp matches with name (MatchHeaderRE)",
			expression: &MatchExpression{
				Expr: `header_regexp('foo', 'Field', 'fo{2}')`,
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Field": []string{"foo", "bar"}},
			wantResult: true,
		},
		{
			name: "header_regexp does not match (MatchHeaderRE)",
			expression: &MatchExpression{
				Expr: `header_regexp('foo', 'Nope', 'fo{2}')`,
			},
			urlTarget:  "https://example.com/foo",
			httpHeader: &http.Header{"Field": []string{"foo", "bar"}},
			wantResult: false,
		},
		{
			name: "header_regexp error (MatchHeaderRE)",
			expression: &MatchExpression{
				Expr: `header_regexp('foo')`,
			},
			wantErr: true,
		},
		{
			name: "host matches localhost (MatchHost)",
			expression: &MatchExpression{
				Expr: `host('localhost')`,
			},
			urlTarget:  "http://localhost",
			wantResult: true,
		},
		{
			name: "host matches (MatchHost)",
			expression: &MatchExpression{
				Expr: `host('*.example.com')`,
			},
			urlTarget:  "https://foo.example.com",
			wantResult: true,
		},
		{
			name: "host does not match (MatchHost)",
			expression: &MatchExpression{
				Expr: `host('example.net', '*.example.com')`,
			},
			urlTarget:  "https://foo.example.org",
			wantResult: false,
		},
		{
			name: "host error (MatchHost)",
			expression: &MatchExpression{
				Expr: `host(80)`,
			},
			wantErr: true,
		},
		{
			name: "method does not match (MatchMethod)",
			expression: &MatchExpression{
				Expr: `method('PUT')`,
			},
			urlTarget:  "https://foo.example.com",
			httpMethod: "GET",
			wantResult: false,
		},
		{
			name: "method matches (MatchMethod)",
			expression: &MatchExpression{
				Expr: `method('DELETE', 'PUT', 'POST')`,
			},
			urlTarget:  "https://foo.example.com",
			httpMethod: "PUT",
			wantResult: true,
		},
		{
			name: "method error not enough arguments (MatchMethod)",
			expression: &MatchExpression{
				Expr: `method()`,
			},
			wantErr: true,
		},
		{
			name: "path matches substring (MatchPath)",
			expression: &MatchExpression{
				Expr: `path('*substring*')`,
			},
			urlTarget:  "https://example.com/foo/substring/bar.txt",
			wantResult: true,
		},
		{
			name: "path does not match (MatchPath)",
			expression: &MatchExpression{
				Expr: `path('/foo')`,
			},
			urlTarget:  "https://example.com/foo/bar",
			wantResult: false,
		},
		{
			name: "path matches end url fragment (MatchPath)",
			expression: &MatchExpression{
				Expr: `path('/foo')`,
			},
			urlTarget:  "https://example.com/FOO",
			wantResult: true,
		},
		{
			name: "path matches end fragment with substring prefix (MatchPath)",
			expression: &MatchExpression{
				Expr: `path('/foo*')`,
			},
			urlTarget:  "https://example.com/FOOOOO",
			wantResult: true,
		},
		{
			name: "path matches one of multiple (MatchPath)",
			expression: &MatchExpression{
				Expr: `path('/foo', '/foo/*', '/bar', '/bar/*', '/baz', '/baz*')`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "path_regexp with empty regex matches empty path (MatchPathRE)",
			expression: &MatchExpression{
				Expr: `path_regexp('')`,
			},
			urlTarget:  "https://example.com/",
			wantResult: true,
		},
		{
			name: "path_regexp with slash regex matches empty path (MatchPathRE)",
			expression: &MatchExpression{
				Expr: `path_regexp('/')`,
			},
			urlTarget:  "https://example.com/",
			wantResult: true,
		},
		{
			name: "path_regexp matches end url fragment (MatchPathRE)",
			expression: &MatchExpression{
				Expr: `path_regexp('^/foo')`,
			},
			urlTarget:  "https://example.com/foo/",
			wantResult: true,
		},
		{
			name: "path_regexp does not match fragment at end (MatchPathRE)",
			expression: &MatchExpression{
				Expr: `path_regexp('bar_at_start', '^/bar')`,
			},
			urlTarget:  "https://example.com/foo/bar",
			wantResult: false,
		},
		{
			name: "url_pattern matches named group (MatchURLPattern)",
			expression: &MatchExpression{
				Expr: `url_pattern('/books/:id')`,
			},
			urlTarget:  "https://example.com/books/123",
			wantResult: true,
		},
		{
			name: "url_pattern does not match (MatchURLPattern)",
			expression: &MatchExpression{
				Expr: `url_pattern('/books/:id')`,
			},
			urlTarget:  "https://example.com/movies/123",
			wantResult: false,
		},
		{
			name: "url_pattern with base_url matches host (MatchURLPattern)",
			expression: &MatchExpression{
				Expr: `url_pattern('/foo', 'https://example.com')`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "url_pattern with base_url rejects other host (MatchURLPattern)",
			expression: &MatchExpression{
				Expr: `url_pattern('/foo', 'https://example.com')`,
			},
			urlTarget:  "https://other.com/foo",
			wantResult: false,
		},
		{
			name: "protocol matches (MatchProtocol)",
			expression: &MatchExpression{
				Expr: `protocol('HTTPs')`,
			},
			urlTarget:  "https://example.com",
			wantResult: true,
		},
		{
			name: "protocol does not match (MatchProtocol)",
			expression: &MatchExpression{
				Expr: `protocol('grpc')`,
			},
			urlTarget:  "https://example.com",
			wantResult: false,
		},
		{
			name: "protocol invocation error no args (MatchProtocol)",
			expression: &MatchExpression{
				Expr: `protocol()`,
			},
			wantErr: true,
		},
		{
			name: "protocol invocation error too many args (MatchProtocol)",
			expression: &MatchExpression{
				Expr: `protocol('grpc', 'https')`,
			},
			wantErr: true,
		},
		{
			name: "protocol invocation error wrong arg type (MatchProtocol)",
			expression: &MatchExpression{
				Expr: `protocol(true)`,
			},
			wantErr: true,
		},
		{
			name: "tls('complete') matches when handshake is complete (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('complete')`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(true),
			wantResult:           true,
		},
		{
			name: "tls('complete') does not match when handshake is incomplete (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('complete')`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(false),
			wantResult:           false,
		},
		{
			name: "tls('early_data') matches an incomplete handshake (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('early_data')`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(false),
			wantResult:           true,
		},
		{
			name: "tls('early_data') does not match a complete handshake (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('early_data')`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(true),
			wantResult:           false,
		},
		{
			name: "tls() matches any TLS connection regardless of handshake state, complete (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls()`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(true),
			wantResult:           true,
		},
		{
			name: "tls() matches any TLS connection regardless of handshake state, incomplete (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls()`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(false),
			wantResult:           true,
		},
		{
			name: "tls('any') is equivalent to tls(), complete (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('any')`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(true),
			wantResult:           true,
		},
		{
			name: "tls('any') is equivalent to tls(), incomplete (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('any')`,
			},
			urlTarget:            "https://example.com",
			tlsHandshakeComplete: boolPtr(false),
			wantResult:           true,
		},
		{
			name: "tls invocation error wrong arg type (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls(true)`,
			},
			wantErr: true,
		},
		{
			name: "tls invocation error unrecognized string value (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('bogus')`,
			},
			wantErr: true,
		},
		{
			name: "tls('early_data') does not match a plain non-TLS request (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('early_data')`,
			},
			urlTarget:  "http://example.com",
			wantResult: false,
		},
		{
			name: "tls('complete') does not match a plain non-TLS request (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('complete')`,
			},
			urlTarget:  "http://example.com",
			wantResult: false,
		},
		{
			name: "tls() does not match a plain non-TLS request (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls()`,
			},
			urlTarget:  "http://example.com",
			wantResult: false,
		},
		{
			name: "tls('any') does not match a plain non-TLS request (MatchTLS)",
			expression: &MatchExpression{
				Expr: `tls('any')`,
			},
			urlTarget:  "http://example.com",
			wantResult: false,
		},
		{
			name: "query does not match against a specific value (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({"debug": "1"})`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: false,
		},
		{
			name: "query matches against a specific value (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({"debug": "1"})`,
			},
			urlTarget:  "https://example.com/foo/?debug=1",
			wantResult: true,
		},
		{
			name: "query matches against multiple values (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({"debug": ["0", "1", {http.request.uri.query.debug}+"1"]})`,
			},
			urlTarget:  "https://example.com/foo/?debug=1",
			wantResult: true,
		},
		{
			name: "query matches against a wildcard (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({"debug": ["*"]})`,
			},
			urlTarget:  "https://example.com/foo/?debug=something",
			wantResult: true,
		},
		{
			name: "query matches against a placeholder value (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({"debug": {http.request.uri.query.debug}})`,
			},
			urlTarget:  "https://example.com/foo/?debug=1",
			wantResult: true,
		},
		{
			name: "query error bad map key type (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({1: "1"})`,
			},
			wantErr: true,
		},
		{
			name: "query error typed struct instead of map (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query(Message{field: "1"})`,
			},
			wantErr: true,
		},
		{
			name: "query error bad map value type (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query({"debug": 1})`,
			},
			wantErr: true,
		},
		{
			name: "query error no args (MatchQuery)",
			expression: &MatchExpression{
				Expr: `query()`,
			},
			wantErr: true,
		},
		{
			name: "remote_ip error no args (MatchRemoteIP)",
			expression: &MatchExpression{
				Expr: `remote_ip()`,
			},
			wantErr: true,
		},
		{
			name: "remote_ip single IP match (MatchRemoteIP)",
			expression: &MatchExpression{
				Expr: `remote_ip('192.0.2.1')`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "vars value (VarsMatcher)",
			expression: &MatchExpression{
				Expr: `vars({'foo': 'bar'})`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "vars matches placeholder, needs escape (VarsMatcher)",
			expression: &MatchExpression{
				Expr: `vars({'\{http.request.uri.path}': '/foo'})`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "vars error wrong syntax (VarsMatcher)",
			expression: &MatchExpression{
				Expr: `vars('foo', 'bar')`,
			},
			wantErr: true,
		},
		{
			name: "vars error no args (VarsMatcher)",
			expression: &MatchExpression{
				Expr: `vars()`,
			},
			wantErr: true,
		},
		{
			name: "vars_regexp value (MatchVarsRE)",
			expression: &MatchExpression{
				Expr: `vars_regexp('foo', 'ba?r')`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "vars_regexp value with name (MatchVarsRE)",
			expression: &MatchExpression{
				Expr: `vars_regexp('name', 'foo', 'ba?r')`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "vars_regexp matches placeholder, needs escape (MatchVarsRE)",
			expression: &MatchExpression{
				Expr: `vars_regexp('\{http.request.uri.path}', '/fo?o')`,
			},
			urlTarget:  "https://example.com/foo",
			wantResult: true,
		},
		{
			name: "vars_regexp error no args (MatchVarsRE)",
			expression: &MatchExpression{
				Expr: `vars_regexp()`,
			},
			wantErr: true,
		},
	}
)

func TestMatchExpressionMatch(t *testing.T) {
	for _, tst := range matcherTests {
		tc := tst
		t.Run(tc.name, func(t *testing.T) {
			caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			err := tc.expression.Provision(caddyCtx)
			if err != nil {
				if !tc.wantErr {
					t.Errorf("MatchExpression.Provision() error = %v, wantErr %v", err, tc.wantErr)
				}
				return
			}

			req := httptest.NewRequest(tc.httpMethod, tc.urlTarget, nil)
			if tc.httpHeader != nil {
				req.Header = *tc.httpHeader
			}
			repl := caddy.NewReplacer()
			ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
			ctx = context.WithValue(ctx, VarsCtxKey, map[string]any{
				"foo": "bar",
			})
			req = req.WithContext(ctx)
			addHTTPVarsToReplacer(repl, req, httptest.NewRecorder())

			if tc.clientCertificate != nil {
				block, _ := pem.Decode(clientCert)
				if block == nil {
					t.Fatalf("failed to decode PEM certificate")
				}

				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					t.Fatalf("failed to decode PEM certificate: %v", err)
				}

				req.TLS = &tls.ConnectionState{
					PeerCertificates: []*x509.Certificate{cert},
				}
			}

			if tc.tlsHandshakeComplete != nil {
				if req.TLS == nil {
					req.TLS = &tls.ConnectionState{}
				}
				req.TLS.HandshakeComplete = *tc.tlsHandshakeComplete
			}

			matches, err := tc.expression.MatchWithError(req)
			if err != nil {
				t.Errorf("MatchExpression.Match() error = %v", err)
			}
			if matches != tc.wantResult {
				t.Errorf("MatchExpression.Match() expected to return '%t', for expression : '%s'", tc.wantResult, tc.expression.Expr)
			}
		})
	}
}

func BenchmarkMatchExpressionMatch(b *testing.B) {
	for _, tst := range matcherTests {
		tc := tst
		if tc.wantErr {
			continue
		}
		b.Run(tst.name, func(b *testing.B) {
			tc.expression.Provision(caddy.Context{})
			req := httptest.NewRequest(tc.httpMethod, tc.urlTarget, nil)
			if tc.httpHeader != nil {
				req.Header = *tc.httpHeader
			}
			repl := caddy.NewReplacer()
			ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)
			ctx = context.WithValue(ctx, VarsCtxKey, map[string]any{
				"foo": "bar",
			})
			req = req.WithContext(ctx)
			addHTTPVarsToReplacer(repl, req, httptest.NewRecorder())
			if tc.clientCertificate != nil {
				block, _ := pem.Decode(clientCert)
				if block == nil {
					b.Fatalf("failed to decode PEM certificate")
				}

				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					b.Fatalf("failed to decode PEM certificate: %v", err)
				}

				req.TLS = &tls.ConnectionState{
					PeerCertificates: []*x509.Certificate{cert},
				}
			}
			if tc.tlsHandshakeComplete != nil {
				if req.TLS == nil {
					req.TLS = &tls.ConnectionState{}
				}
				req.TLS.HandshakeComplete = *tc.tlsHandshakeComplete
			}
			b.ResetTimer()
			for b.Loop() {
				tc.expression.MatchWithError(req)
			}
		})
	}
}

func TestMatchExpressionProvision(t *testing.T) {
	tests := []struct {
		name       string
		expression *MatchExpression
		wantErr    bool
	}{
		{
			name: "boolean matches succeed",
			expression: &MatchExpression{
				Expr: "{http.request.uri.query} != ''",
			},
			wantErr: false,
		},
		{
			name: "reject expressions with non-boolean results",
			expression: &MatchExpression{
				Expr: "{http.request.uri.query}",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			if err := tt.expression.Provision(ctx); (err != nil) != tt.wantErr {
				t.Errorf("MatchExpression.Provision() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestMatchExpressionUnmarshalCaddyfileRepeated(t *testing.T) {
	for _, input := range []string{`
		expression {http.request.method} == 'GET'
		expression {http.request.uri.path}.startsWith('/public/')
	`, `
		expression "{http.request.method} == 'GET'"
		expression {http.request.uri.path}.startsWith('/public/')
	`} {
		d := caddyfile.NewTestDispenser(input)
		m := new(MatchExpression)
		err := m.UnmarshalCaddyfile(d)
		if err == nil || !strings.Contains(err.Error(), "repeated expression matchers are not supported") {
			t.Errorf("UnmarshalCaddyfile() error = %v, want repeated expression error (expression: %s)", err, m.Expr)
		}
	}
}

func TestMatchExpressionUnmarshalCaddyfileNamesRegexp(t *testing.T) {
	for _, input := range []string{
		"expression path_regexp('^/v([0-9]+)/') && {http.request.method} == 'GET'",
		"expression `path_regexp('^/v([0-9]+)/') && {http.request.method} == 'GET'`",
	} {
		d := caddyfile.NewTestDispenser(input)
		d.SetContext(caddyfile.MatcherNameCtxKey, "api")
		m := new(MatchExpression)
		if err := m.UnmarshalCaddyfile(d); err != nil {
			t.Fatalf("UnmarshalCaddyfile() error = %v", err)
		}

		caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		defer cancel()
		if err := m.Provision(caddyCtx); err != nil {
			t.Fatalf("Provision() error = %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/v2/users", nil)
		repl := caddy.NewReplacer()
		req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))
		addHTTPVarsToReplacer(repl, req, httptest.NewRecorder())

		if matches, err := m.MatchWithError(req); err != nil || !matches {
			t.Fatalf("MatchWithError() = %v, %v, want a match (expression: %s)", matches, err, m.Expr)
		}
		if got, _ := repl.GetString("http.regexp.api.1"); got != "2" {
			t.Errorf("http.regexp.api.1 = %q, want 2 (expression: %s)", got, m.Expr)
		}
	}
}

func boolPtr(b bool) *bool { return &b }

func TestMatchExpressionPlaceholderDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, expr string
		values     map[string]any
		wantErr    bool
	}{
		{"unknown", `{missing:-fallback} == 'fallback'`, nil, false},
		{"nested typed integer", `{missing:-{answer}} == 42`, map[string]any{"answer": int64(42)}, false},
		{"typed false", `{flag:-fallback} == false`, map[string]any{"flag": false}, false},
		{"typed zero", `{zero:-fallback} == 0`, map[string]any{"zero": 0}, false},
		{"quoted literal default", `{missing:-a"b} == 'a"b'`, nil, false},
		{"provider text stays literal", `{missing:-{source}} == ('{' + 'env.SECRET}')`, map[string]any{"source": "{env.SECRET}"}, false},
		{"ph literal default", `ph(req, 'key:-literal') == 'literal'`, nil, false},
		{"ph nested typed default", `ph(req, 'missing:-\{answer}') == 42`, map[string]any{"answer": int64(42)}, false},
		{"ph escaped operator keeps exact key", `ph(req, 'key\\:-literal') == 'exact'`, map[string]any{"key:-literal": "exact"}, false},
		{"error value survives composite fallback", `{missing:-prefix{failure}} == 'fallback'`, map[string]any{"failure": errors.New("provider failed")}, true},
		{"error value survives fallback", `{missing:-{failure}} == 'fallback'`, map[string]any{"failure": errors.New("provider failed")}, true},
		{"escaped default matcher key", `vars({'\\{missing:-fallback}': ['fallback']})`, nil, false},
		{"escaped nested default matcher key", `vars({'\\{missing:-{answer}}': ['42']})`, map[string]any{"answer": 42}, false},
		{"default as map value", `vars({'answer': [{missing:-42}]})`, map[string]any{"answer": 42}, false},
		{"default in matcher macro", `path({missing:-/default})`, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			m := MatchExpression{Expr: tc.expr}
			if err := m.Provision(caddyCtx); err != nil {
				t.Fatal(err)
			}
			req, repl := newVarsTestRequest(t, "https://example.com/default", nil, nil)
			for k, v := range tc.values {
				repl.Set(k, v)
				req.Context().Value(VarsCtxKey).(map[string]any)[k] = v
			}
			got, err := m.MatchWithError(req)
			if tc.wantErr {
				if err == nil || got {
					t.Fatalf("expected provider error, got %v, %v", got, err)
				}
				return
			}
			if err != nil || !got {
				t.Fatalf("expression %q: got %v, %v; expanded %s", tc.expr, got, err, m.expandedExpr)
			}
		})
	}
}

func TestMatchExpressionCompositeDefaultBodyError(t *testing.T) {
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	m := MatchExpression{Expr: `{missing:-prefix{limited}} == 'fallback'`}
	if err := m.Provision(caddyCtx); err != nil {
		t.Fatal(err)
	}
	req, repl := newVarsTestRequest(t, "", nil, nil)
	repl.Set("limited", RequestBodyLimitError{Err: &http.MaxBytesError{Limit: 1}})
	matched, err := m.MatchWithError(req)
	var marker RequestBodyLimitError
	if matched || !errors.As(err, &marker) {
		t.Fatalf("expected selected body error identity, got %v, %v", matched, err)
	}
}
