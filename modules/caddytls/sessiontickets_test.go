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

package caddytls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls/standardstek"
)

// A session must only be resumed by policies that select the same certificates.
func TestSessionTicketsCertificateSelection(t *testing.T) {
	type pair struct {
		Certificate string   `json:"certificate"`
		Key         string   `json:"key"`
		Tags        []string `json:"tags"`
	}
	var pairs []pair
	for i, tag := range []string{"a", "b"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			DNSNames:     []string{"example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		pairs = append(pairs, pair{
			Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})),
			Key:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
			Tags:        []string{tag},
		})
	}
	tlsApp, err := json.Marshal(map[string]any{
		"certificates":    map[string]any{"load_pem": pairs},
		"session_tickets": struct{}{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := caddy.ProvisionContext(&caddy.Config{
		StorageRaw: json.RawMessage(fmt.Sprintf(`{"module":"file_system","root":%q}`, t.TempDir())),
		AppsRaw:    caddy.ModuleMap{"tls": tlsApp},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer caddy.Stop() //nolint:errcheck

	// each policy gets its own config, like on separate listeners
	serverConfig := func(tags []string) *tls.Config {
		policy := new(caddytls.ConnectionPolicy)
		if tags != nil {
			policy.CertSelection = &caddytls.CustomCertSelectionPolicy{AnyTag: tags}
		}
		policies := caddytls.ConnectionPolicies{policy}
		if err := policies.Provision(ctx); err != nil {
			t.Fatal(err)
		}
		return policies.TLSConfig(ctx)
	}

	for i, tc := range []struct {
		issuer, other []string // tags
		resume        bool
	}{
		{issuer: nil, other: nil, resume: true},
		{issuer: []string{"a"}, other: []string{"a"}, resume: true},
		{issuer: []string{"a"}, other: []string{"b"}, resume: false},
		{issuer: []string{"a"}, other: nil, resume: false},
		{issuer: nil, other: []string{"b"}, resume: false},
	} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			client := &tls.Config{
				ServerName:         "example.com",
				InsecureSkipVerify: true, //nolint:gosec // only resumption matters
				MinVersion:         version,
				MaxVersion:         version,
				ClientSessionCache: tls.NewLRUClientSessionCache(1),
			}
			if handshake(t, client, serverConfig(tc.issuer)) {
				t.Fatalf("Test %d: first session was resumed", i)
			}
			if resumed := handshake(t, client, serverConfig(tc.other)); resumed != tc.resume {
				t.Errorf("Test %d (%s): expected resumed=%t, got %t", i, tls.VersionName(version), tc.resume, resumed)
			}
		}
	}
}

// handshake returns whether the client resumed an earlier session.
func handshake(t *testing.T, client, server *tls.Config) bool {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte{1}) //nolint:errcheck // the client would fail, too
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// with TLS 1.3, the ticket arrives after the handshake, so read something
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	return conn.ConnectionState().DidResume
}
