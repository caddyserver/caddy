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

package caddypki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/smallstep/certificates/authority/provisioner"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

// Only useful with the race detector.
func TestCA_accessDuringRenewal(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	defer cancel()
	ca := &CA{
		RenewalWindowRatio: 1, // always renew
		storage:            &certmagic.FileStorage{Path: t.TempDir()},
	}
	if err := ca.Provision(ctx, "local", zap.NewNop()); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 20 {
			if err := (&PKI{log: zap.NewNop()}).renewCertsForCA(ca); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Go(func() {
		for range 20 {
			ca.RootCertificate()
			ca.IntermediateCertificateChain()
			ca.IntermediateKey()
			if _, err := ca.RootKey(); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
}

func TestCA_needsRenewal(t *testing.T) {
	now := time.Now()

	// cert with 100 days lifetime; last 20% = 20 days before expiry
	// So renewal window starts at (NotAfter - 20 days)
	makeCert := func(daysUntilExpiry int, lifetimeDays int) *x509.Certificate {
		notAfter := now.AddDate(0, 0, daysUntilExpiry)
		notBefore := notAfter.AddDate(0, 0, -lifetimeDays)
		return &x509.Certificate{NotBefore: notBefore, NotAfter: notAfter}
	}

	tests := []struct {
		name   string
		ca     *CA
		cert   *x509.Certificate
		expect bool
	}{
		{
			name:   "inside renewal window with ratio 0.2",
			ca:     &CA{RenewalWindowRatio: 0.2},
			cert:   makeCert(10, 100),
			expect: true,
		},
		{
			name:   "outside renewal window with ratio 0.2",
			ca:     &CA{RenewalWindowRatio: 0.2},
			cert:   makeCert(50, 100),
			expect: false,
		},
		{
			name:   "outside renewal window with 21 days left",
			ca:     &CA{RenewalWindowRatio: 0.2},
			cert:   makeCert(21, 100),
			expect: false,
		},
		{
			name:   "just inside renewal window with ratio 0.5",
			ca:     &CA{RenewalWindowRatio: 0.5},
			cert:   makeCert(30, 100),
			expect: true,
		},
		{
			name:   "zero ratio uses default",
			ca:     &CA{RenewalWindowRatio: 0},
			cert:   makeCert(10, 100),
			expect: true,
		},
		{
			name:   "invalid ratio uses default",
			ca:     &CA{RenewalWindowRatio: 1.5},
			cert:   makeCert(10, 100),
			expect: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.ca.needsRenewal(tt.cert)
			if got != tt.expect {
				t.Errorf("needsRenewal() = %v, want %v", got, tt.expect)
			}
		})
	}
}

// leafLifetime is the internal issuer's default leaf lifetime. A stale
// intermediate must not be allowed to pull a new leaf inside its own expiry.
const leafLifetime = 12 * time.Hour

func TestProvisionReplacesExpiredOrRenewableIntermediate(t *testing.T) {
	now := time.Now()
	week := 7 * 24 * time.Hour

	tests := []struct {
		name        string
		notBefore   time.Time
		notAfter    time.Time
		wantReplace bool
	}{
		{
			name:        "expired",
			notBefore:   now.Add(-10 * 24 * time.Hour),
			notAfter:    now.Add(-3 * 24 * time.Hour),
			wantReplace: true,
		},
		{
			name:        "inside renewal window",
			notBefore:   now.Add(-6 * 24 * time.Hour),
			notAfter:    now.Add(24 * time.Hour),
			wantReplace: true,
		},
		{
			name:        "outside renewal window",
			notBefore:   now.Add(-24 * time.Hour),
			notAfter:    now.Add(6 * 24 * time.Hour),
			wantReplace: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage := &certmagic.FileStorage{Path: t.TempDir()}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			t.Cleanup(cancel)

			root, rootKey := newTestCACert(t, "Test Root", now.Add(-30*24*time.Hour), now.Add(10*365*24*time.Hour), nil, nil)
			stored, storedKey := newTestCACert(t, "Test Intermediate", tt.notBefore, tt.notAfter, root, rootKey)

			ca := &CA{
				ID:                   DefaultCAID,
				IntermediateLifetime: caddy.Duration(week),
				RenewalWindowRatio:   defaultRenewalWindowRatio,
				storage:              storage,
				ctx:                  ctx,
			}
			storeTestKeyPair(t, storage, ca.storageKeyRootCert(), ca.storageKeyRootKey(), root, rootKey)
			storeTestKeyPair(t, storage, ca.storageKeyIntermediateCert(), ca.storageKeyIntermediateKey(), stored, storedKey)

			if err := ca.Provision(ctx, DefaultCAID, zap.NewNop()); err != nil {
				t.Fatalf("provision: %v", err)
			}

			gotChain := ca.IntermediateCertificateChain()
			if len(gotChain) == 0 || gotChain[0] == nil {
				t.Fatal("provision published no intermediate")
			}
			got := gotChain[0]
			if tt.wantReplace {
				if got.Equal(stored) {
					t.Fatal("expired or renewable intermediate was published for signing")
				}
				if !got.NotAfter.After(now.Add(6 * 24 * time.Hour)) {
					t.Fatalf("replacement intermediate NotAfter = %s, want about %s of lifetime", got.NotAfter, week)
				}
			} else if !got.Equal(stored) {
				t.Fatal("intermediate outside the renewal window was replaced")
			}
			if err := got.CheckSignatureFrom(ca.RootCertificate()); err != nil {
				t.Fatalf("intermediate was not signed by the CA root: %v", err)
			}

			loadedPEM, err := storage.Load(context.Background(), ca.storageKeyIntermediateCert())
			if err != nil {
				t.Fatalf("load stored intermediate: %v", err)
			}
			loaded, err := pemDecodeCertificateChain(loadedPEM)
			if err != nil {
				t.Fatalf("decode stored intermediate: %v", err)
			}
			if !loaded[0].Equal(got) {
				t.Fatal("storage does not hold the intermediate that will sign")
			}

			leaf := signTestLeaf(t, ca, leafLifetime)
			if leaf.NotBefore.Before(got.NotBefore) || leaf.NotAfter.After(got.NotAfter) {
				t.Fatalf("leaf validity %s to %s is outside intermediate validity %s to %s",
					leaf.NotBefore, leaf.NotAfter, got.NotBefore, got.NotAfter)
			}
			if !leaf.NotAfter.After(time.Now()) {
				t.Fatalf("leaf NotAfter %s is not in the future", leaf.NotAfter)
			}
			if err := leaf.CheckSignatureFrom(got); err != nil {
				t.Fatalf("leaf was not signed by the intermediate in use: %v", err)
			}
			if tt.wantReplace {
				if err := leaf.CheckSignatureFrom(stored); err == nil {
					t.Fatal("leaf was signed by the stale intermediate")
				}
			}
			if !stored.NotAfter.After(time.Now()) && !leaf.NotAfter.After(stored.NotAfter) {
				t.Fatalf("leaf NotAfter %s was clamped into the expired intermediate %s", leaf.NotAfter, stored.NotAfter)
			}
		})
	}
}

type readOnlyStorage struct{ certmagic.Storage }

func (readOnlyStorage) Store(context.Context, string, []byte) error {
	return errors.New("read-only storage")
}

func TestProvisionKeepsIntermediateIfRenewalFails(t *testing.T) {
	now := time.Now()
	storage := &certmagic.FileStorage{Path: t.TempDir()}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	root, rootKey := newTestCACert(t, "Test Root", now.Add(-time.Hour), now.Add(10*365*24*time.Hour), nil, nil)
	stored, storedKey := newTestCACert(t, "Test Intermediate", now.Add(-6*24*time.Hour), now.Add(24*time.Hour), root, rootKey)

	ca := &CA{ID: DefaultCAID, storage: readOnlyStorage{storage}}
	storeTestKeyPair(t, storage, ca.storageKeyRootCert(), ca.storageKeyRootKey(), root, rootKey)
	storeTestKeyPair(t, storage, ca.storageKeyIntermediateCert(), ca.storageKeyIntermediateKey(), stored, storedKey)

	if err := ca.Provision(ctx, DefaultCAID, zap.NewNop()); err != nil {
		t.Fatalf("a failed renewal must not prevent startup: %v", err)
	}
	if !ca.IntermediateCertificateChain()[0].Equal(stored) {
		t.Fatal("stored intermediate was not kept")
	}
}

func newTestCACert(t *testing.T, cn string, notBefore, notAfter time.Time, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
		tmpl.MaxPathLen = 1
		tmpl.MaxPathLenZero = false
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatalf("sign %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", cn, err)
	}
	return cert, key
}

func storeTestKeyPair(t *testing.T, storage certmagic.Storage, certKey, keyKey string, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	certPEM, err := pemEncodeCert(cert.Raw)
	if err != nil {
		t.Fatalf("encode certificate: %v", err)
	}
	keyPEM, err := certmagic.PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatalf("encode key: %v", err)
	}
	if err := storage.Store(context.Background(), certKey, certPEM); err != nil {
		t.Fatalf("store certificate: %v", err)
	}
	if err := storage.Store(context.Background(), keyKey, keyPEM); err != nil {
		t.Fatalf("store key: %v", err)
	}
}

type testLeafLifetime time.Duration

func (d testLeafLifetime) Modify(cert *x509.Certificate, _ provisioner.SignOptions) error {
	cert.NotBefore = time.Now()
	cert.NotAfter = cert.NotBefore.Add(time.Duration(d))
	return nil
}

func signTestLeaf(t *testing.T, ca *CA, lifetime time.Duration) *x509.Certificate {
	t.Helper()
	auth, err := ca.NewAuthority(AuthorityConfig{})
	if err != nil {
		t.Fatalf("new authority: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.localhost"},
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	chain, err := auth.SignWithContext(context.Background(), csr, provisioner.SignOptions{}, testLeafLifetime(lifetime))
	if err != nil {
		t.Fatalf("sign leaf: %v", err)
	}
	if len(chain) == 0 {
		t.Fatal("sign leaf: empty chain")
	}
	return chain[0]
}
