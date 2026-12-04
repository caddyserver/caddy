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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"

	"go.step.sm/crypto/keyutil"
	"go.step.sm/crypto/pemutil"
)

func TestInternalIssuer_Issue(t *testing.T) {
	rootSigner, err := keyutil.GenerateDefaultSigner()
	if err != nil {
		t.Fatalf("Creating root signer failed: %v", err)
	}

	tmpl := &x509.Certificate{
		Subject:    pkix.Name{CommonName: "test-root"},
		IsCA:       true,
		MaxPathLen: 3,
		NotAfter:   time.Now().Add(7 * 24 * time.Hour),
		NotBefore:  time.Now().Add(-7 * 24 * time.Hour),
	}
	rootBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, rootSigner.Public(), rootSigner)
	if err != nil {
		t.Fatalf("Creating root certificate failed: %v", err)
	}

	root, err := x509.ParseCertificate(rootBytes)
	if err != nil {
		t.Fatalf("Parsing root certificate failed: %v", err)
	}

	firstIntermediateSigner, err := keyutil.GenerateDefaultSigner()
	if err != nil {
		t.Fatalf("Creating intermedaite signer failed: %v", err)
	}

	firstIntermediateBytes, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		Subject:    pkix.Name{CommonName: "test-first-intermediate"},
		IsCA:       true,
		MaxPathLen: 2,
		NotAfter:   time.Now().Add(24 * time.Hour),
		NotBefore:  time.Now().Add(-24 * time.Hour),
	}, root, firstIntermediateSigner.Public(), rootSigner)
	if err != nil {
		t.Fatalf("Creating intermediate certificate failed: %v", err)
	}

	firstIntermediate, err := x509.ParseCertificate(firstIntermediateBytes)
	if err != nil {
		t.Fatalf("Parsing intermediate certificate failed: %v", err)
	}

	secondIntermediateSigner, err := keyutil.GenerateDefaultSigner()
	if err != nil {
		t.Fatalf("Creating second intermedaite signer failed: %v", err)
	}

	secondIntermediateBytes, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		Subject:    pkix.Name{CommonName: "test-second-intermediate"},
		IsCA:       true,
		MaxPathLen: 2,
		NotAfter:   time.Now().Add(24 * time.Hour),
		NotBefore:  time.Now().Add(-24 * time.Hour),
	}, firstIntermediate, secondIntermediateSigner.Public(), firstIntermediateSigner)
	if err != nil {
		t.Fatalf("Creating second intermediate certificate failed: %v", err)
	}

	secondIntermediate, err := x509.ParseCertificate(secondIntermediateBytes)
	if err != nil {
		t.Fatalf("Parsing second intermediate certificate failed: %v", err)
	}

	dir := t.TempDir()
	storageDir := filepath.Join(dir, "certmagic")
	rootCertFile := filepath.Join(dir, "root.pem")
	if _, err = pemutil.Serialize(root, pemutil.WithFilename(rootCertFile)); err != nil {
		t.Fatalf("Failed serializing root certificate: %v", err)
	}
	intermediateCertFile := filepath.Join(dir, "intermediate.pem")
	if _, err = pemutil.Serialize(firstIntermediate, pemutil.WithFilename(intermediateCertFile)); err != nil {
		t.Fatalf("Failed serializing intermediate certificate: %v", err)
	}
	intermediateKeyFile := filepath.Join(dir, "intermediate.key")
	if _, err = pemutil.Serialize(firstIntermediateSigner, pemutil.WithFilename(intermediateKeyFile)); err != nil {
		t.Fatalf("Failed serializing intermediate key: %v", err)
	}

	var intermediateChainContents []byte
	intermediateChain := []*x509.Certificate{secondIntermediate, firstIntermediate}
	for _, cert := range intermediateChain {
		b, err := pemutil.Serialize(cert)
		if err != nil {
			t.Fatalf("Failed serializing intermediate certificate: %v", err)
		}
		intermediateChainContents = append(intermediateChainContents, pem.EncodeToMemory(b)...)
	}
	intermediateChainFile := filepath.Join(dir, "intermediates.pem")
	if err := os.WriteFile(intermediateChainFile, intermediateChainContents, 0644); err != nil {
		t.Fatalf("Failed writing intermediate chain: %v", err)
	}
	intermediateChainKeyFile := filepath.Join(dir, "intermediates.key")
	if _, err = pemutil.Serialize(secondIntermediateSigner, pemutil.WithFilename(intermediateChainKeyFile)); err != nil {
		t.Fatalf("Failed serializing intermediate key: %v", err)
	}

	signer, err := keyutil.GenerateDefaultSigner()
	if err != nil {
		t.Fatalf("Failed creating signer: %v", err)
	}

	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test"},
	}, signer)
	if err != nil {
		t.Fatalf("Failed creating CSR: %v", err)
	}

	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		t.Fatalf("Failed parsing CSR: %v", err)
	}

	t.Run("generated-with-defaults", func(t *testing.T) {
		caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
		t.Cleanup(cancel)
		logger := zap.NewNop()

		ca := &caddypki.CA{
			StorageRaw: []byte(fmt.Sprintf(`{"module": "file_system", "root": %q}`, storageDir)),
		}
		if err := ca.Provision(caddyCtx, "local-test-generated", logger); err != nil {
			t.Fatalf("Failed provisioning CA: %v", err)
		}

		iss := InternalIssuer{
			SignWithRoot: false,
			ca:           ca,
			logger:       logger,
		}

		c, err := iss.Issue(t.Context(), csr)
		if err != nil {
			t.Fatalf("Failed issuing certificate: %v", err)
		}

		chain, err := pemutil.ParseCertificateBundle(c.Certificate)
		if err != nil {
			t.Errorf("Failed issuing certificate: %v", err)
		}
		if len(chain) != 2 {
			t.Errorf("Expected 2 certificates in chain; got %d", len(chain))
		}
	})

	t.Run("single-intermediate-from-disk", func(t *testing.T) {
		caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
		t.Cleanup(cancel)
		logger := zap.NewNop()

		ca := &caddypki.CA{
			Root: &caddypki.KeyPair{
				Certificate: rootCertFile,
			},
			Intermediate: &caddypki.KeyPair{
				Certificate: intermediateCertFile,
				PrivateKey:  intermediateKeyFile,
			},
			StorageRaw: []byte(fmt.Sprintf(`{"module": "file_system", "root": %q}`, storageDir)),
		}

		if err := ca.Provision(caddyCtx, "local-test-single-intermediate", logger); err != nil {
			t.Fatalf("Failed provisioning CA: %v", err)
		}

		iss := InternalIssuer{
			ca:           ca,
			SignWithRoot: false,
			logger:       logger,
		}

		c, err := iss.Issue(t.Context(), csr)
		if err != nil {
			t.Fatalf("Failed issuing certificate: %v", err)
		}

		chain, err := pemutil.ParseCertificateBundle(c.Certificate)
		if err != nil {
			t.Errorf("Failed issuing certificate: %v", err)
		}
		if len(chain) != 2 {
			t.Errorf("Expected 2 certificates in chain; got %d", len(chain))
		}
	})

	t.Run("multiple-intermediates-from-disk", func(t *testing.T) {
		caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
		t.Cleanup(cancel)
		logger := zap.NewNop()

		ca := &caddypki.CA{
			Root: &caddypki.KeyPair{
				Certificate: rootCertFile,
			},
			Intermediate: &caddypki.KeyPair{
				Certificate: intermediateChainFile,
				PrivateKey:  intermediateChainKeyFile,
			},
			StorageRaw: []byte(fmt.Sprintf(`{"module": "file_system", "root": %q}`, storageDir)),
		}

		if err := ca.Provision(caddyCtx, "local-test", zap.NewNop()); err != nil {
			t.Fatalf("Failed provisioning CA: %v", err)
		}

		iss := InternalIssuer{
			ca:           ca,
			SignWithRoot: false,
			logger:       logger,
		}

		c, err := iss.Issue(t.Context(), csr)
		if err != nil {
			t.Fatalf("Failed issuing certificate: %v", err)
		}

		chain, err := pemutil.ParseCertificateBundle(c.Certificate)
		if err != nil {
			t.Errorf("Failed issuing certificate: %v", err)
		}
		if len(chain) != 3 {
			t.Errorf("Expected 3 certificates in chain; got %d", len(chain))
		}
	})
}

func TestInternalIssuerIssueRefusesExpiredIssuer(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	root, rootKey := mustCACert(t, "test-root", now.Add(-24*time.Hour), now.Add(7*24*time.Hour), nil, nil)
	inter, interKey := mustCACert(t, "test-intermediate", now.Add(-48*time.Hour), now.Add(-time.Hour), root, rootKey)
	rootFile := filepath.Join(dir, "root.pem")
	interFile := filepath.Join(dir, "intermediate.pem")
	interKeyFile := filepath.Join(dir, "intermediate.key")
	writePEM(t, rootFile, root)
	writePEM(t, interFile, inter)
	writePEM(t, interKeyFile, interKey)

	ca := provisionKeyPairCA(t, rootFile, interFile, interKeyFile)
	iss := InternalIssuer{
		ca:       ca,
		logger:   zap.NewNop(),
		Lifetime: caddy.Duration(12 * time.Hour),
	}
	if _, err := iss.Issue(t.Context(), mustCSR(t)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("Issue() error = %v, want an expired-issuer error", err)
	}
}

func TestInternalIssuerIssueClampsBeforeIssuerExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	root, rootKey := mustCACert(t, "test-root", now.Add(-24*time.Hour), now.Add(7*24*time.Hour), nil, nil)
	interNotAfter := now.Add(30 * time.Minute)
	inter, interKey := mustCACert(t, "test-intermediate", now.Add(-time.Hour), interNotAfter, root, rootKey)
	rootFile := filepath.Join(dir, "root.pem")
	interFile := filepath.Join(dir, "intermediate.pem")
	interKeyFile := filepath.Join(dir, "intermediate.key")
	writePEM(t, rootFile, root)
	writePEM(t, interFile, inter)
	writePEM(t, interKeyFile, interKey)

	ca := provisionKeyPairCA(t, rootFile, interFile, interKeyFile)
	iss := InternalIssuer{
		ca:       ca,
		logger:   zap.NewNop(),
		Lifetime: caddy.Duration(12 * time.Hour),
	}
	issued, err := iss.Issue(t.Context(), mustCSR(t))
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	leaf := leafFromIssued(t, issued)
	if !leaf.NotAfter.After(time.Now()) {
		t.Fatalf("clamped leaf NotAfter %s is not in the future", leaf.NotAfter)
	}
	if leaf.NotAfter.After(inter.NotAfter.Add(2 * time.Second)) {
		t.Fatalf("leaf NotAfter %s outlives issuer %s", leaf.NotAfter, inter.NotAfter)
	}
	if leaf.NotAfter.After(time.Now().Add(2 * time.Hour)) {
		t.Fatalf("lifetime was not clamped: leaf NotAfter %s", leaf.NotAfter)
	}
	if err := leaf.CheckSignatureFrom(inter); err != nil {
		t.Fatalf("leaf was not signed by the intermediate: %v", err)
	}
}

func TestInternalIssuerIssueAfterExpiredStoredIntermediate(t *testing.T) {
	storageDir := t.TempDir()
	storage := &certmagic.FileStorage{Path: storageDir}
	now := time.Now()
	root, rootKey := mustCACert(t, "test-root", now.Add(-30*24*time.Hour), now.Add(10*365*24*time.Hour), nil, nil)
	expired, expiredKey := mustCACert(t, "test-intermediate", now.Add(-10*24*time.Hour), now.Add(-3*24*time.Hour), root, rootKey)

	prefix := "pki/authorities/local"
	for key, val := range map[string][]byte{
		prefix + "/root.crt":         pemBytes(t, root),
		prefix + "/root.key":         pemBytes(t, rootKey),
		prefix + "/intermediate.crt": pemBytes(t, expired),
		prefix + "/intermediate.key": pemBytes(t, expiredKey),
	} {
		if err := storage.Store(t.Context(), key, val); err != nil {
			t.Fatalf("store %s: %v", key, err)
		}
	}

	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	ca := &caddypki.CA{
		IntermediateLifetime: caddy.Duration(7 * 24 * time.Hour),
		StorageRaw:           []byte(fmt.Sprintf(`{"module":"file_system","root":%q}`, storageDir)),
	}
	if err := ca.Provision(caddyCtx, caddypki.DefaultCAID, zap.NewNop()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	got := ca.IntermediateCertificateChain()[0]
	if got.Equal(expired) {
		t.Fatal("expired stored intermediate was used")
	}

	iss := InternalIssuer{
		ca:       ca,
		logger:   zap.NewNop(),
		Lifetime: caddy.Duration(12 * time.Hour),
	}
	issued, err := iss.Issue(t.Context(), mustCSR(t))
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	leaf := leafFromIssued(t, issued)
	if leaf.NotBefore.Before(got.NotBefore) || leaf.NotAfter.After(got.NotAfter) || !leaf.NotAfter.After(time.Now()) {
		t.Fatalf("leaf validity %s to %s is outside renewed intermediate %s to %s",
			leaf.NotBefore, leaf.NotAfter, got.NotBefore, got.NotAfter)
	}
	if err := leaf.CheckSignatureFrom(got); err != nil {
		t.Fatalf("leaf was not signed by the renewed intermediate: %v", err)
	}
	if err := leaf.CheckSignatureFrom(expired); err == nil {
		t.Fatal("leaf was signed by the expired intermediate")
	}
}

func provisionKeyPairCA(t *testing.T, rootFile, interFile, interKeyFile string) *caddypki.CA {
	t.Helper()
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	ca := &caddypki.CA{
		Root:         &caddypki.KeyPair{Certificate: rootFile},
		Intermediate: &caddypki.KeyPair{Certificate: interFile, PrivateKey: interKeyFile},
		StorageRaw:   []byte(fmt.Sprintf(`{"module":"file_system","root":%q}`, t.TempDir())),
	}
	if err := ca.Provision(caddyCtx, "local-test", zap.NewNop()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	return ca
}

func mustCACert(t *testing.T, cn string, notBefore, notAfter time.Time, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := keyutil.GenerateDefaultSigner()
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen:            1,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatalf("create %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", cn, err)
	}
	return cert, key
}

func mustCSR(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	key, err := keyutil.GenerateDefaultSigner()
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.localhost"},
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	return csr
}

func writePEM(t *testing.T, path string, v any) {
	t.Helper()
	if _, err := pemutil.Serialize(v, pemutil.WithFilename(path)); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func pemBytes(t *testing.T, v any) []byte {
	t.Helper()
	block, err := pemutil.Serialize(v)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return pem.EncodeToMemory(block)
}

func leafFromIssued(t *testing.T, issued *certmagic.IssuedCertificate) *x509.Certificate {
	t.Helper()
	chain, err := pemutil.ParseCertificateBundle(issued.Certificate)
	if err != nil {
		t.Fatalf("parse issued chain: %v", err)
	}
	if len(chain) == 0 {
		t.Fatal("issued chain is empty")
	}
	return chain[0]
}
