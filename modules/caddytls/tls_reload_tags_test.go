package caddytls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

func generateTestCertPEM(t *testing.T, dnsNames []string, useP384 bool) (certPEM, keyPEM []byte) {
	t.Helper()
	var priv any
	var pub any
	var err error
	if useP384 {
		k, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if genErr != nil {
			t.Fatal(genErr)
		}
		priv, pub = k, &k.PublicKey
	} else {
		k, genErr := rsa.GenerateKey(rand.Reader, 2048)
		if genErr != nil {
			t.Fatal(genErr)
		}
		priv, pub = k, &k.PublicKey
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestReloadClearsStaleCertificateTags(t *testing.T) {
	certCacheMu.Lock()
	prevCache := certCache
	certCache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
			return &certmagic.Config{}, nil
		},
	})
	certCacheMu.Unlock()
	t.Cleanup(func() {
		certCacheMu.Lock()
		if certCache != nil {
			certCache.Stop()
		}
		certCache = prevCache
		certCacheMu.Unlock()
	})

	orgCertPEM, orgKeyPEM := generateTestCertPEM(t, []string{"example.org", "*.example.org"}, false)
	netCertPEM, netKeyPEM := generateTestCertPEM(t, []string{"example.net", "*.example.net"}, true)

	orgCert, err := tls.X509KeyPair(orgCertPEM, orgKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	netCert, err := tls.X509KeyPair(netCertPEM, netKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	newApp := func(pairs []struct {
		cert tls.Certificate
		tags []string
	}) *TLS {
		app := &TLS{
			ctx:                 ctx,
			logger:              zap.NewNop(),
			managing:            make(map[string]string),
			loaded:              make(map[string]string),
			loadedCerts:         make(map[string]Certificate),
			DisableOCSPStapling: true,
			DisableStorageCheck: true,
		}
		magic := app.newCertMagicConfig()
		for _, p := range pairs {
			hash, cacheErr := magic.CacheUnmanagedTLSCertificate(ctx, p.cert, p.tags)
			if cacheErr != nil {
				t.Fatal(cacheErr)
			}
			app.loaded[hash] = ""
			app.loadedCerts[hash] = Certificate{Certificate: p.cert, Tags: slices.Clone(p.tags)}
		}
		return app
	}

	// Config A: org=cert0, net=cert1
	oldApp := newApp([]struct {
		cert tls.Certificate
		tags []string
	}{
		{cert: orgCert, tags: []string{"cert0"}},
		{cert: netCert, tags: []string{"cert1"}},
	})

	// Config B (reordered): net=cert0, org=cert1
	nextApp := newApp([]struct {
		cert tls.Certificate
		tags []string
	}{
		{cert: netCert, tags: []string{"cert0"}},
		{cert: orgCert, tags: []string{"cert1"}},
	})

	// Before cleanup, certmagic's CacheUnmanagedTLSCertificate merged old and new tags.
	// Simulate oldApp.Cleanup() running after nextApp is active.
	oldApp.cleanupCertCache(nextApp)

	netMatches := certCache.AllMatchingCertificates("app.example.net")
	if len(netMatches) != 1 || !slices.Equal(netMatches[0].Tags, []string{"cert0"}) {
		t.Fatalf("expected app.example.net to have single cert with tags [cert0], got %+v", netMatches)
	}
	orgMatches := certCache.AllMatchingCertificates("app.example.org")
	if len(orgMatches) != 1 || !slices.Equal(orgMatches[0].Tags, []string{"cert1"}) {
		t.Fatalf("expected app.example.org to have single cert with tags [cert1], got %+v", orgMatches)
	}

	// Verify CustomCertSelectionPolicy{AnyTag: ["cert0"]} only matches example.net.
	policy := CustomCertSelectionPolicy{AnyTag: []string{"cert0"}}
	allCerts := append(netMatches, orgMatches...)
	selected, err := policy.SelectCertificate(&tls.ClientHelloInfo{ServerName: "app.example.net"}, allCerts)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Leaf.Subject.CommonName != "example.net" {
		t.Fatalf("expected example.net cert, got %s", selected.Leaf.Subject.CommonName)
	}
}
