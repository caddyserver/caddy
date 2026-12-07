package caddytls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// testDebounce is a short debounce so the watcher tests run fast.
const testDebounce = 200 * time.Millisecond

// waitFor polls cond until it returns true or the timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}

// makeTestCert generates a self-signed certificate for name with the
// given serial number, and returns the PEM-encoded certificate and key.
func makeTestCert(t *testing.T, name string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// TestCertWatcherReload verifies that a file change in the
// directory of the certificate and key triggers a reload, but only
// once the changes have settled.
func TestCertWatcherReload(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "tls.crt")
	keyPath := filepath.Join(tmpDir, "tls.key")

	var reloaded atomic.Int32
	watcher, err := newCertWatcher(
		[]string{filepath.Dir(certPath), filepath.Dir(keyPath)},
		testDebounce,
		func() error {
			reloaded.Add(1)
			return nil
		},
		zap.NewNop(),
	)
	require.NoError(t, err)
	t.Cleanup(watcher.stop)

	// touching the key file triggers a file change
	f, err := os.Create(keyPath)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	// no reload should happen before the changes have settled
	time.Sleep(testDebounce / 2)
	assert.Equal(t, int32(0), reloaded.Load(), "expected no reload before debounce elapsed")

	// the reload should happen after the debounce
	waitFor(t, 5*time.Second, func() bool {
		return reloaded.Load() == 1
	})
}

// TestCertWatcherDualDir verifies that the certificate and key can
// live in different directories, and both are watched.
func TestCertWatcherDualDir(t *testing.T) {
	certDir := t.TempDir()
	keyDir := t.TempDir()
	certPath := filepath.Join(certDir, "tls.crt")
	keyPath := filepath.Join(keyDir, "tls.key")

	var reloaded atomic.Int32
	watcher, err := newCertWatcher(
		[]string{filepath.Dir(certPath), filepath.Dir(keyPath)},
		testDebounce,
		func() error {
			reloaded.Add(1)
			return nil
		},
		zap.NewNop(),
	)
	require.NoError(t, err)
	t.Cleanup(watcher.stop)

	// touching the cert file triggers a file change
	f, err := os.Create(certPath)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	waitFor(t, 5*time.Second, func() bool {
		return reloaded.Load() == 1
	})
}

// TestCertWatcherReloadError verifies that a failed reload does not
// stop the watcher, so a later file change retries the reload.
func TestCertWatcherReloadError(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "tls.key")

	var reloaded atomic.Int32
	watcher, err := newCertWatcher(
		[]string{tmpDir},
		testDebounce,
		func() error {
			reloaded.Add(1)
			return errors.New("test error")
		},
		zap.NewNop(),
	)
	require.NoError(t, err)
	t.Cleanup(watcher.stop)

	// touching the key file triggers a failed reload
	f, err := os.Create(keyPath)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	waitFor(t, 5*time.Second, func() bool {
		return reloaded.Load() == 1
	})

	// the watcher keeps running: another change retries the reload
	f, err = os.Create(filepath.Join(tmpDir, "tls.crt"))
	require.NoError(t, err)
	require.NoError(t, f.Close())
	waitFor(t, 5*time.Second, func() bool {
		return reloaded.Load() == 2
	})
}

// TestCertWatcherStop verifies that no reloads happen after the
// watcher is stopped.
func TestCertWatcherStop(t *testing.T) {
	tmpDir := t.TempDir()

	var reloaded atomic.Int32
	watcher, err := newCertWatcher(
		[]string{tmpDir},
		testDebounce,
		func() error {
			reloaded.Add(1)
			return nil
		},
		zap.NewNop(),
	)
	require.NoError(t, err)

	f, err := os.Create(filepath.Join(tmpDir, "tls.key"))
	require.NoError(t, err)
	require.NoError(t, f.Close())
	waitFor(t, 5*time.Second, func() bool {
		return reloaded.Load() == 1
	})

	watcher.stop()

	f, err = os.Create(filepath.Join(tmpDir, "tls.crt"))
	require.NoError(t, err)
	require.NoError(t, f.Close())
	time.Sleep(2 * testDebounce)
	assert.Equal(t, int32(1), reloaded.Load(), "expected no reload after stop")
}

// TestWatchCertificateFiles verifies that a watched certificate is
// reloaded into the certificate cache when its files change, and
// that the previous certificate is removed from the cache.
func TestWatchCertificateFiles(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "tls.crt")
	keyPath := filepath.Join(tmpDir, "tls.key")

	certPEM1, keyPEM1 := makeTestCert(t, "example.com", 1)
	require.NoError(t, os.WriteFile(certPath, certPEM1, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM1, 0o600))

	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
		Logger: zap.NewNop(),
	})
	certCacheMu.Lock()
	prevCache := certCache
	certCache = cache
	certCacheMu.Unlock()
	t.Cleanup(func() {
		cache.Stop()
		certCacheMu.Lock()
		certCache = prevCache
		certCacheMu.Unlock()
	})
	magic = certmagic.New(cache, certmagic.Config{Logger: zap.NewNop()})

	tlsApp := &TLS{logger: zap.NewNop(), loaded: make(map[string]string), loadedMu: new(sync.Mutex)}
	cert, err := tls.X509KeyPair(certPEM1, keyPEM1)
	require.NoError(t, err)
	hash, err := magic.CacheUnmanagedTLSCertificate(context.Background(), cert, nil)
	require.NoError(t, err)
	tlsApp.addLoadedCert(hash)

	// shorten the debounce so the test runs fast
	origDebounce := certWatchDebounce
	certWatchDebounce = testDebounce
	t.Cleanup(func() { certWatchDebounce = origDebounce })

	pair := CertKeyFilePair{Certificate: certPath, Key: keyPath, Watch: true}
	err = tlsApp.watchCertificateFiles(context.Background(), magic, pair, hash)
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, w := range tlsApp.certWatchers {
			w.stop()
		}
	})

	// sanity check: the initial certificate is cached
	certs := cache.AllMatchingCertificates("example.com")
	require.Len(t, certs, 1)

	// replace the certificate files with a new certificate
	certPEM2, keyPEM2 := makeTestCert(t, "example.com", 2)
	require.NoError(t, os.WriteFile(certPath, certPEM2, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM2, 0o600))

	// the new certificate should replace the old one in the cache
	waitFor(t, 5*time.Second, func() bool {
		certs = cache.AllMatchingCertificates("example.com")
		return len(certs) == 1 && certs[0].Leaf.SerialNumber.Int64() == 2
	})

	// the old hash should no longer be tracked as loaded
	tlsApp.loadedMu.Lock()
	_, oldStillLoaded := tlsApp.loaded[hash]
	numLoaded := len(tlsApp.loaded)
	tlsApp.loadedMu.Unlock()
	assert.False(t, oldStillLoaded, "old certificate hash is still tracked as loaded")
	assert.Equal(t, 1, numLoaded, "expected 1 loaded certificate hash")

	// a broken certificate file should not evict the good one
	require.NoError(t, os.WriteFile(certPath, []byte("not a certificate"), 0o600))
	time.Sleep(3 * testDebounce)
	certs = cache.AllMatchingCertificates("example.com")
	require.Len(t, certs, 1)
	assert.Equal(t, int64(2), certs[0].Leaf.SerialNumber.Int64(), "expected the previous certificate to stay cached")
}
