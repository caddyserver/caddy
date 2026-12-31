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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// writeTestCert writes a new certificate and its key. If keyPath is empty, both go in the same file.
func writeTestCert(t *testing.T, commonName, dnsName, certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{dnsName},
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if keyPath == "" {
		certPEM = append(certPEM, keyPEM...)
	} else if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReloadCertFiles(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	folder := path("folder")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestCert(t, "a1", "a.test", path("a.crt"), path("a.key"))
	writeTestCert(t, "b1", "b.test", path("b.crt"), path("b.key"))
	writeTestCert(t, "c1", "c.test", filepath.Join(folder, "c.pem"), "")

	storageDir := path("storage")
	if err := os.Mkdir(storageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inStorage := func(name string) string { return filepath.Join(storageDir, name) }
	writeTestCert(t, "s1", "s.test", inStorage("s.crt"), inStorage("s.key"))

	storage, err := json.Marshal(StorageLoader{Reload: true, Pairs: []CertKeyFilePair{{Certificate: "s.crt", Key: "s.key"}}})
	if err != nil {
		t.Fatal(err)
	}
	storageModule, err := json.Marshal(map[string]string{"module": "file_system", "root": storageDir})
	if err != nil {
		t.Fatal(err)
	}
	files, err := json.Marshal(FileLoader{
		{Certificate: path("a.crt"), Key: path("a.key")},
		{Certificate: path("b.crt"), Key: path("b.key")},
	})
	if err != nil {
		t.Fatal(err)
	}
	folders, err := json.Marshal(FolderLoader{folder})
	if err != nil {
		t.Fatal(err)
	}

	appJSON, err := json.Marshal(TLS{CertificatesRaw: caddy.ModuleMap{"load_files": files, "load_folders": folders, "load_storage": storage}})
	if err != nil {
		t.Fatal(err)
	}
	caddyCtx, err := caddy.ProvisionContext(&caddy.Config{
		AppsRaw:    caddy.ModuleMap{"tls": appJSON},
		StorageRaw: storageModule,
	})
	if err != nil {
		t.Fatal(err)
	}
	appIface, err := caddyCtx.App("tls")
	if err != nil {
		t.Fatal(err)
	}
	app := appIface.(*TLS)
	ctx, cancel := context.WithCancel(caddyCtx)
	defer cancel()

	check := func(step string, want map[string]string) {
		t.Helper()
		app.reloadCertFiles(ctx)
		for name, commonName := range want {
			certs := AllMatchingCertificates(name)
			if commonName == "" && len(certs) == 0 {
				continue
			}
			if len(certs) != 1 || certs[0].Leaf.Subject.CommonName != commonName {
				t.Errorf("%s: got %d certificates for %s, want only %q", step, len(certs), name, commonName)
				continue
			}
			if !app.HasCertificateForSubject(name) {
				t.Errorf("%s: certificate for %s is not known to be loaded", step, name)
			}
		}
	}

	check("unchanged", map[string]string{"a.test": "a1", "b.test": "b1", "c.test": "c1", "d.test": "", "s.test": "s1"})

	writeTestCert(t, "a2", "a.test", path("a.crt"), path("a.key"))
	writeTestCert(t, "c2", "c.test", filepath.Join(folder, "c.pem"), "")
	writeTestCert(t, "d1", "d.test", filepath.Join(folder, "d.pem"), "")
	if err := os.WriteFile(path("b.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestCert(t, "s2", "s.test", inStorage("s.crt"), inStorage("s.key"))
	check("changed, with an empty key file", map[string]string{"a.test": "a2", "b.test": "b1", "c.test": "c2", "d.test": "d1", "s.test": "s2"})

	if err := os.Remove(path("a.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(inStorage("s.key")); err != nil {
		t.Fatal(err)
	}
	check("missing files", map[string]string{"a.test": "a2", "b.test": "b1", "c.test": "c2", "d.test": "d1", "s.test": "s2"})
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	check("empty folder", map[string]string{"c.test": "c2", "d.test": "d1"})

	writeTestCert(t, "a3", "a.test", path("a.crt"), path("a.key"))
	writeTestCert(t, "b2", "b.test", path("b.crt"), path("b.key"))
	check("restored", map[string]string{"a.test": "a3", "b.test": "b2"})

	cancel()
	writeTestCert(t, "a4", "a.test", path("a.crt"), path("a.key"))
	check("stopped", map[string]string{"a.test": "a3"})
}

// A file that changes during a config reload may be noticed by the old config
// only. The new config must keep the certificate it has loaded until its own check.
func TestCertFileChangedDuringConfigReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, "a1", "reload.test", certPath, keyPath)
	files, err := json.Marshal(FileLoader{{Certificate: certPath, Key: keyPath}})
	if err != nil {
		t.Fatal(err)
	}
	config := func(interval int) []byte {
		return fmt.Appendf(nil, `{
			"admin": {"disabled": true, "config": {"persist": false}},
			"apps": {"test_start_hook": {}, "tls": {"disable_storage_check": true, "disable_storage_clean": true, "cert_reload_interval": %d, "certificates": {"load_files": %s}}}
		}`, interval, files)
	}
	if err := caddy.Load(config(-1), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	appIface, err := caddy.ActiveContext().App("tls")
	if err != nil {
		t.Fatal(err)
	}
	reloadDuringStart = func() {
		writeTestCert(t, "a2", "reload.test", certPath, keyPath)
		old := appIface.(*TLS)
		old.reloadCertFiles(old.bgCtx)
	}
	defer func() { reloadDuringStart = nil }()
	if err := caddy.Load(config(-2), true); err != nil {
		t.Fatal(err)
	}
	certs := AllMatchingCertificates("reload.test")
	if len(certs) != 1 || certs[0].Leaf.Subject.CommonName != "a1" {
		t.Errorf("got %d certificates after the config reload, want only the one that the new config has loaded", len(certs))
	}
}

var reloadDuringStart func()

// startHookApp calls reloadDuringStart after all apps are provisioned.
type startHookApp struct{}

func (startHookApp) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "test_start_hook", New: func() caddy.Module { return new(startHookApp) }}
}

func (startHookApp) Start() error {
	if reloadDuringStart != nil {
		reloadDuringStart()
	}
	return nil
}

func (startHookApp) Stop() error { return nil }

func init() { caddy.RegisterModule(startHookApp{}) }

// Event handlers run while a certificate is being cached. They may use
// the TLS app, or even load another config, which cleans up this app.
func TestEventHandlersDuringCertReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, "a1", "event.test", certPath, keyPath)
	files, err := json.Marshal(FileLoader{{Certificate: certPath, Key: keyPath}})
	if err != nil {
		t.Fatal(err)
	}
	load := func() error {
		return caddy.Load(fmt.Appendf(nil, `{
			"admin": {"disabled": true, "config": {"persist": false}},
			"apps": {"tls": {"disable_storage_check": true, "disable_storage_clean": true, "cert_reload_interval": -1, "certificates": {"load_files": %s}}}
		}`, files), true)
	}
	if err := load(); err != nil {
		t.Fatal(err)
	}
	appIface, err := caddy.ActiveContext().App("tls")
	if err != nil {
		t.Fatal(err)
	}
	app := appIface.(*TLS)
	app.loadedMagic.OnEvent = func(context.Context, string, map[string]any) error {
		if !app.HasCertificateForSubject("event.test") {
			t.Error("expected the previous certificate to be loaded")
		}
		writeTestCert(t, "a3", "event.test", certPath, keyPath)
		if err := load(); err != nil {
			t.Error(err)
		}
		return nil
	}

	writeTestCert(t, "a2", "event.test", certPath, keyPath)
	done := make(chan struct{})
	go func() {
		defer close(done)
		app.reloadCertFiles(app.bgCtx)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock")
	}
	defer func() { _ = caddy.Stop() }()
	certs := AllMatchingCertificates("event.test")
	if len(certs) != 1 || certs[0].Leaf.Subject.CommonName != "a3" {
		t.Errorf("got %d certificates, want only the one of the active config", len(certs))
	}
}

// A certificate that is also loaded by a loader which
// doesn't reload must stay when the file is changed.
func TestCertReloadKeepsSharedCert(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, "a1", "shared.test", certPath, keyPath)
	files, err := json.Marshal(FileLoader{{Certificate: certPath, Key: keyPath}})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pems, err := json.Marshal(PEMLoader{{CertificatePEM: string(certPEM), KeyPEM: string(keyPEM)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(fmt.Appendf(nil, `{
		"admin": {"disabled": true, "config": {"persist": false}},
		"apps": {"tls": {"disable_storage_check": true, "disable_storage_clean": true, "cert_reload_interval": -1, "certificates": {"load_files": %s, "load_pem": %s}}}
	}`, files, pems), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	appIface, err := caddy.ActiveContext().App("tls")
	if err != nil {
		t.Fatal(err)
	}
	writeTestCert(t, "a2", "shared.test", certPath, keyPath)
	app := appIface.(*TLS)
	app.reloadCertFiles(app.bgCtx)
	if certs := AllMatchingCertificates("shared.test"); len(certs) != 2 {
		t.Errorf("got %d certificates, want the inline one and the new one of the file", len(certs))
	}
}

// A config that was replaced while it was reloading a file must not
// remove the certificate that a config which is still loading has cached.
func TestCertReloadDuringLaterConfigLoad(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, "a1", "later.test", certPath, keyPath)
	files, err := json.Marshal(FileLoader{{Certificate: certPath, Key: keyPath}})
	if err != nil {
		t.Fatal(err)
	}
	load := func(certificates string) {
		t.Helper()
		if err := caddy.Load(fmt.Appendf(nil, `{
			"admin": {"disabled": true, "config": {"persist": false}},
			"apps": {"test_start_hook": {}, "tls": {"disable_storage_check": true, "disable_storage_clean": true, "cert_reload_interval": -1, "certificates": {%s}}}
		}`, certificates), true); err != nil {
			t.Error(err)
		}
	}
	loadFiles := fmt.Sprintf(`"load_files": %s`, files)
	usedBefore := len(certUsers) // other tests may leave some
	load(loadFiles)
	defer func() { _ = caddy.Stop() }()
	appIface, err := caddy.ActiveContext().App("tls")
	if err != nil {
		t.Fatal(err)
	}
	first := appIface.(*TLS)
	caching, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	first.loadedMagic.OnEvent = func(context.Context, string, map[string]any) error {
		close(caching)
		<-resume
		return nil
	}
	writeTestCert(t, "a2", "later.test", certPath, keyPath)
	go func() {
		defer close(done)
		first.reloadCertFiles(first.bgCtx)
	}()
	<-caching

	load("")
	reloadDuringStart = func() { // the third config has cached the certificate, but isn't active yet
		close(resume)
		<-done
	}
	defer func() { reloadDuringStart = nil }()
	load(loadFiles)

	certs := AllMatchingCertificates("later.test")
	if len(certs) != 1 || certs[0].Leaf.Subject.CommonName != "a2" {
		t.Errorf("got %d certificates, want the one of the active config", len(certs))
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	if len(certUsers) != usedBefore {
		t.Errorf("got %d certificates in use after stopping, want %d", len(certUsers), usedBefore)
	}
}
