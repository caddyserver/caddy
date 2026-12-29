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
