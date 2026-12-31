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
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"
)

const defaultCertReloadInterval = 10 * time.Minute

// loadedCertFile is a certificate that was loaded from a file, or a pair of files.
type loadedCertFile struct {
	sum  [sha256.Size]byte // of the file contents, to skip parsing them if unchanged
	hash string            // of the certificate, in the certificate cache
}

// certFile is a certificate file, or a pair of files, that can be loaded repeatedly.
type certFile struct {
	name  string
	read  func() (certData, keyData []byte, err error)
	parse func(certData, keyData []byte) (Certificate, error)
}

// eachCertFile calls fn for the certificate files that loader has.
// It returns false if loader doesn't load files, or shouldn't load
// them again.
func eachCertFile(loader CertificateLoader, fn func(certFile) error) (bool, error) {
	var pairs []CertKeyFilePair
	var source string
	readFile := os.ReadFile
	switch l := loader.(type) {
	case *FolderLoader:
		return true, l.walk(func(fpath string, readFile func() ([]byte, error)) error {
			return fn(certFile{
				name: fpath,
				read: func() ([]byte, []byte, error) {
					bundle, err := readFile()
					return bundle, nil, err
				},
				parse: func(bundle, _ []byte) (Certificate, error) {
					cert, err := tlsCertFromCertAndKeyPEMBundle(bundle)
					return Certificate{Certificate: cert}, err
				},
			})
		})
	case *FileLoader:
		pairs, source = *l, "file"
	case *StorageLoader:
		if !l.Reload {
			return false, nil
		}
		pairs, source, readFile = l.Pairs, "storage", l.readFile
	default:
		return false, nil
	}
	for i, pair := range pairs {
		err := fn(certFile{
			// the same file may be used more than once, with different tags
			name:  fmt.Sprintf("%s (%s %d)", pair.Certificate, source, i),
			read:  func() ([]byte, []byte, error) { return pair.read(readFile) },
			parse: pair.parse,
		})
		if err != nil {
			return true, err
		}
	}
	return true, nil
}

// reloadCertFile loads the certificate of a file. If it is new or has changed,
// it takes the place of the previous one in the certificate cache.
func (t *TLS) reloadCertFile(ctx context.Context, file certFile) (changed bool, err error) {
	// this can block for a long time, for example on a network
	// drive that went away, so don't hold the lock yet
	certData, keyData, err := file.read()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(slices.Concat(certData, keyData))
	old := t.certFiles[file.name]
	if old.sum == sum {
		return false, nil
	}
	cert, err := file.parse(certData, keyData)
	if err != nil {
		return false, err
	}

	if ctx.Err() != nil {
		return false, ctx.Err() // the app was stopped in the meantime
	}
	hash, err := t.cacheLoadedCert(ctx, cert)
	if err != nil {
		return false, fmt.Errorf("caching certificate: %w", err)
	}
	t.loadedMu.Lock()
	defer t.loadedMu.Unlock()
	t.certFiles[file.name] = loadedCertFile{sum: sum, hash: hash}
	if old.hash != "" {
		t.unloadCert(old.hash)
	}
	return true, nil
}

// certUsers counts how many times each certificate is loaded by all configs. During
// a config reload, two of them share the cache and may reload files at any time.
var (
	certUsers   = make(map[[sha256.Size]byte]int)
	certUsersMu sync.Mutex
)

// loadedCert is a certificate that this config has loaded at least once.
type loadedCert struct {
	id    [sha256.Size]byte // in certUsers
	count int
}

// cacheLoadedCert adds a manually loaded certificate to the cache. Don't hold a lock when
// calling it: event handlers run meanwhile, and may use this app or load another config.
func (t *TLS) cacheLoadedCert(ctx context.Context, cert Certificate) (hash string, err error) {
	id := sha256.Sum256(slices.Concat(cert.Certificate.Certificate...))

	// count it before it is cached, so that no other config removes it
	certUsersMu.Lock()
	certUsers[id]++
	certUsersMu.Unlock()
	hash, err = t.loadedMagic.CacheUnmanagedTLSCertificate(ctx, cert.Certificate, cert.Tags)
	if err != nil {
		releaseCert(id, "", 1)
		return "", err
	}

	t.loadedMu.Lock()
	defer t.loadedMu.Unlock()
	if t.cleanedUp {
		releaseCert(id, hash, 1)
		return "", context.Canceled
	}
	t.loaded[hash] = loadedCert{id: id, count: t.loaded[hash].count + 1}
	return hash, nil
}

// unloadCert undoes one call of cacheLoadedCert. t.loadedMu must be locked.
func (t *TLS) unloadCert(hash string) {
	cert, ok := t.loaded[hash]
	if !ok {
		return // the app was cleaned up
	}
	if cert.count--; cert.count == 0 {
		delete(t.loaded, hash)
	} else {
		t.loaded[hash] = cert
	}
	releaseCert(cert.id, hash, 1)
}

// releaseCert removes a certificate from the cache if there are no other users.
func releaseCert(id [sha256.Size]byte, hash string, count int) {
	certUsersMu.Lock()
	defer certUsersMu.Unlock()
	if certUsers[id] -= count; certUsers[id] > 0 {
		return
	}
	delete(certUsers, id)
	certCacheMu.RLock()
	defer certCacheMu.RUnlock()
	if certCache != nil && hash != "" {
		certCache.Remove([]string{hash})
	}
}

// keepCertFilesReloaded starts checking certificate files for changes.
func (t *TLS) keepCertFilesReloaded() {
	interval := time.Duration(t.CertReloadInterval)
	if interval == 0 {
		interval = defaultCertReloadInterval
	}
	if interval < 0 || len(t.certificateLoaders) == 0 {
		return
	}
	// this isn't part of t.bgWg, because stopping the app must
	// not wait for a file that can't be read at the moment
	go func(ctx context.Context) {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("[PANIC] certificate reloader: %v\n%s", err, debug.Stack())
			}
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				t.reloadCertFiles(ctx)
			case <-ctx.Done():
				return
			}
		}
	}(t.bgCtx)
}

// reloadCertFiles updates the certificates of all files that changed, and adds
// new files in folders. Certificates of files that are missing or invalid are
// kept, so that sites keep working if a drive is temporarily unavailable.
func (t *TLS) reloadCertFiles(ctx context.Context) {
	for _, loader := range t.certificateLoaders {
		_, err := eachCertFile(loader, func(file certFile) error {
			changed, err := t.reloadCertFile(ctx, file)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				t.logger.Error("could not reload certificate file; keeping its current certificate, if any",
					zap.String("file", file.name), zap.Error(err))
			} else if changed {
				t.logger.Info("reloaded certificate file", zap.String("file", file.name))
			}
			return nil
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			t.logger.Error("could not check certificate folders", zap.Error(err))
		}
	}
}

// hasLoaded returns true if a certificate was manually loaded by this config.
func (t *TLS) hasLoaded(hash string) bool {
	t.loadedMu.Lock()
	defer t.loadedMu.Unlock()
	_, ok := t.loaded[hash]
	return ok
}
