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
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"slices"
	"time"

	"go.uber.org/zap"
)

const defaultCertReloadInterval = 10 * time.Minute

// certFile is a certificate that was loaded from a file, or a pair of files.
type certFile struct {
	der  [][]byte // to detect changes
	hash string   // in the certificate cache
}

// eachCertFile calls fn for the certificate files that loader has,
// with a function to load them. It returns false if loader doesn't
// load files, or shouldn't load them again.
func eachCertFile(loader CertificateLoader, fn func(name string, load func() (Certificate, error)) error) (bool, error) {
	var pairs []CertKeyFilePair
	var source string
	readFile := os.ReadFile
	switch l := loader.(type) {
	case *FolderLoader:
		return true, l.walk(fn)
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
		// the same file may be used more than once, with different tags
		name := fmt.Sprintf("%s (%s %d)", pair.Certificate, source, i)
		if err := fn(name, func() (Certificate, error) { return pair.load(readFile) }); err != nil {
			return true, err
		}
	}
	return true, nil
}

// reloadCertFile loads the certificate of a file. If it is new or has changed,
// it takes the place of the previous one in the certificate cache.
func (t *TLS) reloadCertFile(ctx context.Context, name string, load func() (Certificate, error)) (changed bool, err error) {
	// this can block for a long time, for example on a network
	// drive that went away, so don't hold the lock yet
	cert, err := load()
	if err != nil {
		return false, err
	}

	t.loadedMu.Lock()
	defer t.loadedMu.Unlock()
	if ctx.Err() != nil {
		return false, ctx.Err() // the app was stopped in the meantime
	}
	old := t.certFiles[name]
	if slices.EqualFunc(old.der, cert.Certificate.Certificate, slices.Equal) {
		return false, nil
	}
	hash, err := t.loadedMagic.CacheUnmanagedTLSCertificate(ctx, cert.Certificate, cert.Tags)
	if err != nil {
		return false, fmt.Errorf("caching certificate: %w", err)
	}
	t.certFiles[name] = certFile{der: cert.Certificate.Certificate, hash: hash}
	t.loaded[hash] = ""

	// remove the previous certificate, unless another file has the same one
	if _, ok := t.loaded[old.hash]; !ok || old.hash == hash {
		return true, nil
	}
	for _, file := range t.certFiles {
		if file.hash == old.hash {
			return true, nil
		}
	}
	delete(t.loaded, old.hash)
	certCacheMu.RLock()
	defer certCacheMu.RUnlock()
	if certCache != nil {
		certCache.Remove([]string{old.hash})
	}
	return true, nil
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
		_, err := eachCertFile(loader, func(name string, load func() (Certificate, error)) error {
			changed, err := t.reloadCertFile(ctx, name, load)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				t.logger.Error("could not reload certificate file; keeping its current certificate, if any",
					zap.String("file", name), zap.Error(err))
			} else if changed {
				t.logger.Info("reloaded certificate file", zap.String("file", name))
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
