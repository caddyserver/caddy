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
	"slices"
	"strings"
	"sync"

	"github.com/caddyserver/certmagic"
	"golang.org/x/net/idna"
)

// managedSites remembers for which names certificates are being managed,
// and by which issuers, so that storage cleaning can leave them alone.
// The zero value is ready to use, and a nil pointer contains nothing.
type managedSites struct {
	mu      sync.RWMutex
	issuers map[string][]certmagic.Issuer // keyed by the site's folder name in storage
}

// add marks the certificates that issuers issue for names as managed.
func (ms *managedSites) add(names []string, issuers []certmagic.Issuer) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.issuers == nil {
		ms.issuers = make(map[string][]certmagic.Issuer, len(names))
	}
	for _, name := range names {
		// same normalization as when CertMagic builds the storage key
		if ascii, err := idna.ToASCII(name); err == nil {
			name = ascii
		}
		ms.issuers[certmagic.StorageKeys.Safe(name)] = issuers
	}
}

// contains returns true if key is, or is in, the folder with the
// resources of a managed certificate.
func (ms *managedSites) contains(key string) bool {
	if ms == nil {
		return false
	}
	// certificates/<issuer>/<site>[/<file>]
	parts := strings.Split(key, "/")
	if len(parts) < 3 {
		return false
	}
	ms.mu.RLock()
	issuers := ms.issuers[parts[2]]
	ms.mu.RUnlock()
	return slices.ContainsFunc(issuers, func(issuer certmagic.Issuer) bool {
		return certmagic.StorageKeys.CertsPrefix(issuer.IssuerKey()) == parts[0]+"/"+parts[1]
	})
}

// cleanableStorage is the view of a storage that is given to the storage
// cleaner. It leaves out managed certificates: no matter how long ago they
// expired, a renewal, which reuses the stored resources, may be in progress.
// Deleting them in the meantime makes the renewal fail while the expired
// certificate remains in use.
type cleanableStorage struct {
	certmagic.Storage
	managed *managedSites
}

// List implements certmagic.Storage.
func (s cleanableStorage) List(ctx context.Context, path string, recursive bool) ([]string, error) {
	keys, err := s.Storage.List(ctx, path, recursive)
	return slices.DeleteFunc(keys, s.managed.contains), err
}

// Delete implements certmagic.Storage. It refuses to delete resources of
// certificates which became managed since they were listed.
func (s cleanableStorage) Delete(ctx context.Context, key string) error {
	if s.managed.contains(key) {
		return fmt.Errorf("certificate is being managed: %s", key)
	}
	return s.Storage.Delete(ctx, key)
}

// String is used to describe the storage in logs.
func (s cleanableStorage) String() string { return fmt.Sprint(s.Storage) }
