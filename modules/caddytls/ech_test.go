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
	"fmt"
	"sync"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"go.uber.org/zap"
)

func TestPublishECHConfigsLocksServerNames(t *testing.T) {
	ctx, cleanup := newTestContextWithStorage(t, &blockingStorage{})
	defer cleanup()

	publicKey, _, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	tlsApp := &TLS{
		ctx:           ctx,
		logger:        zap.NewNop(),
		serverNames:   make(map[string]serverNameRegistration),
		serverNamesMu: new(sync.Mutex),
		EncryptedClientHello: &ECH{
			configsMu: new(sync.RWMutex),
			Publication: []*ECHPublication{
				{
					// Domains == nil iterates t.serverNames
					publishers: []ECHPublisher{&blockingPublisher{key: "noop"}},
				},
			},
			configs: map[string][]echConfig{
				"outer.example": {
					{
						PublicKey:     publicKey,
						Version:       draftTLSESNI25,
						ConfigID:      1,
						RawPublicName: "outer.example",
						KEMID:         hpke.KEM_X25519_HKDF_SHA256,
						CipherSuites: []hpkeSymmetricCipherSuite{
							{KDFID: hpke.KDF_HKDF_SHA256, AEADID: hpke.AEAD_AES128GCM},
						},
					},
				},
			},
		},
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 500 {
			tlsApp.RegisterServerNames([]string{fmt.Sprintf("host-%d.example", i)}, []string{"h2"})
		}
	}()
	go func() {
		defer wg.Done()
		for range 500 {
			if err := tlsApp.publishECHConfigs(ctx.Context, tlsApp.logger); err != nil {
				t.Errorf("publishECHConfigs() error = %v", err)
				return
			}
		}
	}()
	wg.Wait()
}
