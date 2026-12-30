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
