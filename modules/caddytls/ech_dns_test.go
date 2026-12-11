package caddytls

import (
	"context"
	"encoding/base64"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"github.com/libdns/libdns"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

func TestRegisterServerNamesWithALPN(t *testing.T) {
	tlsApp := &TLS{
		serverNames:   make(map[string]serverNameRegistration),
		serverNamesMu: new(sync.Mutex),
	}

	tlsApp.RegisterServerNames([]string{
		"Example.com:443",
		"example.com",
		"127.0.0.1:443",
	}, []string{"h2", "http/1.1"})
	tlsApp.RegisterServerNames([]string{"EXAMPLE.COM"}, []string{"h3"})

	got := tlsApp.alpnValuesForServerNames([]string{"example.com:443", "127.0.0.1:443"})
	want := map[string][]string{
		"example.com": {"h3", "h2", "http/1.1"},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected ALPN values: got %#v want %#v", got, want)
	}
}

func TestECHDNSPublisherPublishedSvcParams(t *testing.T) {
	dnsPub := &ECHDNSPublisher{
		alpnByDomain: map[string][]string{
			"example.com": {"h3", "h2", "http/1.1"},
		},
	}

	existing := libdns.SvcParams{
		"alpn":     {"h2"},
		"ipv4hint": {"203.0.113.10"},
	}

	got := dnsPub.publishedSvcParams("Example.com", existing, []byte{0x01, 0x02, 0x03})

	if !reflect.DeepEqual(existing["alpn"], []string{"h2"}) {
		t.Fatalf("existing params mutated: got %v", existing["alpn"])
	}

	if !reflect.DeepEqual(got["alpn"], []string{"h3", "h2", "http/1.1"}) {
		t.Fatalf("unexpected ALPN params: got %v", got["alpn"])
	}

	if !reflect.DeepEqual(got["ipv4hint"], []string{"203.0.113.10"}) {
		t.Fatalf("unexpected preserved params: got %v", got["ipv4hint"])
	}

	wantECH := base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03})
	if !reflect.DeepEqual(got["ech"], []string{wantECH}) {
		t.Fatalf("unexpected ECH params: got %v want %v", got["ech"], wantECH)
	}
}

type mockECHPublisher struct {
	key       string
	published [][]string
}

func (m *mockECHPublisher) PublisherKey() string { return m.key }

func (m *mockECHPublisher) PublishECHConfigList(_ context.Context, innerNames []string, _ []byte) error {
	names := slices.Clone(innerNames)
	slices.Sort(names)
	m.published = append(m.published, names)
	return nil
}

type mockDNSProvider struct{}

func (mockDNSProvider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "dns.providers.mock", New: func() caddy.Module { return new(mockDNSProvider) }}
}

func (mockDNSProvider) GetRecords(context.Context, string) ([]libdns.Record, error) {
	return nil, nil
}

func (mockDNSProvider) SetRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, nil
}

func newTestECH(pub *ECHPublication) *ECH {
	publicKey, _, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		panic(err)
	}
	return &ECH{
		configsMu: new(sync.RWMutex),
		Configs:   []ECHConfiguration{{PublicName: "ech.example.com"}},
		Publication: []*ECHPublication{
			pub,
		},
		configs: map[string][]echConfig{
			"ech.example.com": {
				{
					PublicKey:     publicKey,
					Version:       draftTLSESNI25,
					ConfigID:      1,
					RawPublicName: "ech.example.com",
					KEMID:         hpke.KEM_X25519_HKDF_SHA256,
					CipherSuites: []hpkeSymmetricCipherSuite{
						{
							KDFID:  hpke.KDF_HKDF_SHA256,
							AEADID: hpke.AEAD_AES128GCM,
						},
					},
				},
			},
		},
	}
}

func TestIsDomainExcluded(t *testing.T) {
	exclusions := []string{"corp.example.com", ".internal", "*.staging.example.net"}
	tests := []struct {
		domain string
		want   bool
	}{
		{"corp.example.com", true},
		{"intranet.corp.example.com", true},
		{"INTRANET.CORP.EXAMPLE.COM.", true},
		{"mycorp.example.com", false},
		{"app.internal", true},
		{"internal", false},
		{"api.staging.example.net", true},
		{"staging.example.net", false},
		{"public.example.com", false},
		{"", false},
	}

	for _, tc := range tests {
		if got := isDomainExcluded(tc.domain, exclusions); got != tc.want {
			t.Errorf("isDomainExcluded(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestPublishECHConfigsExcludeDomains(t *testing.T) {
	ctx, cleanup := newTestContextWithStorage(t, &blockingStorage{})
	defer cleanup()

	pub := &mockECHPublisher{key: "mock"}
	tlsApp := &TLS{
		ctx: ctx,
		EncryptedClientHello: newTestECH(&ECHPublication{
			ExcludeDomains: []string{"corp.example.com", ".internal"},
			publishers:     []ECHPublisher{pub},
		}),
		serverNames: map[string]serverNameRegistration{
			"public.example.com":        {},
			"intranet.corp.example.com": {},
			"corp.example.com":          {},
			"mycorp.example.com":        {},
			"db.internal":               {},
			"node.ts.net":               {},
		},
	}

	if err := tlsApp.publishECHConfigs(ctx, zap.NewNop()); err != nil {
		t.Fatalf("publishECHConfigs failed: %v", err)
	}

	want := [][]string{{"mycorp.example.com", "public.example.com"}}
	if !reflect.DeepEqual(pub.published, want) {
		t.Fatalf("published domains = %#v, want %#v", pub.published, want)
	}

	// Explicit domains should also respect exclude_domains, and if nothing remains
	// after filtering, no publication attempt should be made.
	pubNone := &mockECHPublisher{key: "mock"}
	tlsApp.EncryptedClientHello = newTestECH(&ECHPublication{
		Domains:        []string{"intranet.corp.example.com"},
		ExcludeDomains: []string{"corp.example.com"},
		publishers:     []ECHPublisher{pubNone},
	})
	if err := tlsApp.publishECHConfigs(ctx, zap.NewNop()); err != nil {
		t.Fatalf("publishECHConfigs failed: %v", err)
	}
	if len(pubNone.published) != 0 {
		t.Fatalf("expected no publication calls when all domains excluded, got %#v", pubNone.published)
	}
}

func TestECHPublicationGlobalDNSFallback(t *testing.T) {
	tlsApp := &TLS{
		dns: mockDNSProvider{},
		serverNames: map[string]serverNameRegistration{
			"public.example.com":        {},
			"intranet.corp.example.com": {},
		},
	}

	pubCfg := &ECHPublication{
		ExcludeDomains: []string{"corp.example.com"},
	}

	publishers := tlsApp.publishersForPublication(pubCfg, zap.NewNop())
	if len(publishers) != 1 || publishers[0].PublisherKey() != "dns.providers.mock" {
		t.Fatalf("unexpected fallback publishers: %#v", publishers)
	}

	domains := tlsApp.domainsForPublication(pubCfg)
	if _, ok := domains["intranet.corp.example.com"]; ok {
		t.Fatalf("expected intranet.corp.example.com to be excluded: %#v", domains)
	}
	if _, ok := domains["public.example.com"]; !ok {
		t.Fatalf("expected public.example.com to remain included: %#v", domains)
	}
}
