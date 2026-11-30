package httpcaddyfile

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func TestAutomationPolicyIsSubset(t *testing.T) {
	for i, test := range []struct {
		a, b   []string
		expect bool
	}{
		{
			a:      []string{"example.com"},
			b:      []string{},
			expect: true,
		},
		{
			a:      []string{},
			b:      []string{"example.com"},
			expect: false,
		},
		{
			a:      []string{"foo.example.com"},
			b:      []string{"*.example.com"},
			expect: true,
		},
		{
			a:      []string{"foo.example.com"},
			b:      []string{"foo.example.com"},
			expect: true,
		},
		{
			a:      []string{"foo.example.com"},
			b:      []string{"example.com"},
			expect: false,
		},
		{
			a:      []string{"example.com", "foo.example.com"},
			b:      []string{"*.com", "*.*.com"},
			expect: true,
		},
		{
			a:      []string{"example.com", "foo.example.com"},
			b:      []string{"*.com"},
			expect: false,
		},
	} {
		apA := &caddytls.AutomationPolicy{SubjectsRaw: test.a}
		apB := &caddytls.AutomationPolicy{SubjectsRaw: test.b}
		if actual := automationPolicyIsSubset(apA, apB); actual != test.expect {
			t.Errorf("Test %d: Expected %t but got %t (A: %v  B: %v)", i, test.expect, actual, test.a, test.b)
		}
	}
}

func TestAutomationPoliciesAllowSameHostOnDifferentPorts(t *testing.T) {
	input := `https://example.com:5000 localhost:5000 {
	respond "one"
}

https://example.net localhost:8080 {
	respond "two"
}
`

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	_, _, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}
}

func TestGlobalCertIssuerBindDoesNotAffectOtherSites(t *testing.T) {
	adaptTLS := func(t *testing.T, input string) *caddytls.TLS {
		t.Helper()
		adapter := caddyfile.Adapter{ServerType: ServerType{}}
		out, _, err := adapter.Adapt([]byte(input), nil)
		if err != nil {
			t.Fatalf("adapting Caddyfile: %v", err)
		}
		var config struct {
			Apps struct {
				TLS *caddytls.TLS `json:"tls"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(out, &config); err != nil {
			t.Fatalf("unmarshaling adapted config: %v", err)
		}
		if config.Apps.TLS == nil || config.Apps.TLS.Automation == nil {
			t.Fatal("expected tls automation config")
		}
		return config.Apps.TLS
	}

	policyForSubject := func(t *testing.T, policies []*caddytls.AutomationPolicy, subject string) *caddytls.AutomationPolicy {
		t.Helper()
		for _, ap := range policies {
			if subject == "" && len(ap.SubjectsRaw) == 0 {
				return ap
			}
			if len(ap.SubjectsRaw) == 1 && ap.SubjectsRaw[0] == subject {
				return ap
			}
		}
		t.Fatalf("expected automation policy for subject %q, got %#v", subject, policies)
		return nil
	}

	unmarshalACMEIssuer := func(t *testing.T, ap *caddytls.AutomationPolicy) caddytls.ACMEIssuer {
		t.Helper()
		if len(ap.IssuersRaw) != 1 {
			t.Fatalf("expected 1 issuer, got %d", len(ap.IssuersRaw))
		}
		var iss caddytls.ACMEIssuer
		if err := json.Unmarshal(ap.IssuersRaw[0], &iss); err != nil {
			t.Fatalf("unmarshaling issuer: %v", err)
		}
		return iss
	}

	t.Run("bind on one site does not leak to other sites", func(t *testing.T) {
		tlsApp := adaptTLS(t, `{
	cert_issuer acme {
		dir https://acme-v02.api.letsencrypt.org/directory
		test_dir https://acme-v02.api.letsencrypt.org/directory
	}
}

a.example.com {
	bind 127.0.0.1
	respond "a"
}

b.example.com {
	respond "b"
}
`)

		siteIssuer := unmarshalACMEIssuer(t, policyForSubject(t, tlsApp.Automation.Policies, "a.example.com"))
		if siteIssuer.Challenges == nil || siteIssuer.Challenges.BindHost != "127.0.0.1" {
			t.Fatalf("expected a.example.com issuer bind_host %q, got %#v", "127.0.0.1", siteIssuer.Challenges)
		}

		catchAllIssuer := unmarshalACMEIssuer(t, policyForSubject(t, tlsApp.Automation.Policies, ""))
		if catchAllIssuer.Challenges != nil && catchAllIssuer.Challenges.BindHost != "" {
			t.Fatalf("expected catch-all issuer bind_host to be empty, got %q", catchAllIssuer.Challenges.BindHost)
		}
	})

	t.Run("distinct binds across sites preserve nested challenge settings", func(t *testing.T) {
		tlsApp := adaptTLS(t, `{
	cert_issuer acme {
		disable_http_challenge
	}
}

a.example.com {
	bind 127.0.0.1
	respond "a"
}

b.example.com {
	bind 127.0.0.2
	respond "b"
}

c.example.com {
	respond "c"
}
`)

		aIssuer := unmarshalACMEIssuer(t, policyForSubject(t, tlsApp.Automation.Policies, "a.example.com"))
		if aIssuer.Challenges == nil || aIssuer.Challenges.BindHost != "127.0.0.1" {
			t.Fatalf("expected a.example.com bind_host %q, got %#v", "127.0.0.1", aIssuer.Challenges)
		}
		if aIssuer.Challenges.HTTP == nil || !aIssuer.Challenges.HTTP.Disabled {
			t.Fatalf("expected a.example.com http challenge disabled, got %#v", aIssuer.Challenges)
		}

		bIssuer := unmarshalACMEIssuer(t, policyForSubject(t, tlsApp.Automation.Policies, "b.example.com"))
		if bIssuer.Challenges == nil || bIssuer.Challenges.BindHost != "127.0.0.2" {
			t.Fatalf("expected b.example.com bind_host %q, got %#v", "127.0.0.2", bIssuer.Challenges)
		}
		if bIssuer.Challenges.HTTP == nil || !bIssuer.Challenges.HTTP.Disabled {
			t.Fatalf("expected b.example.com http challenge disabled, got %#v", bIssuer.Challenges)
		}

		catchAllIssuer := unmarshalACMEIssuer(t, policyForSubject(t, tlsApp.Automation.Policies, ""))
		if catchAllIssuer.Challenges == nil || catchAllIssuer.Challenges.BindHost != "" {
			t.Fatalf("expected catch-all bind_host to be empty, got %#v", catchAllIssuer.Challenges)
		}
		if catchAllIssuer.Challenges.HTTP == nil || !catchAllIssuer.Challenges.HTTP.Disabled {
			t.Fatalf("expected catch-all http challenge disabled, got %#v", catchAllIssuer.Challenges)
		}
	})
}

type testCustomACMEIssuer struct {
	caddytls.ACMEIssuer
	Label string `json:"label,omitempty"`
}

func (testCustomACMEIssuer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.issuance.test_custom_acme",
		New: func() caddy.Module { return new(testCustomACMEIssuer) },
	}
}

func (*testCustomACMEIssuer) IssuerKey() string { return "test-custom-acme" }
func (*testCustomACMEIssuer) Issue(context.Context, *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	return nil, nil
}

func TestCloneIssuers(t *testing.T) {
	distributed := true
	smallest := false
	acmeIss := &caddytls.ACMEIssuer{
		CA:                   "https://acme.example.com/dir",
		TrustedRootsPEMFiles: []string{"root1.pem"},
		ExternalAccount:      &acme.EAB{KeyID: "kid", MACKey: "mac"},
		PreferredChains: &caddytls.ChainPreference{
			Smallest:       &smallest,
			RootCommonName: []string{"Root A"},
			AnyCommonName:  []string{"Inter B"},
		},
		NetworkProxyRaw: json.RawMessage(`{"from":"http://proxy.internal"}`),
		Challenges: &caddytls.ChallengesConfig{
			HTTP:        &caddytls.HTTPChallengeConfig{AlternatePort: 8080},
			TLSALPN:     &caddytls.TLSALPNChallengeConfig{AlternatePort: 8443},
			Distributed: &distributed,
			DNS: &caddytls.DNSChallengeConfig{
				ProviderRaw: json.RawMessage(`{"name":"dummy"}`),
				Resolvers:   []string{"1.1.1.1"},
			},
		},
	}
	zeroSSLIss := &caddytls.ZeroSSLIssuer{
		APIKey:     "secret",
		ListenHost: "127.0.0.1",
		CNAMEValidation: &caddytls.DNSChallengeConfig{
			ProviderRaw: json.RawMessage(`{"name":"dummy"}`),
			Resolvers:   []string{"8.8.8.8"},
		},
	}
	internalIss := &caddytls.InternalIssuer{CA: "local"}
	customIss := &testCustomACMEIssuer{
		ACMEIssuer: caddytls.ACMEIssuer{
			CA: "https://custom.example.com/dir",
			Challenges: &caddytls.ChallengesConfig{
				HTTP: &caddytls.HTTPChallengeConfig{Disabled: true},
			},
		},
		Label: "custom",
	}

	cloned, err := cloneIssuers([]certmagic.Issuer{acmeIss, zeroSSLIss, internalIss, customIss})
	if err != nil {
		t.Fatalf("cloning issuers: %v", err)
	}
	if len(cloned) != 4 {
		t.Fatalf("expected 4 cloned issuers, got %d", len(cloned))
	}

	// Mutate cloned ACMEIssuer and verify original is unaffected.
	clonedACME := cloned[0].(*caddytls.ACMEIssuer)
	clonedACME.Challenges.BindHost = "127.0.0.1"
	clonedACME.Challenges.HTTP.AlternatePort = 9080
	clonedACME.Challenges.TLSALPN.AlternatePort = 9443
	*clonedACME.Challenges.Distributed = false
	clonedACME.Challenges.DNS.Resolvers[0] = "9.9.9.9"
	clonedACME.Challenges.DNS.ProviderRaw[0] = ' '
	clonedACME.TrustedRootsPEMFiles[0] = "mutated.pem"
	clonedACME.ExternalAccount.KeyID = "other"
	*clonedACME.PreferredChains.Smallest = true
	clonedACME.PreferredChains.RootCommonName[0] = "Mutated Root"
	clonedACME.NetworkProxyRaw[0] = ' '

	if acmeIss.Challenges.BindHost != "" ||
		acmeIss.Challenges.HTTP.AlternatePort != 8080 ||
		acmeIss.Challenges.TLSALPN.AlternatePort != 8443 ||
		!*acmeIss.Challenges.Distributed ||
		acmeIss.Challenges.DNS.Resolvers[0] != "1.1.1.1" ||
		string(acmeIss.Challenges.DNS.ProviderRaw) != `{"name":"dummy"}` ||
		acmeIss.TrustedRootsPEMFiles[0] != "root1.pem" ||
		acmeIss.ExternalAccount.KeyID != "kid" ||
		*acmeIss.PreferredChains.Smallest ||
		acmeIss.PreferredChains.RootCommonName[0] != "Root A" ||
		string(acmeIss.NetworkProxyRaw) != `{"from":"http://proxy.internal"}` {
		t.Fatalf("original ACMEIssuer was mutated: %#v", acmeIss)
	}

	// Mutate cloned ZeroSSLIssuer and verify original is unaffected.
	clonedZeroSSL := cloned[1].(*caddytls.ZeroSSLIssuer)
	clonedZeroSSL.ListenHost = "10.0.0.1"
	clonedZeroSSL.CNAMEValidation.Resolvers[0] = "9.9.9.9"
	if zeroSSLIss.ListenHost != "127.0.0.1" || zeroSSLIss.CNAMEValidation.Resolvers[0] != "8.8.8.8" {
		t.Fatalf("original ZeroSSLIssuer was mutated: %#v", zeroSSLIss)
	}

	// Mutate cloned InternalIssuer and verify original is unaffected.
	clonedInternal := cloned[2].(*caddytls.InternalIssuer)
	clonedInternal.CA = "custom"
	if internalIss.CA != "local" {
		t.Fatalf("original InternalIssuer was mutated: %#v", internalIss)
	}

	// Mutate cloned custom acmeCapable issuer and verify original is unaffected.
	clonedCustom := cloned[3].(*testCustomACMEIssuer)
	clonedCustom.GetACMEIssuer().Challenges.BindHost = "127.0.0.1"
	clonedCustom.Label = "mutated"
	if customIss.Challenges.BindHost != "" || customIss.Label != "custom" {
		t.Fatalf("original custom issuer was mutated: %#v", customIss)
	}
}
