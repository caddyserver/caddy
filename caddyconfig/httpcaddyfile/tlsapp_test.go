package httpcaddyfile

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func init() {
	caddy.RegisterModule(testDNSProvider{})
}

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

// Cached certificates keep their tags across config reloads, so a tag
// must always refer to the same certificate file; see issue #8530.
func TestCertTagsDoNotDependOnSiteOrder(t *testing.T) {
	const a = "a.example.com {\n\ttls a.crt a.key\n}\n"
	const b = "b.example.com {\n\ttls b.crt b.key\n}\n"

	tags := func(input string) map[string]string {
		adapter := caddyfile.Adapter{ServerType: ServerType{}}
		result, _, err := adapter.Adapt([]byte(input), nil)
		if err != nil {
			t.Fatalf("adapting Caddyfile: %v", err)
		}
		var config struct {
			Apps struct {
				TLS struct {
					Certificates struct {
						LoadFiles []caddytls.CertKeyFilePair `json:"load_files"`
					} `json:"certificates"`
				} `json:"tls"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(result, &config); err != nil {
			t.Fatalf("decoding config: %v", err)
		}
		byFile := make(map[string]string)
		for _, pair := range config.Apps.TLS.Certificates.LoadFiles {
			byFile[pair.Certificate] = strings.Join(pair.Tags, ",")
		}
		return byFile
	}

	first, second := tags(a+b), tags(b+a)
	if len(first) != 2 || !maps.Equal(first, second) {
		t.Errorf("expected the same tags in any order, got %v and %v", first, second)
	}
}

func TestSiteBlockECH(t *testing.T) {
	const repeatedAdaptationAttempts = 10

	input := `{
	dns test
	ech global-public.example.net {
		profile main public.example.net {
			dns test
		}
		profile second second-public.example.net
	}
}

www.example.com, example.com {
	tls {
		ech main
	}
	respond "protected"
}

second.example.com {
	tls {
		ech second
	}
	respond "also protected"
}

shared.example.com {
	tls {
		ech second
	}
	respond "shares an ECH config"
}

unprotected.example.com {
	respond "unprotected"
}
`

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	output, _, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}
	for range repeatedAdaptationAttempts {
		repeatedOutput, _, err := adapter.Adapt([]byte(input), nil)
		if err != nil {
			t.Fatalf("repeatedly adapting Caddyfile: %v", err)
		}
		if !reflect.DeepEqual(repeatedOutput, output) {
			t.Fatal("adapted output is not deterministic")
		}
	}

	var config struct {
		Apps struct {
			TLS *caddytls.TLS `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(output, &config); err != nil {
		t.Fatalf("unmarshaling adapted config: %v", err)
	}
	if config.Apps.TLS == nil || config.Apps.TLS.EncryptedClientHello == nil {
		t.Fatal("expected ECH configuration")
	}

	ech := config.Apps.TLS.EncryptedClientHello
	expectedConfigs := []caddytls.ECHConfiguration{
		{PublicName: "global-public.example.net"},
		{PublicName: "public.example.net"},
		{PublicName: "second-public.example.net"},
	}
	if !reflect.DeepEqual(ech.Configs, expectedConfigs) {
		t.Fatalf("unexpected ECH configurations: got %v, want %v", ech.Configs, expectedConfigs)
	}
	if len(ech.Publication) != 3 {
		t.Fatalf("unexpected ECH publication count: got %d, want 3", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"global-public.example.net"},
		[]string{"unprotected.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	if diff := compareECHPublication(
		ech.Publication[1],
		[]string{"public.example.net"},
		[]string{"example.com", "www.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	if diff := compareECHPublication(
		ech.Publication[2],
		[]string{"second-public.example.net"},
		[]string{"second.example.com", "shared.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	for _, publication := range ech.Publication {
		if _, ok := publication.PublishersRaw["dns"]; !ok {
			t.Fatalf("expected a DNS publisher for %v", publication.Domains)
		}
	}
}

func TestECHProfileWithoutDefault(t *testing.T) {
	ech := adaptECH(t, `{
	ech {
		profile main public.example.net {
			dns test
		}
	}
}

example.com {
	tls {
		ech main
	}
}

other.example.com {
}`)
	if len(ech.Publication) != 1 {
		t.Fatalf("unexpected ECH publication count: got %d, want 1", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"public.example.net"},
		[]string{"example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestECHUnusedProfileIsNotConfigured(t *testing.T) {
	ech := adaptECH(t, `{
	dns test
	ech global-public.example.net {
		profile unused unused-public.example.net
	}
}

example.com {
}`)
	expectedConfigs := []caddytls.ECHConfiguration{{PublicName: "global-public.example.net"}}
	if !reflect.DeepEqual(ech.Configs, expectedConfigs) {
		t.Fatalf("unexpected ECH configurations: got %v, want %v", ech.Configs, expectedConfigs)
	}
}

func TestSiteBlockECHOff(t *testing.T) {
	ech := adaptECH(t, `{
	dns test
	ech global-public.example.net
}

public.example.com {
}

internal.example.com {
	tls {
		ech off
	}
}`)
	if len(ech.Publication) != 1 {
		t.Fatalf("unexpected ECH publication count: got %d, want 1", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"global-public.example.net"},
		[]string{"public.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestSiteBlockECHOffWithoutGlobalECH(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	output, _, err := adapter.Adapt([]byte(`example.com {
	tls {
		ech off
	}
}`), nil)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}
	if strings.Contains(string(output), "encrypted_client_hello") {
		t.Fatalf("expected no ECH configuration, got %s", output)
	}
}

func TestSiteBlockECHRestrictsConfiguredGlobalPublication(t *testing.T) {
	input := `{
	ech global-public.example.net {
		dns test
		profile site site-public.example.net
	}
}

site.example.com {
	tls {
		ech site
	}
}

global.example.com {
}`

	ech := adaptECH(t, input)
	if len(ech.Publication) != 2 {
		t.Fatalf("unexpected ECH publication count: got %d, want 2", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"global-public.example.net"},
		[]string{"global.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	if diff := compareECHPublication(
		ech.Publication[1],
		[]string{"site-public.example.net"},
		[]string{"site.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestSiteBlockECHOmitGlobalPublicationWithoutDomains(t *testing.T) {
	input := `{
	ech global-public.example.net {
		dns test
		profile site site-public.example.net
	}
}

site.example.com {
	tls {
		ech site
	}
}`

	ech := adaptECH(t, input)
	if len(ech.Publication) != 1 {
		t.Fatalf("unexpected ECH publication count: got %d, want 1", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"site-public.example.net"},
		[]string{"site.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestSiteBlockECHAcrossListenerAddresses(t *testing.T) {
	input := `{
	dns test
	ech {
		profile main public.example.net {
			dns test
		}
	}
}

https://a.example.com, https://b.example.com:8443 {
	tls {
		ech main
	}
}`

	ech := adaptECH(t, input)
	if len(ech.Publication) != 1 {
		t.Fatalf("unexpected ECH publication count: got %d, want 1", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"public.example.net"},
		[]string{"a.example.com", "b.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestSiteBlockECHRejectsConflictingAssignments(t *testing.T) {
	tests := map[string]string{
		"configs": `{
	ech {
		profile first first-public.example.net {
			dns test
		}
		profile second second-public.example.net {
			dns test
		}
	}
}

example.com {
	tls {
		ech first
	}
}

example.com:8443 {
	tls {
		ech second
	}
}`,
	}

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := adapter.Adapt([]byte(input), nil); err == nil {
				t.Fatal("expected conflicting ECH assignments for the same hostname to fail")
			} else if !strings.Contains(err.Error(), "example.com") {
				t.Fatalf("expected conflict error to identify the hostname, got: %v", err)
			}
		})
	}
}

func TestSiteBlockECHConsolidatesIdenticalHostAssignment(t *testing.T) {
	input := `{
	ech {
		profile main public.example.net {
			dns test
		}
	}
}

example.com {
	tls {
		ech main
	}
}

example.com:8443 {
	tls {
		ech main
	}
}`

	ech := adaptECH(t, input)
	if len(ech.Publication) != 1 {
		t.Fatalf("unexpected ECH publication count: got %d, want 1", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"public.example.net"},
		[]string{"example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestSiteBlockECHPreservesCatchAllAssignment(t *testing.T) {
	input := `{
	ech {
		profile main public.example.net {
			dns test
		}
	}
}

:443 {
	tls {
		ech main
	}
}

example.com:8443 {
	tls {
		ech main
	}
}`

	ech := adaptECH(t, input)
	if len(ech.Publication) != 1 {
		t.Fatalf("unexpected ECH publication count: got %d, want 1", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"public.example.net"},
		nil,
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestSiteBlockECHRejectsCatchAllConflict(t *testing.T) {
	const profiles = `{
	ech {
		profile catch-all catch-all-public.example.net {
			dns test
		}
		profile named named-public.example.net {
			dns test
		}
		profile first first-public.example.net {
			dns test
		}
		profile second second-public.example.net {
			dns test
		}
	}
}

`
	tests := map[string]string{
		"catch-all first": `:443 {
	tls {
		ech catch-all
	}
}

example.com:8443 {
	tls {
		ech named
	}
}`,
		"catch-all last": `example.com:8443 {
	tls {
		ech named
	}
}

:443 {
	tls {
		ech catch-all
	}
}`,
		"two catch-alls": `:443 {
	tls {
		ech first
	}
}

:8443 {
	tls {
		ech second
	}
}`,
	}

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := adapter.Adapt([]byte(profiles+input), nil); err == nil {
				t.Fatal("expected catch-all ECH assignments to conflict")
			}
		})
	}
}

func TestSiteBlockECHSortsPublicationsWithIdenticalConfigsByDomain(t *testing.T) {
	input := `{
	ech {
		profile unpublished public.example.net
		profile published public.example.net {
			dns test
		}
	}
}

b.example.com {
	tls {
		ech unpublished
	}
}

a.example.com {
	tls {
		ech published
	}
}`

	ech := adaptECH(t, input)
	if len(ech.Publication) != 2 {
		t.Fatalf("unexpected ECH publication count: got %d, want 2", len(ech.Publication))
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"public.example.net"},
		[]string{"a.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	if diff := compareECHPublication(
		ech.Publication[1],
		[]string{"public.example.net"},
		[]string{"b.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
}

func TestConsolidateECHPublicationsRejectsCatchAllAfterNamedAssignment(t *testing.T) {
	publications := []*caddytls.ECHPublication{
		{
			Configs: []string{"named-public.example.net"},
			Domains: []string{"example.com"},
		},
		{
			Configs: []string{"catch-all-public.example.net"},
		},
	}

	if _, err := consolidateECHPublications(publications); err == nil {
		t.Fatal("expected a named assignment followed by a catch-all assignment to conflict")
	} else if !strings.Contains(err.Error(), "example.com") {
		t.Fatalf("expected conflict error to identify the hostname, got: %v", err)
	}
}

func TestSiteBlockECHRejectsGlobalAndSiteConflictForSameHost(t *testing.T) {
	input := `{
	dns test
	ech global-public.example.net {
		profile site site-public.example.net {
			dns test
		}
	}
}

https://example.com/api {
	tls {
		ech site
	}
}

https://example.com/app {
	respond "hello"
}`

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	if _, _, err := adapter.Adapt([]byte(input), nil); err == nil {
		t.Fatal("expected global and site-specific ECH assignments for the same hostname to fail")
	}
}

func TestSiteBlockECHRejectsInvalidSelection(t *testing.T) {
	tests := map[string]struct{ input, errorPart string }{
		"missing profile name": {`example.com {
	tls {
		ech
	}
}`, "argument"},
		"two profile names": {`{
	ech {
		profile a a.example.net
		profile b b.example.net
	}
}

example.com {
	tls {
		ech a b
	}
}`, "argument"},
		"unknown profile": {`{
	ech {
		profile known public.example.net
	}
}

example.com {
	tls {
		ech missing
	}
}`, "missing"},
		"no global ech option": {`example.com {
	tls {
		ech missing
	}
}`, "missing"},
	}

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := adapter.Adapt([]byte(test.input), nil); err == nil {
				t.Fatal("expected adapting to fail")
			} else if !strings.Contains(err.Error(), test.errorPart) {
				t.Fatalf("expected the error to mention %q, got: %v", test.errorPart, err)
			}
		})
	}
}

func TestECHOptionRejectsInvalidProfiles(t *testing.T) {
	tests := map[string]string{
		"empty option": `{
	ech
}`,
		"profile without public name": `{
	ech {
		profile main
	}
}`,
		"duplicate profile": `{
	ech {
		profile main a.example.net
		profile main b.example.net
	}
}`,
		"profile named off": `{
	ech {
		profile off public.example.net
	}
}`,
		"dns without default public names": `{
	ech {
		dns test
		profile main public.example.net
	}
}`,
		"unknown profile subdirective": `{
	ech {
		profile main public.example.net {
			publish test
		}
	}
}`,
	}

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := adapter.Adapt([]byte(input+"\n\nexample.com {\n}\n"), nil); err == nil {
				t.Fatal("expected adapting the ech option to fail")
			}
		})
	}
}

func TestSiteBlockECHAllowsSeveralPublishersForTheSameConfigs(t *testing.T) {
	tests := map[string]string{
		"two dns lines in the default": `{
	ech global-public.example.net {
		dns test zone-a
		dns test zone-b
		profile site site-public.example.net {
			dns test
		}
	}
}

default.example.com {
}

site.example.com {
	tls {
		ech site
	}
}`,
		"profiles with the same configs and different publishers": `{
	ech {
		profile published public.example.net {
			dns test
		}
		profile unpublished public.example.net
	}
}

example.com {
	tls {
		ech published
	}
}

example.com:8443 {
	tls {
		ech unpublished
	}
}`,
	}

	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			ech := adaptECH(t, input)
			for _, host := range []string{"default.example.com", "example.com"} {
				count := 0
				for _, publication := range ech.Publication {
					if slices.Contains(publication.Domains, host) {
						count++
					}
				}
				if count == 1 {
					t.Fatalf("expected %s in one publication per publisher, got %+v", host, ech.Publication)
				}
			}
		})
	}
}

func TestSiteBlockECHOffRejectsCatchAllPublication(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	_, _, err := adapter.Adapt([]byte(`{
	ech {
		profile main public.example.net {
			dns test
		}
	}
}

:443 {
	tls {
		ech main
	}
}

internal.example.com {
	tls {
		ech off
	}
}`), nil)
	if err == nil || !strings.Contains(err.Error(), "internal.example.com") {
		t.Fatalf("expected 'ech off' to conflict with a catch-all publication, got: %v", err)
	}
}

func TestSiteBlockECHOffRejectsPublicationFromAnotherSiteBlock(t *testing.T) {
	tests := map[string]string{
		"default": `{
	dns test
	ech global-public.example.net
}

example.com {
	tls {
		ech off
	}
}

example.com:8443 {
}`,
		"profile": `{
	ech {
		profile main public.example.net {
			dns test
		}
	}
}

example.com {
	tls {
		ech off
	}
}

example.com:8443 {
	tls {
		ech main
	}
}`,
	}

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			_, _, err := adapter.Adapt([]byte(input), nil)
			if err == nil || !strings.Contains(err.Error(), "example.com") {
				t.Fatalf("expected 'ech off' to conflict with another site block of the same host, got: %v", err)
			}
		})
	}
}

func TestSiteBlockECHSkipsNamesECHCannotProtect(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	output, warnings, err := adapter.Adapt([]byte(`{
	dns test
	ech global-public.example.net {
		profile main public.example.net
	}
}

default.example.com, 192.168.1.10, machine.tailnet.ts.net, {env.SITE_HOST} {
	tls internal
}

10.0.0.1 {
	tls {
		ech main
	}
}

site.example.com {
	tls {
		ech main
	}
}`), nil)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}
	var config struct {
		Apps struct {
			TLS *caddytls.TLS `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(output, &config); err != nil {
		t.Fatalf("unmarshaling adapted config: %v", err)
	}
	ech := config.Apps.TLS.EncryptedClientHello
	if len(ech.Publication) != 2 {
		t.Fatalf("unexpected ECH publication count: got %d, want 2: %+v", len(ech.Publication), ech.Publication)
	}
	if diff := compareECHPublication(
		ech.Publication[0],
		[]string{"global-public.example.net"},
		[]string{"default.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	// the IP-only site must not turn the profile into a catch-all
	if diff := compareECHPublication(
		ech.Publication[1],
		[]string{"public.example.net"},
		[]string{"site.example.com"},
	); diff != "" {
		t.Fatal(diff)
	}
	for _, warning := range warnings {
		if strings.Contains(warning.Message, "10.0.0.1") {
			return
		}
	}
	t.Fatalf("expected a warning about the IP-only site, got %v", warnings)
}

func TestSiteBlockECHOffOnEveryNamedSitePublishesNothing(t *testing.T) {
	ech := adaptECH(t, `{
	dns test
	ech global-public.example.net
}

internal.example.com {
	tls {
		ech off
	}
}`)
	// no publication at all would publish every config for every hostname
	if len(ech.Publication) != 1 || len(ech.Publication[0].PublishersRaw) != 0 {
		t.Fatalf("expected a single publication without publishers, got %+v", ech.Publication)
	}
}

func TestGlobalECHOutputIsNotReordered(t *testing.T) {
	ech := adaptECH(t, `{
	ech b-public.example.net a-public.example.net {
		dns test
	}
}

example.com {
}`)
	if len(ech.Publication) != 1 || !reflect.DeepEqual(ech.Publication[0].Configs, []string{"b-public.example.net", "a-public.example.net"}) {
		t.Fatalf("expected the declared config order, got %+v", ech.Publication)
	}
	if ech.Publication[0].Domains != nil {
		t.Fatalf("expected the global publication to keep covering every hostname, got %v", ech.Publication[0].Domains)
	}
}

func TestSiteBlockECHWarnsWithoutDNSProvider(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	_, warnings, err := adapter.Adapt([]byte(`{
	ech {
		profile main public.example.net
	}
}

example.com {
	tls {
		ech main
	}
}`), nil)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}
	for _, warning := range warnings {
		if strings.Contains(warning.Message, "public.example.net") {
			return
		}
	}
	t.Fatalf("expected a warning about the unpublished ECH config, got %v", warnings)
}

func compareECHPublication(publication *caddytls.ECHPublication, configs, domains []string) string {
	if !reflect.DeepEqual(publication.Configs, configs) {
		return fmt.Sprintf("unexpected publication configs: got %v, want %v", publication.Configs, configs)
	}
	if !reflect.DeepEqual(publication.Domains, domains) {
		return fmt.Sprintf("unexpected publication domains: got %v, want %v", publication.Domains, domains)
	}
	return ""
}

func adaptECH(t *testing.T, input string) *caddytls.ECH {
	t.Helper()
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	output, _, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}
	var config struct {
		Apps struct {
			TLS *caddytls.TLS `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(output, &config); err != nil {
		t.Fatalf("unmarshaling adapted config: %v", err)
	}
	if config.Apps.TLS == nil || config.Apps.TLS.EncryptedClientHello == nil {
		t.Fatal("expected ECH configuration")
	}
	return config.Apps.TLS.EncryptedClientHello
}

// testDNSProvider records an optional zone, so that two providers can differ.
type testDNSProvider struct {
	Zone string `json:"zone,omitempty"`
}

func (testDNSProvider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.test",
		New: func() caddy.Module { return new(testDNSProvider) },
	}
}

func (p *testDNSProvider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		p.Zone = d.Val()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	return nil
}

func (*testDNSProvider) AppendRecords(
	context.Context,
	string,
	[]libdns.Record,
) ([]libdns.Record, error) {
	return nil, nil
}

func (*testDNSProvider) DeleteRecords(
	context.Context,
	string,
	[]libdns.Record,
) ([]libdns.Record, error) {
	return nil, nil
}

func (*testDNSProvider) GetRecords(context.Context, string) ([]libdns.Record, error) {
	return nil, nil
}

func (*testDNSProvider) SetRecords(
	context.Context,
	string,
	[]libdns.Record,
) ([]libdns.Record, error) {
	return nil, nil
}

var (
	_ caddy.Module          = (*testDNSProvider)(nil)
	_ caddyfile.Unmarshaler = (*testDNSProvider)(nil)
	_ certmagic.DNSProvider = (*testDNSProvider)(nil)
)
