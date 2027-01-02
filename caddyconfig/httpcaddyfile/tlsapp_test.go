package httpcaddyfile

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/certmagic"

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

func TestConsolidateAutomationPoliciesOrder(t *testing.T) {
	for i, tc := range []struct {
		policies map[string][]string // subjects by key type, in alphabetical order
		want     int                 // number of policies
	}{
		{map[string][]string{"a": {"*.example.com", "other.com", "third.com"}, "b": {"foo.example.com", "e.com"}}, 2},
		{map[string][]string{"a": {"foo.example.com", "e.com"}, "b": {"*.example.com", "other.com", "third.com"}}, 2},
		// each policy has a subject that must come before the other policy
		{map[string][]string{"a": {"foo.example.com", "*.other.com"}, "b": {"*.example.com", "bar.other.com"}}, 3},
		{map[string][]string{"a": {"a.a.com", "*.b.com"}, "b": {"*.a.com", "c.c.com"}, "c": {"*.c.com", "b.b.com"}}, 4},
	} {
		var aps []*caddytls.AutomationPolicy
		for _, keyType := range slices.Sorted(maps.Keys(tc.policies)) {
			aps = append(aps, &caddytls.AutomationPolicy{SubjectsRaw: tc.policies[keyType], KeyType: keyType})
		}
		aps = consolidateAutomationPolicies(aps)
		if len(aps) != tc.want {
			t.Errorf("Test %d: got %d policies, want %d", i, len(aps), tc.want)
		}
		for keyType, subjects := range tc.policies {
			for _, subj := range subjects {
				first := slices.IndexFunc(aps, func(ap *caddytls.AutomationPolicy) bool {
					return slices.ContainsFunc(ap.SubjectsRaw, func(s string) bool { return certmagic.MatchWildcard(subj, s) })
				})
				if first < 0 || aps[first].KeyType != keyType {
					t.Errorf("Test %d: %s does not use its own policy", i, subj)
				}
			}
		}
	}
}

func TestConsolidateAutomationPoliciesKeepsShadowed(t *testing.T) {
	// the first policy has the same settings as the catch-all, but
	// without it, the wildcard would be used for foo.example.com
	aps := consolidateAutomationPolicies([]*caddytls.AutomationPolicy{
		{SubjectsRaw: []string{"foo.example.com", "other.com"}, KeyType: "a"},
		{SubjectsRaw: []string{"*.example.com"}, KeyType: "b"},
		{KeyType: "a"},
	})
	if len(aps) != 3 || !slices.Contains(aps[0].SubjectsRaw, "foo.example.com") {
		t.Errorf("expected the policy for foo.example.com first, got %d policies, the first one for %v", len(aps), aps[0].SubjectsRaw)
	}
}

func TestLocalNameWithCatchAll(t *testing.T) {
	for i, tc := range []struct {
		block, want string
	}{
		{block: "respond ok", want: `[{"subjects":["localhost"],"issuers":[{"module":"internal"}]}]`},
		{block: "tls {\n key_type p384\n}", want: `[{"subjects":["localhost"],"issuers":[{"module":"internal"}],"key_type":"p384"}]`},
		{block: "tls {\n ca https://ca.internal/directory\n}", want: `[{"subjects":["localhost"],"issuers":[{"ca":"https://ca.internal/directory","module":"acme"}]}]`},
	} {
		input := "localhost, :443 {\n" + tc.block + "\n}\n"
		result, _, err := caddyfile.Adapter{ServerType: ServerType{}}.Adapt([]byte(input), nil)
		if err != nil {
			t.Errorf("Test %d: adapting Caddyfile: %v", i, err)
			continue
		}
		if !strings.Contains(string(result), `"policies":`+tc.want) {
			t.Errorf("Test %d: expected the policies %s, got %s", i, tc.want, result)
		}
	}
}

func TestUnknownNamesWithCatchAll(t *testing.T) {
	const onDemand = " {\n\ttls {\n\t\ton_demand\n\t}\n}\n"
	for i, tc := range []struct {
		input, wantErr string
	}{
		{input: "example.com, https://" + onDemand, wantErr: "on_demand in this site block would only apply to example.com, not to the catch-all address https://;"},
		{input: ":8443, a.com:8443, b.com:8443" + onDemand, wantErr: "only apply to a.com, b.com, not to the catch-all address :8443;"},
		{input: "a.com, https:// {\n\ttls {\n\t\tget_certificate tailscale\n\t}\n}", wantErr: "get_certificate in this site block would only apply to a.com"},
		{input: "https://" + onDemand + "example.com" + onDemand},
		{input: "a.com, b.com" + onDemand},
		{input: "a.com, :8443" + onDemand}, // two servers
		{input: "http://, a.com" + onDemand},
		{input: "http://a.com, https://" + onDemand},
		{input: "a.com, https:// {\n\ttls me@example.com\n}"},
	} {
		_, _, err := caddyfile.Adapter{ServerType: ServerType{}}.Adapt([]byte(tc.input), nil)
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && !strings.Contains(fmt.Sprint(err), tc.wantErr) {
			t.Errorf("Test %d: got error %v, want %q", i, err, tc.wantErr)
		}
	}
}
