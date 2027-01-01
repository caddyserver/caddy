package httpcaddyfile

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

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
