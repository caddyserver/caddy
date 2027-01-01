package httpcaddyfile

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestTLSCertFileWatch(t *testing.T) {
	caddyfileStr := `example.com {
		tls /tmp/cert.pem /tmp/key.pem {
			watch
		}
		respond "hi"
	}`

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	result, _, err := adapter.Adapt([]byte(caddyfileStr), nil)
	require.NoError(t, err, "adapting Caddyfile")

	var config struct {
		Apps struct {
			TLS struct {
				Certificates struct {
					LoadFiles []caddytls.CertKeyFilePair `json:"load_files"`
				} `json:"certificates"`
			} `json:"tls"`
		} `json:"apps"`
	}
	err = json.Unmarshal(result, &config)
	require.NoError(t, err, "unmarshaling JSON config")

	require.Len(t, config.Apps.TLS.Certificates.LoadFiles, 1)
	pair := config.Apps.TLS.Certificates.LoadFiles[0]
	assert.Equal(t, "/tmp/cert.pem", pair.Certificate)
	assert.Equal(t, "/tmp/key.pem", pair.Key)
	assert.True(t, pair.Watch, "expected watch to be set on the certificate file pair")
}

func TestTLSWatchRequiresCertFiles(t *testing.T) {
	caddyfileStr := `example.com {
		tls internal {
			watch
		}
		respond "hi"
	}`

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	_, _, err := adapter.Adapt([]byte(caddyfileStr), nil)
	assert.Error(t, err, "expected error adapting Caddyfile with watch but no certificate files")
}
