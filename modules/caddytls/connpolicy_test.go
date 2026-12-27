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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func TestConnectionPolicyIDNSNIMatcherFastPath(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	targetTLSConfig := &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	policies := ConnectionPolicies{
		{
			matchers:  []ConnectionMatcher{MatchServerName{"つ.Localhost"}},
			TLSConfig: targetTLSConfig,
		},
	}

	const sniFastPathThreshold = 30
	for i := len(policies); i < sniFastPathThreshold; i++ {
		policies = append(policies, &ConnectionPolicy{
			matchers:  []ConnectionMatcher{MatchServerName{fmt.Sprintf("example-%d.localhost", i)}},
			TLSConfig: &tls.Config{},
		})
	}
	policies = append(policies, &ConnectionPolicy{
		matchers:  []ConnectionMatcher{MatchServerName{"xn--k9j.localhost"}},
		TLSConfig: &tls.Config{ClientAuth: tls.NoClientCert},
	})

	tlsConfig := policies.TLSConfig(ctx)
	got, err := tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "XN--K9J.LOCALHOST"})
	if err != nil {
		t.Fatalf("GetConfigForClient() error = %v", err)
	}
	if got != targetTLSConfig {
		t.Fatalf("expected Unicode IDN policy to match before later punycode policy")
	}
}

// sniPolicy returns an unprovisioned connection policy that matches the
// given server names, configured the same way as one decoded from JSON.
func sniPolicy(names ...string) *ConnectionPolicy {
	raw, err := json.Marshal(names)
	if err != nil {
		panic(err)
	}
	return &ConnectionPolicy{MatchersRaw: caddy.ModuleMap{"sni": raw}}
}

func TestConnectionPolicySNIFastPathKeepsFirstMatch(t *testing.T) {
	ctx, err := caddy.ProvisionContext(&caddy.Config{})
	if err != nil {
		t.Fatal(err)
	}

	// each case puts a policy ahead of the exact-SNI policy for
	// "site.localhost"; with more than 30 provisioned policies the SNI
	// fast-path index is used, and it must still select the same policy
	// a linear scan would
	for i, tc := range []struct {
		first     *ConnectionPolicy
		wantFirst bool
	}{
		{
			// catch-all drop ahead of the exact-SNI policy
			first: &ConnectionPolicy{
				MatchersRaw: caddy.ModuleMap{"remote_ip": json.RawMessage(`{"ranges":["0.0.0.0/0","::/0"]}`)},
				Drop:        true,
			},
			wantFirst: true,
		},
		{
			// wildcard-SNI policy ahead of the exact-SNI policy
			first:     sniPolicy("*.localhost"),
			wantFirst: true,
		},
		{
			// placeholder-SNI policy ahead of the exact-SNI policy
			first:     sniPolicy("{env.CADDY_TEST_UNSET}site.localhost"),
			wantFirst: true,
		},
		{
			// unrelated exact-SNI policy ahead of the exact-SNI policy
			first:     sniPolicy("other.localhost"),
			wantFirst: false,
		},
	} {
		policies := ConnectionPolicies{tc.first}
		for j := range 30 {
			policies = append(policies, sniPolicy(fmt.Sprintf("example-%d.localhost", j)))
		}
		site := sniPolicy("site.localhost")
		policies = append(policies, site, &ConnectionPolicy{})
		if err := policies.Provision(ctx); err != nil {
			t.Fatalf("Test %d: provisioning policies: %v", i, err)
		}
		if _, ok := site.matchers[0].(*MatchServerName); !ok {
			t.Fatalf("Test %d: expected provisioned SNI matcher to be *MatchServerName, got %T", i, site.matchers[0])
		}

		hello := &tls.ClientHelloInfo{
			ServerName: "site.localhost",
			Conn:       testConn{addr: testAddr("198.51.100.1:443")},
		}
		got, err := policies.TLSConfig(ctx).GetConfigForClient(hello)
		switch {
		case tc.first.Drop:
			if err == nil {
				t.Errorf("Test %d: expected the first policy to drop the connection, got a config", i)
			}
		case err != nil:
			t.Errorf("Test %d: unexpected error: %v", i, err)
		case tc.wantFirst && got != tc.first.TLSConfig:
			t.Errorf("Test %d: indexed lookup skipped the earlier matching policy", i)
		case !tc.wantFirst && got != site.TLSConfig:
			t.Errorf("Test %d: indexed lookup did not select the exact-SNI policy", i)
		}
	}
}

func BenchmarkConnectionPolicySNIFastPath(b *testing.B) {
	ctx, err := caddy.ProvisionContext(&caddy.Config{})
	if err != nil {
		b.Fatal(err)
	}

	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprintf("policies=%d", n), func(b *testing.B) {
			// one exact-SNI policy per site followed by a catch-all, which
			// is the shape the Caddyfile adapter produces for many sites
			policies := make(ConnectionPolicies, 0, n+1)
			for i := range n {
				policies = append(policies, sniPolicy(fmt.Sprintf("site-%d.localhost", i)))
			}
			policies = append(policies, &ConnectionPolicy{})
			if err := policies.Provision(ctx); err != nil {
				b.Fatal(err)
			}
			getConfigForClient := policies.TLSConfig(ctx).GetConfigForClient

			// the last site is the worst case for a linear scan
			hello := &tls.ClientHelloInfo{ServerName: fmt.Sprintf("site-%d.localhost", n-1)}
			want := policies[n-1].TLSConfig

			b.ReportAllocs()
			for b.Loop() {
				got, err := getConfigForClient(hello)
				if err != nil || got != want {
					b.Fatalf("selected wrong policy: %v", err)
				}
			}
		})
	}
}

func TestClientAuthenticationUnmarshalCaddyfileWithDirectiveName(t *testing.T) {
	const test_der_1 = `MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==`
	const test_cert_file_1 = "../../caddytest/caddy.ca.cer"
	type args struct {
		d *caddyfile.Dispenser
	}
	tests := []struct {
		name     string
		args     args
		expected ClientAuthentication
		wantErr  bool
	}{
		{
			name: "empty client_auth block does not error",
			args: args{
				d: caddyfile.NewTestDispenser(
					`client_auth {
					}`,
				),
			},
			wantErr: false,
		},
		{
			name:    "same-line argument returns an error",
			args:    args{d: caddyfile.NewTestDispenser(`client_auth require`)},
			wantErr: true,
		},
		{
			name: "same-line argument before a block returns an error",
			args: args{
				d: caddyfile.NewTestDispenser(
					`client_auth request {
						trust_pool system
					}`,
				),
			},
			wantErr: true,
		},
		{
			name: "providing both 'trust_pool' and 'trusted_ca_cert' returns an error",
			args: args{
				d: caddyfile.NewTestDispenser(
					`client_auth {
					trust_pool inline MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==
					trusted_ca_cert MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==
				}`),
			},
			wantErr: true,
		},
		{
			name: "trust_pool without a module argument returns an error",
			args: args{
				d: caddyfile.NewTestDispenser(
					`client_auth {
					trust_pool
				}`),
			},
			wantErr: true,
		},
		{
			name: "providing more than 1 mode produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(`
					client_auth {
						mode require request
					}
				`),
			},
			wantErr: true,
		},
		{
			name: "not providing 'mode' argument produces an error",
			args: args{d: caddyfile.NewTestDispenser(`
				client_auth {
					mode
				}
			`)},
			wantErr: true,
		},
		{
			name: "providing a single 'mode' argument sets the mode",
			args: args{
				d: caddyfile.NewTestDispenser(`
					client_auth {
						mode require
					}
				`),
			},
			expected: ClientAuthentication{
				Mode: "require",
			},
			wantErr: false,
		},
		{
			name: "not providing an argument to 'trusted_ca_cert' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(`
				client_auth {
					trusted_ca_cert
				}
				`),
			},
			wantErr: true,
		},
		{
			name: "not providing an argument to 'trusted_leaf_cert' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(`
				client_auth {
					trusted_leaf_cert
				}
				`),
			},
			wantErr: true,
		},
		{
			name: "not providing an argument to 'trusted_ca_cert_file' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(`
				client_auth {
					trusted_ca_cert_file
				}
				`),
			},
			wantErr: true,
		},
		{
			name: "not providing an argument to 'trusted_leaf_cert_file' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(`
				client_auth {
					trusted_leaf_cert_file
				}
				`),
			},
			wantErr: true,
		},
		{
			name: "using 'trusted_ca_cert' adapts successfully",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trusted_ca_cert %s
				}`, test_der_1)),
			},
			expected: ClientAuthentication{
				CARaw: json.RawMessage(fmt.Sprintf(`{"provider":"inline","trusted_ca_certs":["%s"]}`, test_der_1)),
			},
		},
		{
			name: "using 'inline' trust_pool loads the module successfully",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
					client_auth {
						trust_pool inline {
							trust_der	%s
						}
					}
				`, test_der_1)),
			},
			expected: ClientAuthentication{
				CARaw: json.RawMessage(fmt.Sprintf(`{"provider":"inline","trusted_ca_certs":["%s"]}`, test_der_1)),
			},
		},
		{
			name: "setting 'trusted_ca_cert' and 'trust_pool' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trusted_ca_cert %s
					trust_pool inline {
						trust_der	%s
					}
				}`, test_der_1, test_der_1)),
			},
			wantErr: true,
		},
		{
			name: "setting 'trust_pool' and 'trusted_ca_cert' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trust_pool inline {
						trust_der	%s
					}
					trusted_ca_cert %s
				}`, test_der_1, test_der_1)),
			},
			wantErr: true,
		},
		{
			name: "setting 'trust_pool' and 'trusted_ca_cert' produces an error",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trust_pool inline {
						trust_der	%s
					}
					trusted_ca_cert_file %s
				}`, test_der_1, test_cert_file_1)),
			},
			wantErr: true,
		},
		{
			name: "configuring 'trusted_ca_cert_file' without an argument is an error",
			args: args{
				d: caddyfile.NewTestDispenser(`
				client_auth {
					trusted_ca_cert_file
				}
				`),
			},
			wantErr: true,
		},
		{
			name: "configuring 'trusted_ca_cert_file' produces config with 'inline' provider",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trusted_ca_cert_file %s
				}`, test_cert_file_1),
				),
			},
			expected: ClientAuthentication{
				CARaw: json.RawMessage(fmt.Sprintf(`{"provider":"inline","trusted_ca_certs":["%s"]}`, test_der_1)),
			},
			wantErr: false,
		},
		{
			name: "configuring leaf certs does not conflict with 'trust_pool'",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trust_pool inline {
						trust_der	%s
					}
					trusted_leaf_cert %s
				}`, test_der_1, test_der_1)),
			},
			expected: ClientAuthentication{
				CARaw:            json.RawMessage(fmt.Sprintf(`{"provider":"inline","trusted_ca_certs":["%s"]}`, test_der_1)),
				TrustedLeafCerts: []string{test_der_1},
			},
		},
		{
			name: "providing trusted leaf certificate file loads the cert successfully",
			args: args{
				d: caddyfile.NewTestDispenser(fmt.Sprintf(`
				client_auth {
					trusted_leaf_cert_file %s
				}`, test_cert_file_1)),
			},
			expected: ClientAuthentication{
				TrustedLeafCerts: []string{test_der_1},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := &ClientAuthentication{}
			if err := ca.UnmarshalCaddyfile(tt.args.d); (err != nil) != tt.wantErr {
				t.Errorf("ClientAuthentication.UnmarshalCaddyfile() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && !reflect.DeepEqual(&tt.expected, ca) {
				t.Errorf("ClientAuthentication.UnmarshalCaddyfile() = %v, want %v", ca, tt.expected)
			}
		})
	}
}

func TestClientAuthenticationProvision(t *testing.T) {
	tests := []struct {
		name    string
		ca      ClientAuthentication
		wantErr bool
	}{
		{
			name: "specifying both 'CARaw' and 'TrustedCACerts' produces an error",
			ca: ClientAuthentication{
				CARaw:          json.RawMessage(`{"provider":"inline","trusted_ca_certs":["foo"]}`),
				TrustedCACerts: []string{"foo"},
			},
			wantErr: true,
		},
		{
			name: "specifying both 'CARaw' and 'TrustedCACertPEMFiles' produces an error",
			ca: ClientAuthentication{
				CARaw:                 json.RawMessage(`{"provider":"inline","trusted_ca_certs":["foo"]}`),
				TrustedCACertPEMFiles: []string{"foo"},
			},
			wantErr: true,
		},
		{
			name: "setting 'TrustedCACerts' provisions the cert pool",
			ca: ClientAuthentication{
				TrustedCACerts: []string{test_der_1},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.ca.provision(caddy.Context{})
			if (err != nil) != tt.wantErr {
				t.Errorf("ClientAuthentication.provision() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if tt.ca.ca.CertPool() == nil {
					t.Error("CertPool is nil, expected non-nil value")
				}
			}
		})
	}
}

func TestParseCaddyfileNestedMatcherSet(t *testing.T) {
	for i, tc := range []struct {
		input   string
		expect  string
		wantErr bool
	}{
		{
			input:  `match sni example.com`,
			expect: `{"sni":["example.com"]}`,
		},
		{
			input: `match {
				sni example.com
				sni example.net
			}`,
			expect: `{"sni":["example.com","example.net"]}`,
		},
		{
			input: `match {
				remote_ip 10.0.0.0/8
				sni example.com
				remote_ip !10.1.2.3
			}`,
			expect: `{"remote_ip":{"ranges":["10.0.0.0/8"],"not_ranges":["10.1.2.3"]},"sni":["example.com"]}`,
		},
		{
			input: `match {
				sni_regexp ^a
				sni_regexp ^b
			}`,
			wantErr: true,
		},
	} {
		d := caddyfile.NewTestDispenser(tc.input)
		d.Next() // consume "match"
		matcherSet, err := ParseCaddyfileNestedMatcherSet(d)
		if tc.wantErr {
			if err == nil {
				t.Errorf("Test %d: expected error but got none", i)
			}
			continue
		}
		if err != nil {
			t.Errorf("Test %d: unexpected error: %v", i, err)
			continue
		}

		actual, err := json.Marshal(matcherSet)
		if err != nil {
			t.Fatalf("Test %d: marshaling matcher set: %v", i, err)
		}
		if string(actual) != tc.expect {
			t.Errorf("Test %d: expected %s, got %s", i, tc.expect, actual)
		}
	}
}

func TestConnectionPolicyRejectsUnknownNames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy ConnectionPolicy
	}{
		{"unknown curve", ConnectionPolicy{Curves: []string{"X25519"}}},
		{"unknown protocol_min", ConnectionPolicy{ProtocolMin: "TLS1.3"}},
		{"unknown protocol_max", ConnectionPolicy{ProtocolMax: "tls13"}},
		{"protocol_min greater than protocol_max", ConnectionPolicy{ProtocolMin: "tls1.3", ProtocolMax: "tls1.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, err := caddy.ProvisionContext(&caddy.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if err := (ConnectionPolicies{&tc.policy}).Provision(ctx); err == nil {
				t.Fatal("expected an error, got nil")
			}
		})
	}
}

func TestConnectionPolicyProtocolDefaults(t *testing.T) {
	for _, tc := range []struct {
		name     string
		policy   ConnectionPolicy
		min, max uint16
	}{
		{"both empty", ConnectionPolicy{}, tls.VersionTLS12, tls.VersionTLS13},
		{"min only", ConnectionPolicy{ProtocolMin: "tls1.3"}, tls.VersionTLS13, tls.VersionTLS13},
		{"max only", ConnectionPolicy{ProtocolMax: "tls1.2"}, tls.VersionTLS12, tls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, err := caddy.ProvisionContext(&caddy.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if err := (ConnectionPolicies{&tc.policy}).Provision(ctx); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := tc.policy.TLSConfig; got.MinVersion != tc.min || got.MaxVersion != tc.max {
				t.Fatalf("got min=%x max=%x, want min=%x max=%x", got.MinVersion, got.MaxVersion, tc.min, tc.max)
			}
		})
	}
}

func TestConnectionPolicySupportedCurves(t *testing.T) {
	for _, tc := range []struct {
		name   string
		curves []string
		want   []tls.CurveID
	}{
		{
			name:   "post-quantum hybrid curves",
			curves: []string{"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"},
			want:   []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		},
		{
			name:   "classic and hybrid curves",
			curves: []string{"secp384r1mlkem1024", "x25519", "secp256r1"},
			want:   []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, err := caddy.ProvisionContext(&caddy.Config{})
			if err != nil {
				t.Fatal(err)
			}
			policy := ConnectionPolicy{Curves: tc.curves}
			if err := (ConnectionPolicies{&policy}).Provision(ctx); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(policy.TLSConfig.CurvePreferences, tc.want) {
				t.Fatalf("got CurvePreferences=%v, want %v", policy.TLSConfig.CurvePreferences, tc.want)
			}
		})
	}
}

type stubHandshakeContext struct {
	fn func(*tls.ClientHelloInfo) (context.Context, error)
}

func (s stubHandshakeContext) HandshakeContext(hello *tls.ClientHelloInfo) (context.Context, error) {
	return s.fn(hello)
}

func TestConnectionPolicyHandshakeContextConcurrentRace(t *testing.T) {
	ctx, err := caddy.ProvisionContext(&caddy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctx.App("tls"); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("boom-handshake-context")
	policy := &ConnectionPolicy{
		handshakeContext: stubHandshakeContext{
			fn: func(hello *tls.ClientHelloInfo) (context.Context, error) {
				if hello.ServerName == "fail.example" {
					return context.Background(), sentinel
				}
				return context.Background(), nil
			},
		},
	}
	if err := policy.buildStandardTLSConfig(ctx); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for range 50 {
				name := "fail.example"
				if i%2 == 0 {
					name = "ok.example"
				}
				c1, c2 := net.Pipe()
				_, err := policy.TLSConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: name, Conn: c1})
				_ = c1.Close()
				_ = c2.Close()
				if name == "fail.example" && (err == nil || !strings.Contains(err.Error(), sentinel.Error())) {
					t.Errorf("expected error containing %q, got %v", sentinel, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestClientAuthRequireWarning(t *testing.T) {
	const warning = "accepts any client certificate"
	for name, tc := range map[string]struct {
		clientAuth ClientAuthentication
		want       bool
	}{
		"trust pool only": {ClientAuthentication{Mode: "require", CARaw: json.RawMessage(`{"provider": "system"}`)}, true},
		"verifier": {ClientAuthentication{
			Mode: "require", CARaw: json.RawMessage(`{"provider": "system"}`),
			VerifiersRaw: []json.RawMessage{json.RawMessage(`{"verifier": "leaf"}`)},
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, err := caddy.ProvisionContext(new(caddy.Config))
			if err != nil {
				t.Fatal(err)
			}
			_, original, logs := caddy.BufferedLog()
			defer caddy.UnbufferDefaultLogger(original)
			policies := ConnectionPolicies{{ClientAuthentication: &tc.clientAuth}}
			if err := policies.Provision(ctx); err != nil {
				t.Fatal(err)
			}
			got := false
			core, observed := observer.New(zapcore.WarnLevel)
			logs.FlushTo(zap.New(core))
			for _, entry := range observed.All() {
				got = got || strings.Contains(entry.Message, warning)
			}
			if got != tc.want {
				t.Errorf("warning logged: %t, want %t", got, tc.want)
			}
		})
	}
}

func TestConnectionPolicySNIPlaceholders(t *testing.T) {
	const name = "sni.example.com"
	t.Setenv("CADDY_TEST_SNI", name)
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	tlsApp, err := json.Marshal(map[string]any{
		"disable_storage_clean": true,
		"certificates": map[string]any{
			"load_pem": []map[string]string{{
				"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
				"key":         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		policy     ConnectionPolicy
		serverName string
		wantErr    bool
	}{
		{name: "default", policy: ConnectionPolicy{DefaultSNI: "{env.CADDY_TEST_SNI}"}},
		{name: "fallback", policy: ConnectionPolicy{FallbackSNI: "{env.CADDY_TEST_SNI}"}, serverName: "other.example.net"},
		{name: "literal", policy: ConnectionPolicy{FallbackSNI: name}, serverName: "other.example.net"},
		{name: "none", serverName: "other.example.net", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// run the config, so that stopping it removes the
			// certificate from the cache, which tests share
			if err := caddy.Run(&caddy.Config{
				Admin:   &caddy.AdminConfig{Disabled: true},
				AppsRaw: caddy.ModuleMap{"tls": tlsApp},
			}); err != nil {
				t.Fatal(err)
			}
			defer caddy.Stop()
			if err := (ConnectionPolicies{&tc.policy}).Provision(caddy.ActiveContext()); err != nil {
				t.Fatal(err)
			}

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			go func() {
				defer serverConn.Close()
				_ = tls.Server(serverConn, tc.policy.TLSConfig).Handshake()
			}()
			client := tls.Client(clientConn, &tls.Config{ServerName: tc.serverName, InsecureSkipVerify: true})
			err = client.Handshake()
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error but got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := client.ConnectionState().PeerCertificates[0].DNSNames; !reflect.DeepEqual(got, []string{name}) {
				t.Errorf("unexpected certificate for %v", got)
			}
		})
	}
}
