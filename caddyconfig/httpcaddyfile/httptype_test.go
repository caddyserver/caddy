package httpcaddyfile

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestWindowsRootTrailingBackslash(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	input := "http://localhost {\nroot * C:\\site\\\nrespond ok\n}\n"
	rootJSON, err := json.Marshal(`C:\site\`)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{input, strings.ReplaceAll(input, "\n", "\r\n")} {
		before, _, err := adapter.Adapt([]byte(in), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(before), `"root":`+string(rootJSON)) {
			t.Fatalf("Windows root not preserved in adapted config: %s", before)
		}
		after, _, err := adapter.Adapt(caddyfile.Format([]byte(in)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatalf("formatting changed adapted JSON:\nbefore: %s\nafter: %s", before, after)
		}
	}
}

func TestMatcherSyntax(t *testing.T) {
	for i, tc := range []struct {
		input          string
		expectError    bool
		expectContains string
	}{
		{
			input: `http://localhost
			@debug {
				query showdebug=1
			}
			`,
			expectError: false,
		},
		{
			input: `http://localhost
			@debug {
				query bad format
			}
			`,
			expectError: true,
		},
		{
			input: `http://localhost
			@debug {
				not {
					path /somepath*
				}
			}
			`,
			expectError: false,
		},
		{
			input: `http://localhost
			@debug {
				not path /somepath*
			}
			`,
			expectError: false,
		},
		{
			input: `http://localhost
			@debug not path /somepath*
			`,
			expectError: false,
		},
		{
			input: `http://localhost {
				@test {
					path /test
				}
				@test {
					path /other
				}
				respond @test "hello"
			}
			`,
			expectError:    true,
			expectContains: "is defined more than once",
		},
		{
			input: `(snippet) {
				@{args[0]} {
					path /{args[0]}
				}
				respond @{args[0]} "hello"
			}
			http://localhost {
				import snippet foo
				import snippet bar
			}
			`,
			expectError: false,
		},
		{
			input: `@matcher {
				path /matcher-not-allowed/outside-of-site-block/*
			}
			http://localhost
			`,
			expectError: true,
		},
	} {

		adapter := caddyfile.Adapter{
			ServerType: ServerType{},
		}

		_, _, err := adapter.Adapt([]byte(tc.input), nil)

		if err != nil != tc.expectError {
			t.Errorf("Test %d error expectation failed Expected: %v, got %s", i, tc.expectError, err)
			continue
		}

		if err != nil && tc.expectContains != "" {
			if !strings.Contains(err.Error(), tc.expectContains) {
				t.Errorf("Test %d error message mismatch: expected to contain %q, got %q",
					i, tc.expectContains, err.Error())
			}
		}
	}
}

func TestSpecificity(t *testing.T) {
	for i, tc := range []struct {
		input  string
		expect int
	}{
		{"", 0},
		{"*", 0},
		{"*.*", 1},
		{"{placeholder}", 0},
		{"/{placeholder}", 1},
		{"foo", 3},
		{"example.com", 11},
		{"a.example.com", 13},
		{"*.example.com", 12},
		{"/foo", 4},
		{"/foo*", 4},
		{"{placeholder}.example.com", 12},
		{"{placeholder.example.com", 24},
		{"}.", 2},
		{"}{", 2},
		{"{}", 0},
		{"{{{}}", 1},
	} {
		actual := specificity(tc.input)
		if actual != tc.expect {
			t.Errorf("Test %d (%s): Expected %d but got %d", i, tc.input, tc.expect, actual)
		}
	}
}

func TestGlobalOptions(t *testing.T) {
	for i, tc := range []struct {
		input       string
		expectError bool
	}{
		{
			input: `
				{
					email test@example.com
				}
				:80
			`,
			expectError: false,
		},
		{
			input: `
				{
					admin off
				}
				:80
			`,
			expectError: false,
		},
		{
			input: `
				{
					admin 127.0.0.1:2020
				}
				:80
			`,
			expectError: false,
		},
		{
			input: `
				{
					admin {
						disabled false
					}
				}
				:80
			`,
			expectError: true,
		},
		{
			input: `
				{
					admin {
						enforce_origin
						origins 192.168.1.1:2020 127.0.0.1:2020
					}
				}
				:80
			`,
			expectError: false,
		},
		{
			input: `
				{
					admin 127.0.0.1:2020 {
						enforce_origin
						origins 192.168.1.1:2020 127.0.0.1:2020
					}
				}
				:80
			`,
			expectError: false,
		},
		{
			input: `
				{
					admin 192.168.1.1:2020 127.0.0.1:2020 {
						enforce_origin
						origins 192.168.1.1:2020 127.0.0.1:2020
					}
				}
				:80
			`,
			expectError: true,
		},
		{
			input: `
				{
					admin off {
						enforce_origin
						origins 192.168.1.1:2020 127.0.0.1:2020
					}
				}
				:80
			`,
			expectError: true,
		},
	} {

		adapter := caddyfile.Adapter{
			ServerType: ServerType{},
		}

		_, _, err := adapter.Adapt([]byte(tc.input), nil)

		if err != nil != tc.expectError {
			t.Errorf("Test %d error expectation failed Expected: %v, got %s", i, tc.expectError, err)
			continue
		}
	}
}

func TestDefaultSNIWithoutHTTPS(t *testing.T) {
	caddyfileStr := `{
		default_sni my-sni.com
	}
	example.com {
	}`

	adapter := caddyfile.Adapter{
		ServerType: ServerType{},
	}

	result, _, err := adapter.Adapt([]byte(caddyfileStr), nil)
	if err != nil {
		t.Fatalf("Failed to adapt Caddyfile: %v", err)
	}

	var config struct {
		Apps struct {
			HTTP struct {
				Servers map[string]*caddyhttp.Server `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}

	if err := json.Unmarshal(result, &config); err != nil {
		t.Fatalf("Failed to unmarshal JSON config: %v", err)
	}

	server, ok := config.Apps.HTTP.Servers["srv0"]
	if !ok {
		t.Fatalf("Expected server 'srv0' to be created")
	}

	if len(server.TLSConnPolicies) == 0 {
		t.Fatalf("Expected TLS connection policies to be generated, got none")
	}

	found := false
	for _, policy := range server.TLSConnPolicies {
		if policy.DefaultSNI == "my-sni.com" {
			found = true
			break
		}
	}

	if !found {
		t.Errorf("Expected default_sni 'my-sni.com' in TLS connection policies, but it was missing. Generated JSON: %s", string(result))
	}
}

func TestTLSConnectionPoliciesAreIsolatedAcrossListeners(t *testing.T) {
	caddyfileStr := `(mtls) {
		tls {
			client_auth {
				mode require_and_verify
				trust_pool file /tmp/root.crt
			}
		}
	}

	abc.domain.com, abc.domain.com:2000 {
		import mtls
		respond "first"
	}

	domain.domain.com {
		import mtls
		respond "second"
	}

	ghi.domain.com, ghi.domain.com:2000 {
		import mtls
		respond "third"
	}`

	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	result, _, err := adapter.Adapt([]byte(caddyfileStr), nil)
	if err != nil {
		t.Fatalf("Failed to adapt Caddyfile: %v", err)
	}

	var config struct {
		Apps struct {
			HTTP struct {
				Servers map[string]*caddyhttp.Server `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(result, &config); err != nil {
		t.Fatalf("Failed to unmarshal JSON config: %v", err)
	}

	for listener, expectedNames := range map[string][]string{
		":2000": {"abc.domain.com", "ghi.domain.com"},
		":443":  {"abc.domain.com", "domain.domain.com", "ghi.domain.com"},
	} {
		var server *caddyhttp.Server
		for _, candidate := range config.Apps.HTTP.Servers {
			if slices.Contains(candidate.Listen, listener) {
				server = candidate
				break
			}
		}
		if server == nil {
			t.Fatalf("Expected a server listening on %s", listener)
		}

		var names []string
		for _, policy := range server.TLSConnPolicies {
			if policy.ClientAuthentication == nil {
				continue
			}
			if policy.ClientAuthentication.Mode != "require_and_verify" {
				t.Fatalf("Expected %s client authentication on %s, got %s", "require_and_verify", listener, policy.ClientAuthentication.Mode)
			}
			var policyNames []string
			if err := json.Unmarshal(policy.MatchersRaw["sni"], &policyNames); err != nil {
				t.Fatalf("Failed to unmarshal SNI matcher for %s: %v", listener, err)
			}
			names = append(names, policyNames...)
		}

		slices.Sort(names)
		if !slices.Equal(names, expectedNames) {
			t.Errorf("Expected client authentication for %v on %s, got %v", expectedNames, listener, names)
		}
	}
}

func TestWildcardClientAuthenticationInheritance(t *testing.T) {
	for _, tc := range []struct {
		name            string
		exactTLS        string
		wantFirstSNI    string
		wantClientAuth  bool
		wantPolicyCount int
	}{
		{
			name:            "implicit TLS inherits wildcard client authentication",
			wantFirstSNI:    "*.example.com",
			wantClientAuth:  true,
			wantPolicyCount: 2,
		},
		{
			name:            "TLS without connection settings inherits wildcard client authentication",
			exactTLS:        "tls internal",
			wantFirstSNI:    "*.example.com",
			wantClientAuth:  true,
			wantPolicyCount: 2,
		},
		{
			name:            "mode off clears wildcard client authentication",
			exactTLS:        "tls {\n\t\t\t\t\t\tclient_auth {\n\t\t\t\t\t\t\tmode off\n\t\t\t\t\t\t}\n\t\t\t\t\t}",
			wantFirstSNI:    "test.example.com",
			wantPolicyCount: 3,
		},
		{
			name:            "explicit connection settings keep their own policy",
			exactTLS:        "tls {\n\t\t\t\t\t\tprotocols tls1.2 tls1.3\n\t\t\t\t\t}",
			wantFirstSNI:    "test.example.com",
			wantPolicyCount: 3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(`
				*.example.com {
					tls {
						client_auth {
							mode require
						}
					}
				}
				test.example.com {
					%s
				}
			`, tc.exactTLS)

			adapter := caddyfile.Adapter{ServerType: ServerType{}}
			result, _, err := adapter.Adapt([]byte(input), nil)
			if err != nil {
				t.Fatal(err)
			}

			var config struct {
				Apps struct {
					HTTP struct {
						Servers map[string]*caddyhttp.Server `json:"servers"`
					} `json:"http"`
				} `json:"apps"`
			}
			if err := json.Unmarshal(result, &config); err != nil {
				t.Fatal(err)
			}

			server := config.Apps.HTTP.Servers["srv0"]
			if server == nil {
				t.Fatal("server srv0 was not created")
			}
			if len(server.TLSConnPolicies) != tc.wantPolicyCount {
				t.Fatalf("got %d TLS connection policies, want %d\n%s", len(server.TLSConnPolicies), tc.wantPolicyCount, result)
			}
			firstPolicy := server.TLSConnPolicies[0]
			var names []string
			if err := json.Unmarshal(firstPolicy.MatchersRaw["sni"], &names); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(names, []string{tc.wantFirstSNI}) {
				t.Fatalf("first policy SNI = %v, want %q\n%s", names, tc.wantFirstSNI, result)
			}
			if got := firstPolicy.ClientAuthentication != nil; got != tc.wantClientAuth {
				t.Fatalf("client authentication = %t, want %t\n%s", got, tc.wantClientAuth, result)
			}
		})
	}
}

func TestClientAuthOffValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		wantErr string
	}{
		{
			name:    "naked tls",
			input:   "example.com {\n\ttls\n}",
			wantErr: "wrong argument count",
		},
		{
			name:    "off with authentication options",
			input:   "example.com {\n\ttls {\n\t\tclient_auth {\n\t\t\tmode off\n\t\t\ttrusted_leaf_cert AA==\n\t\t}\n\t}\n}",
			wantErr: "client_auth mode off cannot be combined with other client authentication options",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := caddyfile.Adapter{ServerType: ServerType{}}
			if _, _, err := adapter.Adapt([]byte(tc.input), nil); err == nil {
				t.Fatal("expected adaptation to fail")
			} else if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestClientAuthConsolidation(t *testing.T) {
	const requestAuth = `client_auth {
				mode request
			}`
	const verifyAuth = `client_auth {
				mode require_and_verify
				trust_pool file /tmp/root.crt
			}`

	tlsBlock := func(auth string) string {
		if auth == "" {
			return ""
		}
		return fmt.Sprintf("tls {\n\t\t\t%s\n\t\t}", auth)
	}

	for _, tc := range []struct {
		name       string
		firstAuth  string
		secondAuth string
		wantErr    bool
	}{
		{"conflicting, laxer policy first", requestAuth, verifyAuth, true},
		{"conflicting, stricter policy first", verifyAuth, requestAuth, true},
		{"only first sets client auth", verifyAuth, "", false},
		{"only second sets client auth", "", verifyAuth, false},
		{"identical client auth", verifyAuth, verifyAuth, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caddyfileStr := fmt.Sprintf(`example.com {
		%s
		handle /public/* {
			respond "public"
		}
	}

	example.com:443 {
		%s
		handle /admin* {
			respond "admin"
		}
	}`, tlsBlock(tc.firstAuth), tlsBlock(tc.secondAuth))

			adapter := caddyfile.Adapter{ServerType: ServerType{}}
			result, _, err := adapter.Adapt([]byte(caddyfileStr), nil)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected conflicting client auth to be rejected, got: %s", result)
				}
				if !strings.Contains(err.Error(), "conflicting client auth configuration") {
					t.Fatalf("expected conflicting client auth error, got: %v", err)
				}
			} else if err != nil {
				t.Fatalf("expected adapt to succeed, got: %v", err)
			}
		})
	}
}

func TestWarnIfAdminAddress(t *testing.T) {
	for i, tc := range []struct {
		input    string
		expected int
	}{
		{"http://localhost:2019", 1},
		{"{\n admin localhost:2020\n}\n:2020", 1},
		{"{\n admin :2020\n}\n:2020 {\n bind 127.0.0.1\n}", 1},
		{"{\n persist_config off\n}\n:2019", 1},
		{"http://localhost:2020", 0},
		{"{\n admin off\n}\n:2019", 0},
		{"{\n admin 127.0.0.1:2020\n}\n:2020 {\n bind 127.0.0.2\n}", 0},
		{"{\n admin unix//run/admin.sock\n}\n:2019", 0},
		{"{\n admin {env.ADMIN}\n}\n:2019", 0},
	} {
		adapter := caddyfile.Adapter{ServerType: ServerType{}}
		_, warnings, err := adapter.Adapt([]byte(tc.input), nil)
		if err != nil {
			t.Fatalf("Test %d: %v", i, err)
		}
		actual := 0
		for _, w := range warnings {
			if strings.Contains(w.Message, "admin endpoint") {
				actual++
			}
		}
		if actual != tc.expected {
			t.Errorf("Test %d: expected %d warnings, got %d: %v", i, tc.expected, actual, warnings)
		}
	}
}

// BenchmarkAdaptManySites adapts sites with the patterns that scale worst:
// a snippet imported by each one, own certificates, own or shared TLS
// options, and a wildcard site with many matchers and handle blocks.
func BenchmarkAdaptManySites(b *testing.B) {
	for _, n := range []int{100, 1000} {
		var sb strings.Builder
		sb.WriteString("(common) {\n vars site {args[0]}\n redir /old /new\n respond ok\n}\n")
		for i := range n {
			tls := []string{"tls %d.crt %d.key", "tls user%d@example.com", "tls {\n protocols tls1.3\n }"}[i*3/n]
			fmt.Fprintf(&sb, "site%d.example.com {\n %s\n import common %d\n}\n", i, strings.ReplaceAll(tls, "%d", strconv.Itoa(i)), i)
		}
		sb.WriteString("*.example.net {\n tls internal\n")
		for i := range n {
			fmt.Fprintf(&sb, " @%d host %d.example.net\n handle @%d {\n respond ok\n }\n", i, i, i)
		}
		sb.WriteString("}\n")

		b.Run(strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := (caddyfile.Adapter{ServerType: ServerType{}}).Adapt([]byte(sb.String()), nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestAmbiguousSites(t *testing.T) {
	for i, tc := range []struct {
		input   string
		wantErr string
	}{
		{input: "a.com {\n}\nb.com, c.com {\n}"},
		{input: "a.com, a.com {\n}"}, // in the same block
		{input: "a.com {\n}\nhttp://a.com {\n}"},
		{input: "a.com {\n\tbind 127.0.0.1\n}\na.com {\n\tbind 127.0.0.2\n}"},
		{input: "a.com, b.com {\n}\nc.com, b.com {\n}", wantErr: "ambiguous site definition: b.com"},
	} {
		_, _, err := caddyfile.Adapter{ServerType: ServerType{}}.Adapt([]byte(tc.input), nil)
		if got := fmt.Sprint(err); err != nil && got != tc.wantErr || err == nil && tc.wantErr != "" {
			t.Errorf("Test %d: got error %q, want %q", i, got, tc.wantErr)
		}
	}
}

func TestShorthandDefaults(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{`{host} {query.user}`, `{http.request.host} {http.request.uri.query.user}`},
		{`{path:-/index.html}`, `{http.request.uri.path:-/index.html}`},
		{`{header.X-User:-{cookie.user:-{query.user:-anonymous}}}`, `{http.request.header.X-User:-{http.request.cookie.user:-{http.request.uri.query.user:-anonymous}}}`},
		{`{vars.name:-{re.route.1:-{host}}}`, `{http.vars.name:-{http.regexp.route.1:-{http.request.host}}}`},
		{`{path:-a:b}`, `{http.request.uri.path:-a:b}`},
		{`{"message":"literal:-value"}`, `{"message":"literal:-value"}`},
		{`{http.request.header.X-User:-header.X-User}`, `{http.request.header.X-User:-header.X-User}`},
		{`{prefixheader.X-User:-{query.user}}`, `{prefixheader.X-User:-{http.request.uri.query.user}}`},
		{`{query.user.suffix:-{vars.name}}`, `{query.user.suffix:-{http.vars.name}}`},
		{`{hostsuffix:-host}`, `{hostsuffix:-host}`},
		{`{missing:-header.X-User query.user host}`, `{missing:-header.X-User query.user host}`},
		{`{missing:-\{host\}}`, `{missing:-\{host\}}`},
		{`\{host}`, `\{host}`},
		{`\{query.user}`, `\{query.user}`},
		{`\\{host}`, `\\{host}`},
		{`{\{host}, \{http.request.host}}`, `{\{host}, \{http.request.host}}`},
		{`\{"message":"{host}","user":"{query.user}"\}`, `\{"message":"{http.request.host}","user":"{http.request.uri.query.user}"\}`},
		{`{missing:-\\{host}}`, `{missing:-\\{http.request.host}}`},
		{`{"message":"{host}","fallback":"{query.user:-anonymous}"}`, `{"message":"{http.request.host}","fallback":"{http.request.uri.query.user:-anonymous}"}`},
	} {
		segment := caddyfile.Segment{{Text: tc.input}}
		NewShorthandReplacer().ApplyToSegment(&segment)
		if got := segment[0].Text; got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.input, got, tc.want)
		}
	}
}

func TestEscapedShorthandOutput(t *testing.T) {
	segment := caddyfile.Segment{{Text: `\{host}`}}
	NewShorthandReplacer().ApplyToSegment(&segment)
	repl := caddy.NewReplacer()
	repl.Set("http.request.host", "example.com")
	if got := repl.ReplaceAll(segment[0].Text, ""); got != "{host}" {
		t.Fatalf("escaped shorthand output = %q; want literal {host}", got)
	}
}
