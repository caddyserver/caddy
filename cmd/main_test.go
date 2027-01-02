package caddycmd

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestParseEnvFileComments(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
	}{
		{"apostrophe", "don't # comment", "don't"},
		{"embedded quote", `12" # inches`, `12"`},
		{"escaped quote", `"a\"#b" # comment`, `a"#b`},
		{"multiline", "\"first\n# second\" # comment", "first\n# second"},
		{"single quotes", "'first\nsecond#'\t# comment", "first\nsecond#"},
		{"trailing whitespace", "\"first\nsecond\"  ", "first\nsecond"},
		{"even backslashes", `"path\\" # comment`, `path\\`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEnvFile(strings.NewReader("KEY=" + tc.value + "\nNEXT=ok"))
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"KEY": tc.want, "NEXT": "ok"}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestParseEnvFileSyntax(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"BOM and CRLF", "\ufeff# header\r\nKEY = value\r\n", "value"},
		{"export whitespace", "\texport  \t KEY\t=\t '  value  ' # note", "  value  "},
		{"empty", "KEY =  # empty", ""},
		{"equals", "KEY=a=b==", "a=b=="},
		{"duplicate", "KEY=first\nKEY=last", "last"},
		{"literal", "KEY=" + `"$VAR ${VAR} $(command) \n"`, `$VAR ${VAR} $(command) \n`},
		{"multiline spaces", "KEY = \"a  \r\n\r\n  b\" # note", "a  \n\n  b"},
		{"escaped single quote", `KEY='don\'t # "trim"'`, `don't # "trim"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEnvFile(strings.NewReader(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			if val, ok := got["KEY"]; !ok || val != tc.want || len(got) != 1 {
				t.Errorf("got %q, want KEY=%q", got, tc.want)
			}
		})
	}
}

func TestParseEnvFileErrors(t *testing.T) {
	for _, tc := range []struct {
		name, input, location string
	}{
		{"missing equals", "secret", "line 3"},
		{"empty key", " =secret", "line 3"},
		{"tab in key", "bad\tsecret=value", "line 3"},
		{"unterminated", "KEY='secret\nmore", "line 3"},
		{"trailing text", "KEY=\"abc\nxyz\" secret\nNEXT=ok", "line 4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEnvFile(strings.NewReader("A='one\ntwo'\n" + tc.input))
			if got != nil || err == nil || !strings.Contains(err.Error(), tc.location) || strings.Contains(err.Error(), "secret") {
				t.Errorf("got %q, %v; want a redacted error on %s and no assignments", got, err, tc.location)
			}
		})
	}
}

func FuzzParseEnvFile(f *testing.F) {
	for _, seed := range []string{"", "a#b", "a\n\nb", `a\"b`, " \t "} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 16000 || strings.Contains(value, "\r") {
			t.Skip()
		}
		// Keep backslashes literal by separating them from quotes.
		value = strings.ReplaceAll(value, `\`, `\x`)
		input := `KEY="` + strings.ReplaceAll(value, `"`, `\"`) + "\" # note\nNEXT=ok"
		got, err := parseEnvFile(strings.NewReader(input))
		if err != nil || got["KEY"] != value || got["NEXT"] != "ok" {
			t.Fatalf("got %q, %v for %q", got, err, input)
		}
	})
}

func TestParseEnvFileUnterminatedQuote(t *testing.T) {
	for _, input := range []string{"KEY=\"", "KEY='open\nNEXT=ok", "KEY=\"escaped\\\""} {
		if _, err := parseEnvFile(strings.NewReader(input)); err == nil {
			t.Errorf("expected error for %q", input)
		}
	}
}

func TestParseEnvFile(t *testing.T) {
	for i, tc := range []struct {
		input     string
		expect    map[string]string
		shouldErr bool
	}{
		{
			input: `KEY=value`,
			expect: map[string]string{
				"KEY": "value",
			},
		},
		{
			input: `
				KEY=value
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":       "value",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				KEY=value
				INVALID KEY=asdf
				OTHER_KEY=Some Value
			`,
			shouldErr: true,
		},
		{
			input: `
				KEY=value
				SIMPLE_QUOTED="quoted value"
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":           "value",
				"SIMPLE_QUOTED": "quoted value",
				"OTHER_KEY":     "Some Value",
			},
		},
		{
			input: `
				KEY=value
				NEWLINES="foo
	bar"
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":       "value",
				"NEWLINES":  "foo\n\tbar",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				KEY=value
				ESCAPED="\"escaped quotes\"
here"
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":       "value",
				"ESCAPED":   "\"escaped quotes\"\nhere",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				export KEY=value
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":       "value",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				=value
				OTHER_KEY=Some Value
			`,
			shouldErr: true,
		},
		{
			input: `
				EMPTY=
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"EMPTY":     "",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				EMPTY=""
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"EMPTY":     "",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				KEY=value
				#OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY": "value",
			},
		},
		{
			input: `
				KEY=value
				COMMENT=foo bar  # some comment here
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":       "value",
				"COMMENT":   "foo bar",
				"OTHER_KEY": "Some Value",
			},
		},
		{
			input: `
				KEY=value
				WHITESPACE=   foo 
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{"KEY": "value", "WHITESPACE": "foo", "OTHER_KEY": "Some Value"},
		},
		{
			input: `
				KEY=value
				WHITESPACE="   foo bar "
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":        "value",
				"WHITESPACE": "   foo bar ",
				"OTHER_KEY":  "Some Value",
			},
		},
		{
			input: `
				KEY=value
				HASH_IN_DOUBLE_QUOTES="abc#123"
				HASH_IN_SINGLE_QUOTES='x # y'
				QUOTED_THEN_COMMENT="quoted value" # trailing comment
				UNQUOTED_WITH_COMMENT=plain#comment
				OTHER_KEY=Some Value
			`,
			expect: map[string]string{
				"KEY":                   "value",
				"HASH_IN_DOUBLE_QUOTES": "abc#123",
				"HASH_IN_SINGLE_QUOTES": "x # y",
				"QUOTED_THEN_COMMENT":   "quoted value",
				"UNQUOTED_WITH_COMMENT": "plain",
				"OTHER_KEY":             "Some Value",
			},
		},
	} {
		actual, err := parseEnvFile(strings.NewReader(tc.input))
		if err != nil && !tc.shouldErr {
			t.Errorf("Test %d: Got error but shouldn't have: %v", i, err)
		}
		if err == nil && tc.shouldErr {
			t.Errorf("Test %d: Did not get error but should have", i)
		}
		if tc.shouldErr {
			continue
		}
		if !reflect.DeepEqual(tc.expect, actual) {
			t.Errorf("Test %d: Expected %v but got %v", i, tc.expect, actual)
		}
	}
}

func TestListenTCPForPingbackUsesIPv4Loopback(t *testing.T) {
	var calls []string
	expected := &stubListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}}

	actual, err := listenTCPForPingback(func(network, address string) (net.Listener, error) {
		calls = append(calls, network+" "+address)
		return expected, nil
	})
	if err != nil {
		t.Fatalf("listenTCPForPingback returned error: %v", err)
	}
	if actual != expected {
		t.Fatalf("expected listener %p, got %p", expected, actual)
	}

	expectCalls := []string{"tcp4 127.0.0.1:0"}
	if !reflect.DeepEqual(calls, expectCalls) {
		t.Fatalf("expected calls %v, got %v", expectCalls, calls)
	}
}

func TestListenTCPForPingbackFallsBackToIPv6Loopback(t *testing.T) {
	var calls []string
	expected := &stubListener{addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 1234}}

	actual, err := listenTCPForPingback(func(network, address string) (net.Listener, error) {
		calls = append(calls, network+" "+address)
		if len(calls) == 1 {
			return nil, errors.New("ipv4 unavailable")
		}
		return expected, nil
	})
	if err != nil {
		t.Fatalf("listenTCPForPingback returned error: %v", err)
	}
	if actual != expected {
		t.Fatalf("expected listener %p, got %p", expected, actual)
	}

	expectCalls := []string{"tcp4 127.0.0.1:0", "tcp6 [::1]:0"}
	if !reflect.DeepEqual(calls, expectCalls) {
		t.Fatalf("expected calls %v, got %v", expectCalls, calls)
	}
}

func TestListenTCPForPingbackReportsBothFailures(t *testing.T) {
	_, err := listenTCPForPingback(func(network, address string) (net.Listener, error) {
		return nil, errors.New(network + " failed")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "tcp4 failed") ||
		!strings.Contains(err.Error(), "tcp6 failed") {
		t.Fatalf("expected both listener errors, got: %v", err)
	}
}

type stubListener struct {
	addr net.Addr
}

func (sl *stubListener) Accept() (net.Conn, error) {
	return nil, net.ErrClosed
}

func (sl *stubListener) Close() error {
	return nil
}

func (sl *stubListener) Addr() net.Addr {
	return sl.addr
}

func Test_isCaddyfile(t *testing.T) {
	type args struct {
		configFile  string
		adapterName string
	}
	tests := []struct {
		name    string
		args    args
		want    bool
		wantErr bool
	}{
		{
			name: "bare Caddyfile without adapter",
			args: args{
				configFile:  "Caddyfile",
				adapterName: "",
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "local Caddyfile without adapter",
			args: args{
				configFile:  "./Caddyfile",
				adapterName: "",
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "local caddyfile with adapter",
			args: args{
				configFile:  "./Caddyfile",
				adapterName: "caddyfile",
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "ends with .caddyfile with adapter",
			args: args{
				configFile:  "./conf.caddyfile",
				adapterName: "caddyfile",
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "ends with .caddyfile without adapter",
			args: args{
				configFile:  "./conf.caddyfile",
				adapterName: "",
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "config is Caddyfile.yaml with adapter",
			args: args{
				configFile:  "./Caddyfile.yaml",
				adapterName: "yaml",
			},
			want:    false,
			wantErr: false,
		},
		{
			name: "json is not caddyfile but not error",
			args: args{
				configFile:  "./Caddyfile.json",
				adapterName: "",
			},
			want:    false,
			wantErr: false,
		},
		{
			name: "prefix of Caddyfile and ./ with any extension is Caddyfile",
			args: args{
				configFile:  "./Caddyfile.prd",
				adapterName: "",
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "prefix of Caddyfile without ./ with any extension is Caddyfile",
			args: args{
				configFile:  "Caddyfile.prd",
				adapterName: "",
			},
			want:    true,
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := isCaddyfile(tt.args.configFile, tt.args.adapterName)
			if (err != nil) != tt.wantErr {
				t.Errorf("isCaddyfile() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("isCaddyfile() = %v, want %v", got, tt.want)
			}
		})
	}
}

// watchTestApp reports its label each time a config containing it is started.
type watchTestApp struct {
	Label string `json:"label"`
}

var watchTestAppStarted = make(chan string, 10)

func init() {
	caddy.RegisterModule(watchTestApp{})
}

func (watchTestApp) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "watch_test",
		New: func() caddy.Module { return new(watchTestApp) },
	}
}

func (a *watchTestApp) Start() error {
	watchTestAppStarted <- a.Label
	return nil
}

func (*watchTestApp) Stop() error { return nil }

func TestWatchConfigFileKeepsWatchingAfterLoadError(t *testing.T) {
	t.Cleanup(func() { _ = caddy.Stop() })

	configFile := filepath.Join(t.TempDir(), "caddy.json")
	writeConfig := func(content string) {
		t.Helper()
		if err := os.WriteFile(configFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configWithLabel := func(label string) string {
		return `{"admin": {"disabled": true, "config": {"persist": false}}, "apps": {"watch_test": {"label": "` + label + `"}}}`
	}
	expectReload := func(label string) {
		t.Helper()
		select {
		case got := <-watchTestAppStarted:
			if got != label {
				t.Fatalf("expected config %q to be loaded, got %q", label, got)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("config %q was not loaded", label)
		}
	}

	writeConfig(configWithLabel("initial"))
	go watchConfigFile(configFile, "")
	time.Sleep(500 * time.Millisecond) // let the watcher read the initial config

	writeConfig(configWithLabel("first"))
	expectReload("first")

	// an invalid config must not end the watcher
	writeConfig(`{"admin": `)
	time.Sleep(1500 * time.Millisecond) // more than one polling interval
	writeConfig(configWithLabel("second"))
	expectReload("second")

	// neither must a missing file; editors may briefly remove it when saving
	if err := os.Remove(configFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	writeConfig(configWithLabel("third"))
	expectReload("third")
}

func TestParseEnvFileUnicodeSpace(t *testing.T) {
	got, err := parseEnvFile(strings.NewReader("A=1\n\u00a0\n\u00a0B=2\u00a0\nC=\"3\u00a0\"\u00a0\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "1", "B": "2", "C": "3\u00a0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected %q, got %q", want, got)
	}
}
