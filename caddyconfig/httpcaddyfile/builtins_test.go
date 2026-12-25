package httpcaddyfile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/logging"
)

func TestLogDirectiveSyntax(t *testing.T) {
	for i, tc := range []struct {
		input       string
		output      string
		expectError bool
	}{
		{
			input: `:8080 {
				log
			}
			`,
			output:      `{"apps":{"http":{"servers":{"srv0":{"listen":[":8080"],"logs":{}}}}}}`,
			expectError: false,
		},
		{
			input: `:8080 {
				log {
					core mock
					output file foo.log
				}
			}
			`,
			output:      `{"logging":{"logs":{"default":{"exclude":["http.log.access.log0"]},"log0":{"writer":{"filename":"foo.log","output":"file"},"core":{"module":"mock"},"include":["http.log.access.log0"]}}},"apps":{"http":{"servers":{"srv0":{"listen":[":8080"],"logs":{"default_logger_name":"log0"}}}}}}`,
			expectError: false,
		},
		{
			input: `:8080 {
				log {
					format filter {
						wrap console
						fields {
							request>remote_ip ip_mask {
								ipv4 24
								ipv6 32
							}
						}
					}
				}
			}
			`,
			output:      `{"logging":{"logs":{"default":{"exclude":["http.log.access.log0"]},"log0":{"encoder":{"fields":{"request\u003eremote_ip":{"filter":"ip_mask","ipv4_cidr":24,"ipv6_cidr":32}},"format":"filter","wrap":{"format":"console"}},"include":["http.log.access.log0"]}}},"apps":{"http":{"servers":{"srv0":{"listen":[":8080"],"logs":{"default_logger_name":"log0"}}}}}}`,
			expectError: false,
		},
		{
			input: `:8080 {
				log name-override {
					core mock
					output file foo.log
				}
			}
			`,
			output:      `{"logging":{"logs":{"default":{"exclude":["http.log.access.name-override"]},"name-override":{"writer":{"filename":"foo.log","output":"file"},"core":{"module":"mock"},"include":["http.log.access.name-override"]}}},"apps":{"http":{"servers":{"srv0":{"listen":[":8080"],"logs":{"default_logger_name":"name-override"}}}}}}`,
			expectError: false,
		},
		{
			input: `:8080 {
				log {
					otlp
				}
			}
			`,
			output:      `{"logging":{"logs":{"default":{"exclude":["http.log.access.log0"]},"log0":{"core":{"module":"otlp"},"include":["http.log.access.log0"]}}},"apps":{"http":{"servers":{"srv0":{"listen":[":8080"],"logs":{"default_logger_name":"log0"}}}}}}`,
			expectError: false,
		},
		{
			input: `:8080 {
				log {
					otlp
					core mock
				}
			}
			`,
			expectError: true,
		},
		{
			input: `:8080 {
				log {
					otlp foo
				}
			}
			`,
			expectError: true,
		},
		{
			input: `:8080 {
				log {
					sampling {
						interval 2s
						first 3
						thereafter 4
					}
				}
			}
			`,
			output:      `{"logging":{"logs":{"default":{"exclude":["http.log.access.log0"]},"log0":{"sampling":{"interval":2000000000,"first":3,"thereafter":4},"include":["http.log.access.log0"]}}},"apps":{"http":{"servers":{"srv0":{"listen":[":8080"],"logs":{"default_logger_name":"log0"}}}}}}`,
			expectError: false,
		},
		{
			input: `:8080 {
				log {
					output stdout
					output file foo.log
				}
			}
			`,
			expectError: true,
		},
		{
			input: `:8080 {
				log {
					format json
					format console
				}
			}
			`,
			expectError: true,
		},
		{
			input: `:8080 {
				log {
					level INFO
					level DEBUG
				}
			}
			`,
			expectError: true,
		},
		{
			input: `:8080 {
				log {
					sampling {
						interval 1s
						interval 2s
					}
				}
			}
			`,
			expectError: true,
		},
	} {

		adapter := caddyfile.Adapter{
			ServerType: ServerType{},
		}

		out, _, err := adapter.Adapt([]byte(tc.input), nil)

		if err != nil != tc.expectError {
			t.Errorf("Test %d error expectation failed Expected: %v, got %s", i, tc.expectError, err)
			continue
		}

		if string(out) != tc.output {
			t.Errorf("Test %d error output mismatch Expected: %s, got %s", i, tc.output, out)
		}
	}
}

func TestRedirDirectiveSyntax(t *testing.T) {
	for i, tc := range []struct {
		input       string
		expectError bool
	}{
		{
			input: `:8080 {
				redir :8081
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir * :8081
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /api/* :8081 300
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir :8081 300
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /api/* :8081 399
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir :8081 399
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /old.html /new.html
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /old.html /new.html temporary
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir https://example.com{uri} permanent
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /old.html /new.html permanent
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /old.html /new.html html
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /old.html /new.html permanent extra
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir /old.html /new.html 301 permanent
			}`,
			expectError: true,
		},
		{
			// this is now allowed so a Location header
			// can be written and consumed by JS
			// in the case of XHR requests
			input: `:8080 {
				redir * :8081 401
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir * :8081 402
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir * :8081 {http.reverse_proxy.status_code}
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /old.html /new.html htlm
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir * :8081 200
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir * :8081 temp
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir * :8081 perm
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir * :8081 php
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir /subdir/index.html
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir /
			}`,
			expectError: false,
		},
		{
			input: `:8080 {
				redir
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir *
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				@m path /foo
				redir @m
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir @undefined
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir /old {
					to /new
				}
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir /old {
				}
			}`,
			expectError: true,
		},
		{
			input: `:8080 {
				redir /old {
					# comment
				}
			}`,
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

func TestRedirSingleArgOutput(t *testing.T) {
	for _, tc := range []struct {
		name           string
		input          string
		wantMatchPath  string
		wantLocation   string
		wantStatusCode int
		wantErrSubstr  string
	}{
		{
			name: "single slash path omits matcher",
			input: `:8080 {
				redir /subdir/index.html
			}`,
			wantLocation:   "/subdir/index.html",
			wantStatusCode: 302,
		},
		{
			name: "single root slash omits matcher",
			input: `:8080 {
				redir /
			}`,
			wantLocation:   "/",
			wantStatusCode: 302,
		},
		{
			name: "single slash path with placeholder omits matcher",
			input: `:8080 {
				redir /prefix{uri}
			}`,
			wantLocation:   "/prefix{http.request.uri}",
			wantStatusCode: 302,
		},
		{
			name: "single non-slash target omits matcher",
			input: `:8080 {
				redir https://example.com
			}`,
			wantLocation:   "https://example.com",
			wantStatusCode: 302,
		},
		{
			name: "two args with slash keeps path matcher",
			input: `:8080 {
				redir /old.html /new.html
			}`,
			wantMatchPath:  "/old.html",
			wantLocation:   "/new.html",
			wantStatusCode: 302,
		},
		{
			name: "three args with slash keeps path matcher and status",
			input: `:8080 {
				redir /old.html /new.html permanent
			}`,
			wantMatchPath:  "/old.html",
			wantLocation:   "/new.html",
			wantStatusCode: 301,
		},
		{
			name: "two args non-slash keeps target and status",
			input: `:8080 {
				redir https://example.com{uri} permanent
			}`,
			wantLocation:   "https://example.com{http.request.uri}",
			wantStatusCode: 301,
		},
		{
			name: "wildcard matcher with slash target and status",
			input: `:8080 {
				redir * /subdir/index.html permanent
			}`,
			wantLocation:   "/subdir/index.html",
			wantStatusCode: 301,
		},
		{
			name: "lone undefined named matcher reports unrecognized matcher",
			input: `:8080 {
				redir @missing
			}`,
			wantErrSubstr: "unrecognized matcher name: @missing",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := caddyfile.Adapter{ServerType: ServerType{}}
			out, _, err := adapter.Adapt([]byte(tc.input), nil)
			if tc.wantErrSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErrSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			var cfg struct {
				Apps struct {
					HTTP struct {
						Servers map[string]struct {
							Routes []struct {
								Match []struct {
									Path []string `json:"path"`
								} `json:"match"`
								Handle []struct {
									Handler    string              `json:"handler"`
									Headers    map[string][]string `json:"headers"`
									StatusCode int                 `json:"status_code"`
								} `json:"handle"`
							} `json:"routes"`
						} `json:"servers"`
					} `json:"http"`
				} `json:"apps"`
			}
			if err := json.Unmarshal(out, &cfg); err != nil {
				t.Fatalf("unmarshal adapted config: %v", err)
			}
			routes := cfg.Apps.HTTP.Servers["srv0"].Routes
			if len(routes) != 1 || len(routes[0].Handle) != 1 {
				t.Fatalf("unexpected routes: %s", out)
			}
			route := routes[0]
			if tc.wantMatchPath == "" {
				if len(route.Match) != 0 {
					t.Fatalf("expected no matchers, got %+v (%s)", route.Match, out)
				}
			} else {
				if len(route.Match) != 1 || len(route.Match[0].Path) != 1 || route.Match[0].Path[0] != tc.wantMatchPath {
					t.Fatalf("expected path matcher %q, got %+v (%s)", tc.wantMatchPath, route.Match, out)
				}
			}
			h := route.Handle[0]
			if h.Handler != "static_response" || h.StatusCode != tc.wantStatusCode {
				t.Fatalf("unexpected handler: %+v (%s)", h, out)
			}
			if got := h.Headers["Location"]; len(got) != 1 || got[0] != tc.wantLocation {
				t.Fatalf("expected Location %q, got %v (%s)", tc.wantLocation, got, out)
			}
		})
	}
}

func TestRedirSingleArgInHandleErrors(t *testing.T) {
	input := `:8080 {
		handle_errors {
			@404 expression {err.status_code} == 404
			handle @404 {
				redir /subdir/index.html
			}
		}
	}`
	adapter := caddyfile.Adapter{ServerType: ServerType{}}
	out, _, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(string(out), `"Location":["/subdir/index.html"]`) || !strings.Contains(string(out), `"status_code":302`) {
		t.Fatalf("unexpected adapted output: %s", out)
	}
}

func TestImportErrorLine(t *testing.T) {
	for i, tc := range []struct {
		input     string
		errorFunc func(err error) bool
	}{
		{
			input: `(t1) {
					abort {args[:]}
				}
				:8080 {
					import t1
					import t1 true
				}`,
			errorFunc: func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "Caddyfile:6 (import t1)")
			},
		},
		{
			input: `(t1) {
					abort {args[:]}
				}
				:8080 {
					import t1 true
				}`,
			errorFunc: func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "Caddyfile:5 (import t1)")
			},
		},
		{
			input: `
				import testdata/import_variadic_snippet.txt
				:8080 {
					import t1 true
				}`,
			errorFunc: func(err error) bool {
				return err == nil
			},
		},
		{
			input: `
				import testdata/import_variadic_with_import.txt
				:8080 {
					import t1 true
					import t2 true
				}`,
			errorFunc: func(err error) bool {
				return err == nil
			},
		},
	} {
		adapter := caddyfile.Adapter{
			ServerType: ServerType{},
		}

		_, _, err := adapter.Adapt([]byte(tc.input), nil)

		if !tc.errorFunc(err) {
			t.Errorf("Test %d error expectation failed, got %s", i, err)
			continue
		}
	}
}

func TestNestedImport(t *testing.T) {
	for i, tc := range []struct {
		input     string
		errorFunc func(err error) bool
	}{
		{
			input: `(t1) {
						respond {args[0]} {args[1]}
					}
					
					(t2) {
						import t1 {args[0]} 202
					}
					
					:8080 {
						handle {
							import t2 "foobar"
						}
					}`,
			errorFunc: func(err error) bool {
				return err == nil
			},
		},
		{
			input: `(t1) {
						respond {args[:]}
					}
					
					(t2) {
						import t1 {args[0]} {args[1]}
					}
					
					:8080 {
						handle {
							import t2 "foobar" 202
						}
					}`,
			errorFunc: func(err error) bool {
				return err == nil
			},
		},
		{
			input: `(t1) {
						respond {args[0]} {args[1]}
					}
					
					(t2) {
						import t1 {args[:]}
					}
					
					:8080 {
						handle {
							import t2 "foobar" 202
						}
					}`,
			errorFunc: func(err error) bool {
				return err == nil
			},
		},
	} {
		adapter := caddyfile.Adapter{
			ServerType: ServerType{},
		}

		_, _, err := adapter.Adapt([]byte(tc.input), nil)

		if !tc.errorFunc(err) {
			t.Errorf("Test %d error expectation failed, got %s", i, err)
			continue
		}
	}
}

func TestLogLevelDirectiveSyntax(t *testing.T) {
	for _, tc := range []struct {
		directive string
		wantError bool
	}{
		{"log_level DEBUG", false}, {"log_level info", false},
		{"log_level WARN", false}, {"log_level ERROR", false},
		{"log_level /warnings WARN", false},
		{"log_level", true}, {"log_level INFO WARN", true},
		{"log_level invalid", true}, {"log_level DPANIC", true},
		{"log_level PANIC", true}, {"log_level FATAL", true},
		{"log_level WARN {\n foo\n}", true},
	} {
		t.Run(tc.directive, func(t *testing.T) {
			adapter := caddyfile.Adapter{ServerType: ServerType{}}
			result, _, err := adapter.Adapt([]byte(":8080 {\n"+tc.directive+"\n}"), nil)
			if tc.wantError {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Apps struct {
					HTTP struct {
						Servers map[string]struct {
							Routes []struct {
								Match  []map[string]any
								Handle []struct {
									Handler string
									Level   string `json:"log_level"`
								}
							}
						}
					}
				}
			}
			if err := json.Unmarshal(result, &config); err != nil {
				t.Fatal(err)
			}
			routes := config.Apps.HTTP.Servers["srv0"].Routes
			if len(routes) != 1 || len(routes[0].Handle) != 1 {
				t.Fatalf("unexpected routes: %s", result)
			}
			handler := routes[0].Handle[0]
			args := strings.Fields(tc.directive)
			if handler.Handler != "vars" || handler.Level != strings.ToLower(args[len(args)-1]) {
				t.Fatalf("unexpected handler: %s", result)
			}
			if strings.Contains(tc.directive, "/warnings") && len(routes[0].Match) != 1 {
				t.Fatalf("missing matcher: %s", result)
			}
		})
	}
}

func TestLogLevelDirectiveOrder(t *testing.T) {
	for _, input := range []string{
		"log_level /api/private/* ERROR\nlog_level /api/* DEBUG\nlog_level INFO",
		"log_level INFO\nlog_level /api/* DEBUG\nlog_level /api/private/* ERROR",
	} {
		t.Run(input, func(t *testing.T) {
			adapter := caddyfile.Adapter{ServerType: ServerType{}}
			result, _, err := adapter.Adapt([]byte(":8080 {\n"+input+"\n}"), nil)
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Apps struct {
					HTTP struct {
						Servers map[string]struct {
							Routes []struct {
								Handle []struct {
									Level string `json:"log_level"`
								}
							}
						}
					}
				}
			}
			if err := json.Unmarshal(result, &config); err != nil {
				t.Fatal(err)
			}
			var levels []string
			for _, route := range config.Apps.HTTP.Servers["srv0"].Routes {
				for _, handler := range route.Handle {
					levels = append(levels, handler.Level)
				}
			}
			if got := strings.Join(levels, ","); got != "info,debug,error" {
				t.Fatalf("expected broadest log_level first, got %q: %s", got, result)
			}
		})
	}
}
