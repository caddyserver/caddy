package integration

import (
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestIntercept(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`{
			skip_install_trust
			admin localhost:2999
			http_port     9080
			https_port    9443
			grace_period  1ns
		}
	
		localhost:9080 {
			respond /intercept "I'm a teapot" 408
			header /intercept To-Intercept ok
			respond /no-intercept "I'm not a teapot"

			intercept {
				@teapot status 408
				handle_response @teapot {
					header /intercept intercepted {resp.header.To-Intercept}
					respond /intercept "I'm a combined coffee/tea pot that is temporarily out of coffee" 503
				}
			}	
		}
		`, "caddyfile")

	r, _ := tester.AssertGetResponse("http://localhost:9080/intercept", 503, "I'm a combined coffee/tea pot that is temporarily out of coffee")
	if r.Header.Get("intercepted") != "ok" {
		t.Fatalf(`header "intercepted" value is not "ok": %s`, r.Header.Get("intercepted"))
	}

	tester.AssertGetResponse("http://localhost:9080/no-intercept", 200, "I'm not a teapot")
}

func TestInterceptReplaceStatusWithMatcher(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}

	localhost:9080 {
		respond /error "boom" 500

		intercept {
			@err status 5xx
			replace_status @err 200
		}
	}
	`, "caddyfile")

	tester.AssertGetResponse("http://localhost:9080/error", 200, "boom")
}

func TestInterceptReplaceStatusWithoutMatcher(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}

	localhost:9080 {
		respond /forbidden "denied" 403

		intercept {
			replace_status 200
		}
	}
	`, "caddyfile")

	tester.AssertGetResponse("http://localhost:9080/forbidden", 200, "denied")
}

func TestInterceptReplaceStatusNotMatched(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}

	localhost:9080 {
		respond /ok "all good" 200

		intercept {
			@err status 5xx
			replace_status @err 503
		}
	}
	`, "caddyfile")

	// 200 does not match @err (5xx), so status should pass through unchanged
	tester.AssertGetResponse("http://localhost:9080/ok", 200, "all good")
}

func TestInterceptResponseOwnership(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		https_port 9443
		grace_period 1ns
	}

	localhost:9080 {
		handle /upstream {
			header Content-Length 13
			header Content-Type application/example
			header Content-Language en
			header X-Original old
			respond "Hello, World!"
		}
		handle /upstream-replacement {
			header Content-Length 14
			header Content-Type application/replacement
			respond "Hello, Caddy2!"
		}
		handle /auth {
			header Content-Type text/plain
			header X-Auth allowed
			respond "auth service reply"
		}
		handle /auth-outside-copy {
			forward_auth localhost:9080 {
				uri /auth
			}
			copy_response
		}
		handle {
			header Content-Location /before-intercept
			intercept {
				handle_response {
					handle /replace {
						respond "Hello, Caddy2!"
					}
					handle /headers {
						header -X-Original
						header >X-Added yes
					}
					handle /proxy-replace {
						reverse_proxy localhost:9080 {
							rewrite /upstream-replacement
						}
					}
					handle /status {
						respond 204
					}
					handle /copy {
						copy_response 201
					}
					handle /copy-no-content {
						copy_response 204
					}
					handle /copy-not-modified {
						copy_response 304
					}
					handle /copy-headers {
						copy_response_headers {
							include Content-Type Content-Length
						}
						respond "Hello, Caddy2!"
					}
					handle /auth-copy {
						forward_auth localhost:9080 {
							uri /auth
						}
						copy_response 201
					}
					handle /auth-copy-headers {
						route {
							forward_auth localhost:9080 {
								uri /auth
								copy_headers X-Auth
							}
							header X-Seen-Auth {http.request.header.X-Auth}
							copy_response_headers {
								include Content-Type X-Auth
							}
							respond "Hello, Caddy2!"
						}
					}
					handle /nested {
						intercept {
							handle_response {
								header X-Added yes
							}
						}
						respond "Hello, Caddy2!"
					}
					handle /error {
						header X-Original changed
						error "fallback" 503
					}
					handle /basic-auth {
						basic_auth {
							Bob $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG
						}
					}
				}
			}
			reverse_proxy localhost:9080 {
				rewrite /upstream
			}
		}
		handle_errors {
			respond "fallback" {err.status_code}
		}
	}`, "caddyfile")

	for _, tc := range []struct {
		path    string
		status  int
		body    string
		headers map[string]string
	}{
		{"/replace", 200, "Hello, Caddy2!", map[string]string{"Content-Length": "14", "Content-Language": "", "Content-Location": "/before-intercept", "X-Original": "old"}},
		{"/headers", 200, "Hello, World!", map[string]string{"Content-Length": "13", "Content-Type": "application/example", "X-Original": "", "X-Added": "yes"}},
		{"/proxy-replace", 200, "Hello, Caddy2!", map[string]string{"Content-Length": "14", "Content-Type": "application/replacement"}},
		{"/status", 204, "", map[string]string{"Content-Length": "", "X-Original": "old"}},
		{"/copy", 201, "Hello, World!", map[string]string{"Content-Length": "13", "Content-Type": "application/example"}},
		{"/copy-no-content", 204, "", map[string]string{"Content-Length": ""}},
		{"/copy-not-modified", 304, "", nil},
		{"/copy-headers", 200, "Hello, Caddy2!", map[string]string{"Content-Length": "14", "Content-Type": "application/example"}},
		{"/auth-copy", 201, "Hello, World!", map[string]string{"Content-Length": "13", "Content-Type": "application/example", "X-Auth": ""}},
		{"/auth-copy-headers", 200, "Hello, Caddy2!", map[string]string{"Content-Length": "14", "Content-Type": "application/example", "X-Auth": "", "X-Seen-Auth": "allowed"}},
		{"/auth-outside-copy", 200, "auth service reply", nil},
		{"/nested", 200, "Hello, Caddy2!", map[string]string{"Content-Length": "14", "Content-Language": "", "X-Added": "yes"}},
		{"/error", 503, "fallback", map[string]string{"X-Original": "changed", "Content-Length": "8", "Content-Type": "text/plain; charset=utf-8"}},
		{"/basic-auth", 401, "fallback", map[string]string{"Www-Authenticate": `Basic realm="restricted"`, "Content-Length": "8"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			resp, _ := tester.AssertGetResponse("http://localhost:9080"+tc.path, tc.status, tc.body)
			for field, want := range tc.headers {
				var values []string
				if want != "" {
					values = []string{want}
				}
				if got := resp.Header.Values(field); !slices.Equal(got, values) {
					t.Errorf("%s = %q, want %q", field, got, values)
				}
			}
		})
	}
}

// A route that writes nothing still results in an empty 200 response.
func TestInterceptEmptyResponse(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		https_port 9443
		grace_period 1ns
	}

	localhost:9080 {
		handle /not-matched {
			intercept {
				@404 status 404
				handle_response @404 {
					respond "intercepted"
				}
			}
		}
		handle /matched {
			intercept {
				handle_response {
					respond "intercepted" 201
				}
			}
		}
		handle /headers {
			intercept {
				handle_response {
					header X-Added yes
				}
			}
		}
		handle /no-content {
			intercept {
				replace_status 204
			}
			header Content-Length 4
			respond "body"
		}
	}`, "caddyfile")

	tester.AssertGetResponse("http://localhost:9080/not-matched", 200, "")
	tester.AssertGetResponse("http://localhost:9080/matched", 201, "intercepted")
	if resp, _ := tester.AssertGetResponse("http://localhost:9080/headers", 200, ""); resp.Header.Get("X-Added") != "yes" {
		t.Errorf("X-Added missing: %v", resp.Header)
	}
	if resp, _ := tester.AssertGetResponse("http://localhost:9080/no-content", 204, ""); resp.Header.Get("Content-Length") != "" {
		t.Errorf("unexpected Content-Length: %v", resp.Header)
	}
}
