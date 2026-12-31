package httpcaddyfile_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/rewrite"
)

func TestNamedRouteGroupsAreDistinct(t *testing.T) {
	for _, tc := range []struct {
		name, named, site string
	}{
		{
			name: "handle",
			named: `&(guard) {
	handle /api/admin {
		respond "denied" 403
	}
	handle {
		respond "public"
	}
}`,
			site: `handle /api/* {
	invoke guard
	respond "allowed"
}`,
		},
		{
			name: "handle_path",
			named: `&(guard) {
	handle /admin {
		respond "denied" 403
	}
	handle {
		respond "public"
	}
}`,
			site: `handle_path /api/* {
	invoke guard
	respond "allowed"
}`,
		},
		{
			name: "nested invoke",
			named: `&(inner) {
	handle /api/admin {
		respond "denied" 403
	}
	handle {
		respond "public"
	}
}
&(guard) {
	handle /api/* {
		invoke inner
	}
	handle {
		respond "outer"
	}
}`,
			site: `handle /api/* {
	invoke guard
	respond "allowed"
}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, handler := adaptedRouteHandler(t, "{\nadmin off\nauto_https off\n}\n"+tc.named+"\n:9080 {\n"+tc.site+`
	handle {
		respond "fallback" 404
	}
}`)
			for _, request := range []struct {
				path string
				code int
				body string
			}{
				{"/api/admin", http.StatusForbidden, "denied"},
				{"/api/public", http.StatusOK, "public"},
				{"/other", http.StatusNotFound, "fallback"},
			} {
				req := httptest.NewRequest(http.MethodGet, request.path, nil)
				req = caddyhttp.PrepareRequest(req, caddy.NewReplacer(), nil, server)
				rec := httptest.NewRecorder()
				if err := handler.ServeHTTP(rec, req); err != nil {
					t.Fatal(err)
				}
				if rec.Code != request.code || rec.Body.String() != request.body {
					t.Errorf("%s: got %d %q, want %d %q", request.path, rec.Code, rec.Body.String(), request.code, request.body)
				}
			}
		})
	}
}

func TestNamedRouteInvokedAgain(t *testing.T) {
	for i, tc := range []struct {
		named, path, expected string
	}{
		{named: `rewrite * /x{uri}`, path: "/a", expected: "/x/x/a"},
		{named: `handle /a* {
	rewrite * /b{uri}
}
handle {
	rewrite * /c{uri}
}`, path: "/a", expected: "/c/b/a"},
	} {
		server, handler := adaptedRouteHandler(t, "&(again) {\n"+tc.named+`
}
:9080 {
	route {
		invoke again
		invoke again
		respond {uri}
	}
}`)
		req := caddyhttp.PrepareRequest(httptest.NewRequest(http.MethodGet, tc.path, nil), caddy.NewReplacer(), nil, server)
		rec := httptest.NewRecorder()
		if err := handler.ServeHTTP(rec, req); err != nil {
			t.Fatalf("Test %d: %v", i, err)
		}
		if rec.Body.String() != tc.expected {
			t.Errorf("Test %d: expected %q, got %q", i, tc.expected, rec.Body)
		}
	}
}

// The invocation counter must not get in the way of vars set in the config.
func TestInvokeKeepsVars(t *testing.T) {
	server, handler := adaptedRouteHandler(t, `&(named) {
	header X-Named yes
}
:9080 {
	route {
		vars invoke_count mine
		invoke named
		respond {vars.invoke_count}
	}
}`)
	req := caddyhttp.PrepareRequest(httptest.NewRequest(http.MethodGet, "/", nil), caddy.NewReplacer(), nil, server)
	rec := httptest.NewRecorder()
	if err := handler.ServeHTTP(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Body.String() != "mine" {
		t.Errorf("expected the var to be unchanged, got %q", rec.Body)
	}
}
