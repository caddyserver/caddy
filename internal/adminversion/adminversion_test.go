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

package adminversion

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/internal/plugins"
)

func TestAdminVersionModule(t *testing.T) {
	av := AdminVersion{}
	info := av.CaddyModule()
	if info.ID != "admin.api.version" {
		t.Errorf("expected module ID 'admin.api.version', got %q", info.ID)
	}
	routes := av.Routes()
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if routes[0].Pattern != "/version" {
		t.Errorf("expected pattern '/version', got %q", routes[0].Pattern)
	}
}

func TestAdminVersionHandler(t *testing.T) {
	av := AdminVersion{}

	t.Run("GET returns version info", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/version", nil)
		rec := httptest.NewRecorder()

		err := av.handleVersion(rec, req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("expected Content-Type 'application/json', got %q", ct)
		}

		var resp versionResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}

		if resp.GoVersion != runtime.Version() {
			t.Errorf("expected go_version %q, got %q", runtime.Version(), resp.GoVersion)
		}
		if resp.OS != runtime.GOOS {
			t.Errorf("expected os %q, got %q", runtime.GOOS, resp.OS)
		}
		if resp.Arch != runtime.GOARCH {
			t.Errorf("expected arch %q, got %q", runtime.GOARCH, resp.Arch)
		}
		if resp.Version == "" {
			t.Error("expected non-empty version")
		}
		if resp.VersionFull == "" {
			t.Error("expected non-empty version_full")
		}
		if resp.Plugins == nil {
			t.Error("expected plugins to be a list, got null")
		}
	})

	t.Run("POST returns method not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/version", nil)
		rec := httptest.NewRecorder()

		err := av.handleVersion(rec, req)
		if err == nil {
			t.Fatal("expected error for POST method")
		}
		apiErr, ok := err.(caddy.APIError)
		if !ok {
			t.Fatalf("expected APIError, got %T", err)
		}
		if apiErr.HTTPStatus != http.StatusMethodNotAllowed {
			t.Errorf("expected status %d, got %d", http.StatusMethodNotAllowed, apiErr.HTTPStatus)
		}
		if allow := rec.Header().Get("Allow"); allow != http.MethodGet {
			t.Errorf("expected Allow header %q, got %q", http.MethodGet, allow)
		}
	})
}

func TestGroupPlugins(t *testing.T) {
	dns := &debug.Module{Path: "example.com/dns", Version: "v1.2.3"}
	actual := groupPlugins([]plugins.Module{
		{ID: "http.handlers.local", Package: "main"}, // unknown Go module
		{ID: "dns.providers.a", Package: "example.com/dns/a", GoModule: dns},
		{ID: "http.handlers.x", Package: "example.com/abc", GoModule: &debug.Module{Path: "example.com/abc", Version: "v0.1.0"}},
		{ID: "dns.providers.b", Package: "example.com/dns/b", GoModule: dns},
	})
	expected := []pluginInfo{
		{Package: "example.com/abc", Version: "v0.1.0", Modules: []string{"http.handlers.x"}},
		{Package: "example.com/dns", Version: "v1.2.3", Modules: []string{"dns.providers.a", "dns.providers.b"}},
		{Package: "main", Modules: []string{"http.handlers.local"}},
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Errorf("expected %v, got %v", expected, actual)
	}
}
