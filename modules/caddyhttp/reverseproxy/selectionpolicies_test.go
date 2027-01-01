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

package reverseproxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cespare/xxhash/v2"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func testPool() UpstreamPool {
	return UpstreamPool{
		{Host: new(Host), Dial: "0.0.0.1"},
		{Host: new(Host), Dial: "0.0.0.2"},
		{Host: new(Host), Dial: "0.0.0.3"},
	}
}

func TestRoundRobinPolicy(t *testing.T) {
	pool := testPool()
	rrPolicy := RoundRobinSelection{}
	req, _ := http.NewRequest("GET", "/", nil)

	h := rrPolicy.Select(pool, req, nil)
	// First selected host is 1, because counter starts at 0
	// and increments before host is selected
	if h != pool[1] {
		t.Error("Expected first round robin host to be second host in the pool.")
	}
	h = rrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected second round robin host to be third host in the pool.")
	}
	h = rrPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected third round robin host to be first host in the pool.")
	}
	// mark host as down
	pool[1].setHealthy(false)
	h = rrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected to skip down host.")
	}
	// mark host as up
	pool[1].setHealthy(true)

	h = rrPolicy.Select(pool, req, nil)
	if h == pool[2] {
		t.Error("Expected to balance evenly among healthy hosts")
	}
	// mark host as full
	pool[1].countRequest(1)
	pool[1].MaxRequests = 1
	h = rrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected to skip full host.")
	}
}

func TestWeightedRoundRobinPolicy(t *testing.T) {
	pool := testPool()
	wrrPolicy := WeightedRoundRobinSelection{
		Weights:     []int{3, 2, 1},
		totalWeight: 6,
	}
	req, _ := http.NewRequest("GET", "/", nil)

	h := wrrPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected first weighted round robin host to be first host in the pool.")
	}
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected second weighted round robin host to be first host in the pool.")
	}
	// Third selected host is 1, because counter starts at 0
	// and increments before host is selected
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected third weighted round robin host to be second host in the pool.")
	}
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected fourth weighted round robin host to be second host in the pool.")
	}
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected fifth weighted round robin host to be third host in the pool.")
	}
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected sixth weighted round robin host to be first host in the pool.")
	}

	// mark host as down
	pool[0].setHealthy(false)
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected to skip down host.")
	}
	// mark host as up
	pool[0].setHealthy(true)

	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected to select first host on availability.")
	}
	// mark host as full
	pool[1].countRequest(1)
	pool[1].MaxRequests = 1
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected to use the weights of the available hosts.")
	}
}

func TestWeightedRoundRobinPolicyFewerWeightsThanUpstreams(t *testing.T) {
	pool := testPool()
	wrrPolicy := WeightedRoundRobinSelection{
		Weights:     []int{1, 1},
		totalWeight: 2,
	}
	req, _ := http.NewRequest("GET", "/", nil)

	pool[0].setHealthy(false)
	for i := 0; i < 4; i++ {
		h := wrrPolicy.Select(pool, req, nil)
		if h != pool[1] {
			t.Fatalf("Selection %d: got %v, want the only available weighted host %v", i+1, h, pool[1])
		}
	}
}

func TestWeightedRoundRobinPolicySingleWeight(t *testing.T) {
	pool := testPool()
	wrrPolicy := WeightedRoundRobinSelection{
		Weights:     []int{1},
		totalWeight: 1,
	}
	req, _ := http.NewRequest("GET", "/", nil)

	if h := wrrPolicy.Select(pool, req, nil); h != pool[0] {
		t.Errorf("got %v, want the only weighted host %v", h, pool[0])
	}

	pool[0].setHealthy(false)
	if h := wrrPolicy.Select(pool, req, nil); h != nil {
		t.Errorf("got %v, want nil when the only weighted host is unavailable", h)
	}
}

func TestWeightedRoundRobinSelection_Validate(t *testing.T) {
	tests := []struct {
		name    string
		weights []int
		wantErr bool
	}{
		{
			name:    "Valid 0 2 1 case",
			weights: []int{0, 2, 1},
			wantErr: false,
		},
		{
			name:    "Invalid 0 case (single)",
			weights: []int{0},
			wantErr: true,
		},
		{
			name:    "Invalid 0 0 case (multiple)",
			weights: []int{0, 0},
			wantErr: true,
		},
		{
			name:    "Valid weights",
			weights: []int{1, 1, 1},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &WeightedRoundRobinSelection{
				Weights: tt.weights,
			}
			_ = s.Provision(caddy.Context{})
			err := s.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestWeightedRoundRobinPolicyWithZeroWeight(t *testing.T) {
	pool := testPool()
	wrrPolicy := WeightedRoundRobinSelection{
		Weights:     []int{0, 2, 1},
		totalWeight: 3,
	}
	req, _ := http.NewRequest("GET", "/", nil)

	h := wrrPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected first weighted round robin host to be second host in the pool.")
	}

	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected second weighted round robin host to be third host in the pool.")
	}

	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected third weighted round robin host to be second host in the pool.")
	}

	// mark second host as down
	pool[1].setHealthy(false)
	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expect select next available host.")
	}

	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expect select only available host.")
	}
	// mark second host as up
	pool[1].setHealthy(true)

	h = wrrPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expect select first host on availability.")
	}

	// test next select in full cycle
	expected := []*Upstream{pool[1], pool[2], pool[1], pool[1], pool[2], pool[1]}
	for i, want := range expected {
		got := wrrPolicy.Select(pool, req, nil)
		if want != got {
			t.Errorf("Selection %d: got host[%s], want host[%s]", i+1, got, want)
		}
	}
}

func TestLeastConnPolicy(t *testing.T) {
	pool := testPool()
	lcPolicy := LeastConnSelection{}
	req, _ := http.NewRequest("GET", "/", nil)

	pool[0].countRequest(10)
	pool[1].countRequest(10)
	h := lcPolicy.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected least connection host to be third host.")
	}
	pool[2].countRequest(100)
	h = lcPolicy.Select(pool, req, nil)
	if h != pool[0] && h != pool[1] {
		t.Error("Expected least connection host to be first or second host.")
	}
}

func TestIPHashPolicy(t *testing.T) {
	pool := testPool()
	ipHash := IPHashSelection{}
	req, _ := http.NewRequest("GET", "/", nil)

	// We should be able to predict where every request is routed.
	req.RemoteAddr = "172.0.0.1:80"
	h := ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.2:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}
	req.RemoteAddr = "172.0.0.3:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.4:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}

	// we should get the same results without a port
	req.RemoteAddr = "172.0.0.1"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.2"
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}
	req.RemoteAddr = "172.0.0.3"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.4"
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}

	// we should get a healthy host if the original host is unhealthy and a
	// healthy host is available
	req.RemoteAddr = "172.0.0.4"
	pool[1].setHealthy(false)
	h = ipHash.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected ip hash policy host to be the third host.")
	}

	req.RemoteAddr = "172.0.0.2"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	pool[1].setHealthy(true)

	req.RemoteAddr = "172.0.0.3"
	pool[2].setHealthy(false)
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.4"
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}

	// We should be able to resize the host pool and still be able to predict
	// where a req will be routed with the same IP's used above
	pool = UpstreamPool{
		{Host: new(Host), Dial: "0.0.0.2"},
		{Host: new(Host), Dial: "0.0.0.3"},
	}
	req.RemoteAddr = "172.0.0.1:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.2:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.3:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	req.RemoteAddr = "172.0.0.4:80"
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}

	// We should get nil when there are no healthy hosts
	pool[0].setHealthy(false)
	pool[1].setHealthy(false)
	h = ipHash.Select(pool, req, nil)
	if h != nil {
		t.Error("Expected ip hash policy host to be nil.")
	}

	// Reproduce #4135
	pool = UpstreamPool{
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
	}
	pool[0].setHealthy(false)
	pool[1].setHealthy(false)
	pool[2].setHealthy(false)
	pool[3].setHealthy(false)
	pool[4].setHealthy(false)
	pool[5].setHealthy(false)
	pool[6].setHealthy(false)
	pool[7].setHealthy(false)
	pool[8].setHealthy(true)

	// We should get a result back when there is one healthy host left.
	h = ipHash.Select(pool, req, nil)
	if h == nil {
		// If it is nil, it means we missed a host even though one is available
		t.Error("Expected ip hash policy host to not be nil, but it is nil.")
	}
}

func TestClientIPHashPolicy(t *testing.T) {
	pool := testPool()
	ipHash := ClientIPHashSelection{}
	req, _ := http.NewRequest("GET", "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), caddyhttp.VarsCtxKey, make(map[string]any)))

	// We should be able to predict where every request is routed.
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.1:80")
	h := ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.2:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.3:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.4:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}

	// we should get the same results without a port
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.1")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.2")
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.3")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.4")
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}

	// we should get a healthy host if the original host is unhealthy and a
	// healthy host is available
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.4")
	pool[1].setHealthy(false)
	h = ipHash.Select(pool, req, nil)
	if h != pool[2] {
		t.Error("Expected ip hash policy host to be the third host.")
	}

	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.2")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	pool[1].setHealthy(true)

	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.3")
	pool[2].setHealthy(false)
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.4")
	h = ipHash.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected ip hash policy host to be the second host.")
	}

	// We should be able to resize the host pool and still be able to predict
	// where a req will be routed with the same IP's used above
	pool = UpstreamPool{
		{Host: new(Host), Dial: "0.0.0.2"},
		{Host: new(Host), Dial: "0.0.0.3"},
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.1:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.2:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.3:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "172.0.0.4:80")
	h = ipHash.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected ip hash policy host to be the first host.")
	}

	// We should get nil when there are no healthy hosts
	pool[0].setHealthy(false)
	pool[1].setHealthy(false)
	h = ipHash.Select(pool, req, nil)
	if h != nil {
		t.Error("Expected ip hash policy host to be nil.")
	}

	// Reproduce #4135
	pool = UpstreamPool{
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
		{Host: new(Host)},
	}
	pool[0].setHealthy(false)
	pool[1].setHealthy(false)
	pool[2].setHealthy(false)
	pool[3].setHealthy(false)
	pool[4].setHealthy(false)
	pool[5].setHealthy(false)
	pool[6].setHealthy(false)
	pool[7].setHealthy(false)
	pool[8].setHealthy(true)

	// We should get a result back when there is one healthy host left.
	h = ipHash.Select(pool, req, nil)
	if h == nil {
		// If it is nil, it means we missed a host even though one is available
		t.Error("Expected ip hash policy host to not be nil, but it is nil.")
	}
}

func TestFirstPolicy(t *testing.T) {
	pool := testPool()
	firstPolicy := FirstSelection{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	h := firstPolicy.Select(pool, req, nil)
	if h != pool[0] {
		t.Error("Expected first policy host to be the first host.")
	}

	pool[0].setHealthy(false)
	h = firstPolicy.Select(pool, req, nil)
	if h != pool[1] {
		t.Error("Expected first policy host to be the second host.")
	}
}

func TestHashSelection(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	req := httptest.NewRequest(http.MethodGet, "/test/100000?shard=1", nil)
	req = caddyhttp.PrepareRequest(req, caddy.NewReplacer(), nil, nil)
	matcher := caddyhttp.MatchPathRE{MatchRegexp: caddyhttp.MatchRegexp{
		Name: "sub", Pattern: `^/test/(\d+)$`,
	}}
	if err := matcher.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if !matcher.Match(req) {
		t.Fatal("expected path_regexp to match request")
	}

	pool := testPool()
	for _, tc := range []struct {
		name  string
		value string
		key   string
	}{
		{name: "path", value: "{http.request.uri.path}", key: "/test/100000"},
		{name: "regexp capture", value: "{http.regexp.sub.1}", key: "100000"},
		{name: "multiple placeholders", value: "{http.regexp.sub.1}-{http.request.uri.query.shard}", key: "100000-1"},
		{name: "partially missing", value: "{http.regexp.sub.1}{http.request.header.X-Missing}", key: "100000"},
		{name: "literal", value: "100000", key: "100000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := HashSelection{
				Value:       tc.value,
				FallbackRaw: caddyconfig.JSONModuleObject(CookieHashSelection{}, "policy", "cookie", nil),
			}
			if err := policy.Provision(ctx); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			if got, want := policy.Select(pool, req, w), hostByHashing(pool, tc.key); got != want {
				t.Errorf("got upstream %v, want %v for hash key %q", got, want, tc.key)
			}
			if cookies := w.Result().Cookies(); len(cookies) != 0 {
				t.Errorf("unexpected fallback cookies: %v", cookies)
			}
		})
	}
}

func TestHashSelectionFallback(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	emptyReplacer := caddy.NewReplacer()
	emptyReplacer.Set("empty", "")
	for _, tc := range []struct {
		name     string
		value    string
		replacer any
	}{
		{name: "missing placeholder", value: "{missing}", replacer: caddy.NewReplacer()},
		{name: "empty placeholder", value: "{empty}", replacer: emptyReplacer},
		{name: "no replacer", value: "literal"},
		{name: "wrong replacer type", value: "literal", replacer: "invalid"},
		{name: "nil replacer", value: "literal", replacer: (*caddy.Replacer)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := HashSelection{
				Value: tc.value,
				FallbackRaw: caddyconfig.JSONModuleObject(CookieHashSelection{
					FallbackRaw: caddyconfig.JSONModuleObject(FirstSelection{}, "policy", "first", nil),
				}, "policy", "cookie", nil),
			}
			if err := policy.Provision(ctx); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			if tc.replacer != nil {
				req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, tc.replacer))
			}
			pool := testPool()
			w := httptest.NewRecorder()
			if got := policy.Select(pool, req, w); got != pool[0] {
				t.Errorf("got upstream %v, want fallback upstream %v", got, pool[0])
			}
			if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != "lb" {
				t.Errorf("expected fallback to set an lb cookie, got %v", cookies)
			}
		})
	}
}

func TestHashSelectionAvailability(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	policy := HashSelection{Value: "{http.request.uri.path}"}
	if err := policy.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	pool := testPool()
	req := caddyhttp.PrepareRequest(httptest.NewRequest(http.MethodGet, "/test", nil), caddy.NewReplacer(), nil, nil)
	for _, tc := range []struct {
		name    string
		healthy [3]bool
		want    *Upstream
	}{
		{name: "all healthy", healthy: [3]bool{true, true, true}, want: pool[2]},
		{name: "preferred upstream down", healthy: [3]bool{true, true, false}, want: pool[0]},
		{name: "only one available", healthy: [3]bool{false, true, false}, want: pool[1]},
		{name: "all down", healthy: [3]bool{false, false, false}},
		{name: "recovered", healthy: [3]bool{true, true, true}, want: pool[2]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, healthy := range tc.healthy {
				pool[i].setHealthy(healthy)
			}
			for range 3 {
				if got := policy.Select(pool, req, nil); got != tc.want {
					t.Fatalf("got upstream %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestHashSelectionProvision(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	var policy HashSelection
	if err := policy.Provision(ctx); err == nil || err.Error() != "hash value is required" {
		t.Fatalf("expected missing value error, got %v", err)
	}
	policy.Value = "{unknown.placeholder}"
	if err := policy.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := policy.fallback.(*RandomSelection); !ok {
		t.Errorf("expected default random fallback, got %T", policy.fallback)
	}
}

func TestHashSelectionUnmarshalCaddyfile(t *testing.T) {
	for _, tc := range []struct {
		name         string
		input        string
		wantValue    string
		wantFallback string
		wantErr      string
	}{
		{name: "value", input: `hash {path}`, wantValue: "{path}"},
		{name: "fallback", input: "hash \"{path} {host}\" {\n\tfallback first\n}", wantValue: "{path} {host}", wantFallback: `{"policy":"first"}`},
		{name: "missing value", input: "hash", wantErr: "wrong argument count"},
		{name: "extra argument", input: "hash {path} extra", wantErr: "wrong argument count"},
		{name: "missing fallback policy", input: "hash {path} {\n\tfallback\n}", wantErr: "wrong argument count"},
		{name: "duplicate fallback", input: "hash {path} {\n\tfallback first\n\tfallback random\n}", wantErr: "fallback selection policy already specified"},
		{name: "unknown option", input: "hash {path} {\n\tunknown\n}", wantErr: "unrecognized option 'unknown'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var policy HashSelection
			err := policy.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if policy.Value != tc.wantValue || string(policy.FallbackRaw) != tc.wantFallback {
				t.Errorf("got value %q and fallback %s, want %q and %s", policy.Value, policy.FallbackRaw, tc.wantValue, tc.wantFallback)
			}
		})
	}
}

func TestQueryHashPolicy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	queryPolicy := QueryHashSelection{Key: "foo"}
	if err := queryPolicy.Provision(ctx); err != nil {
		t.Errorf("Provision error: %v", err)
		t.FailNow()
	}

	pool := testPool()

	request := httptest.NewRequest(http.MethodGet, "/?foo=1", nil)
	h := queryPolicy.Select(pool, request, nil)
	if h != pool[0] {
		t.Error("Expected query policy host to be the first host.")
	}

	request = httptest.NewRequest(http.MethodGet, "/?foo=100000", nil)
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[1] {
		t.Error("Expected query policy host to be the second host.")
	}

	request = httptest.NewRequest(http.MethodGet, "/?foo=1", nil)
	pool[0].setHealthy(false)
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[2] {
		t.Error("Expected query policy host to be the third host.")
	}

	request = httptest.NewRequest(http.MethodGet, "/?foo=100000", nil)
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[1] {
		t.Error("Expected query policy host to be the second host.")
	}

	// We should be able to resize the host pool and still be able to predict
	// where a request will be routed with the same query used above
	pool = UpstreamPool{
		{Host: new(Host)},
		{Host: new(Host)},
	}

	request = httptest.NewRequest(http.MethodGet, "/?foo=1", nil)
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[0] {
		t.Error("Expected query policy host to be the first host.")
	}

	pool[0].setHealthy(false)
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[1] {
		t.Error("Expected query policy host to be the second host.")
	}

	request = httptest.NewRequest(http.MethodGet, "/?foo=4", nil)
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[1] {
		t.Error("Expected query policy host to be the second host.")
	}

	pool[0].setHealthy(false)
	pool[1].setHealthy(false)
	h = queryPolicy.Select(pool, request, nil)
	if h != nil {
		t.Error("Expected query policy host to be nil.")
	}

	request = httptest.NewRequest(http.MethodGet, "/?foo=aa11&foo=bb22", nil)
	pool = testPool()
	h = queryPolicy.Select(pool, request, nil)
	if h != pool[0] {
		t.Error("Expected query policy host to be the first host.")
	}
}

func TestHeaderHashPolicyHostIsCaseInsensitive(t *testing.T) {
	pool := testPool()
	want := HeaderHashSelection{Field: "Host", fallback: FirstSelection{}}

	for _, field := range []string{"host", "HOST"} {
		policy := HeaderHashSelection{Field: field, fallback: FirstSelection{}}
		for i := range 20 {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Host = fmt.Sprintf("site%d.example.com", i)
			if got, want := policy.Select(pool, request, nil), want.Select(pool, request, nil); got != want {
				t.Errorf("field %q with host %s: got upstream %s, want %s", field, request.Host, got.Dial, want.Dial)
			}
		}
	}
}

func TestURIHashPolicy(t *testing.T) {
	pool := testPool()
	uriPolicy := URIHashSelection{}

	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	h := uriPolicy.Select(pool, request, nil)
	if h != pool[2] {
		t.Error("Expected uri policy host to be the third host.")
	}

	pool[2].setHealthy(false)
	h = uriPolicy.Select(pool, request, nil)
	if h != pool[0] {
		t.Error("Expected uri policy host to be the first host.")
	}

	request = httptest.NewRequest(http.MethodGet, "/test_2", nil)
	h = uriPolicy.Select(pool, request, nil)
	if h != pool[0] {
		t.Error("Expected uri policy host to be the first host.")
	}

	// We should be able to resize the host pool and still be able to predict
	// where a request will be routed with the same URI's used above
	pool = UpstreamPool{
		{Host: new(Host)},
		{Host: new(Host)},
	}

	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	h = uriPolicy.Select(pool, request, nil)
	if h != pool[0] {
		t.Error("Expected uri policy host to be the first host.")
	}

	pool[0].setHealthy(false)
	h = uriPolicy.Select(pool, request, nil)
	if h != pool[1] {
		t.Error("Expected uri policy host to be the first host.")
	}

	request = httptest.NewRequest(http.MethodGet, "/test_2", nil)
	h = uriPolicy.Select(pool, request, nil)
	if h != pool[1] {
		t.Error("Expected uri policy host to be the second host.")
	}

	pool[0].setHealthy(false)
	pool[1].setHealthy(false)
	h = uriPolicy.Select(pool, request, nil)
	if h != nil {
		t.Error("Expected uri policy host to be nil.")
	}
}

func TestLeastRequests(t *testing.T) {
	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(true)
	pool[1].setHealthy(true)
	pool[2].setHealthy(true)
	pool[0].countRequest(10)
	pool[1].countRequest(20)
	pool[2].countRequest(30)

	result := leastRequests(pool)

	if result == nil {
		t.Error("Least request should not return nil")
	}

	if result != pool[0] {
		t.Error("Least request should return pool[0]")
	}
}

func TestLeastRequestsAllBusy(t *testing.T) {
	pool := testPool()
	pool[0].countRequest(30)
	pool[1].countRequest(1)
	pool[2].countRequest(20)

	for i := 0; i < 100; i++ {
		if result := leastRequests(pool); result != pool[1] {
			t.Fatalf("iteration %d: got %v, want the least loaded host %v", i, result, pool[1])
		}
	}
}

func TestRandomChoicePolicy(t *testing.T) {
	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(false)
	pool[1].setHealthy(true)
	pool[2].setHealthy(true)
	pool[0].countRequest(10)
	pool[1].countRequest(20)
	pool[2].countRequest(30)

	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	randomChoicePolicy := RandomChoiceSelection{Choose: 2}

	h := randomChoicePolicy.Select(pool, request, nil)

	if h == nil {
		t.Error("RandomChoicePolicy should not return nil")
	}

	if h == pool[0] {
		t.Error("RandomChoicePolicy should not choose pool[0]")
	}
}

func TestRandomChoicePolicyLeastLoaded(t *testing.T) {
	// when the number of available upstreams does not exceed the choose
	// count, all of them must be candidates, so the least-loaded one
	// must always be selected; the pool intentionally starts with an
	// unavailable upstream to verify that reservoir sampling counts
	// available upstreams rather than pool indices
	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(false)
	pool[1].setHealthy(true)
	pool[2].setHealthy(true)
	pool[1].countRequest(30)
	// pool[2] has no active requests

	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	randomChoicePolicy := RandomChoiceSelection{Choose: 2}

	for i := 0; i < 100; i++ {
		h := randomChoicePolicy.Select(pool, request, nil)
		if h != pool[2] {
			t.Fatalf("with 2 available upstreams and choose=2, the least-loaded upstream (pool[2]) must always be selected; got %v on iteration %d", h, i)
		}
	}
}

func TestCookieHashPolicy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	cookieHashPolicy := CookieHashSelection{}
	if err := cookieHashPolicy.Provision(ctx); err != nil {
		t.Errorf("Provision error: %v", err)
		t.FailNow()
	}

	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(true)
	pool[1].setHealthy(false)
	pool[2].setHealthy(false)
	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()

	h := cookieHashPolicy.Select(pool, request, w)
	cookieServer1 := w.Result().Cookies()[0]
	if cookieServer1 == nil {
		t.Fatal("cookieHashPolicy should set a cookie")
	}
	if cookieServer1.Name != "lb" {
		t.Error("cookieHashPolicy should set a cookie with name lb")
	}
	if cookieServer1.Secure {
		t.Error("cookieHashPolicy should set cookie Secure attribute to false when request is not secure")
	}
	if h != pool[0] {
		t.Error("Expected cookieHashPolicy host to be the first only available host.")
	}
	pool[1].setHealthy(true)
	pool[2].setHealthy(true)
	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()
	request.AddCookie(cookieServer1)
	h = cookieHashPolicy.Select(pool, request, w)
	if h != pool[0] {
		t.Error("Expected cookieHashPolicy host to stick to the first host (matching cookie).")
	}
	s := w.Result().Cookies()
	if len(s) != 0 {
		t.Error("Expected cookieHashPolicy to not set a new cookie.")
	}
	pool[0].setHealthy(false)
	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()
	request.AddCookie(cookieServer1)
	h = cookieHashPolicy.Select(pool, request, w)
	if h == pool[0] {
		t.Error("Expected cookieHashPolicy to select a new host.")
	}
	if w.Result().Cookies() == nil {
		t.Error("Expected cookieHashPolicy to set a new cookie.")
	}
}

func TestCookieHashPolicyWithSecureRequest(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	cookieHashPolicy := CookieHashSelection{}
	if err := cookieHashPolicy.Provision(ctx); err != nil {
		t.Errorf("Provision error: %v", err)
		t.FailNow()
	}

	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(true)
	pool[1].setHealthy(false)
	pool[2].setHealthy(false)

	// Create a test server that serves HTTPS requests
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := cookieHashPolicy.Select(pool, r, w)
		if h != pool[0] {
			t.Error("Expected cookieHashPolicy host to be the first only available host.")
		}
	}))
	defer ts.Close()

	// Make a new HTTPS request to the test server
	client := ts.Client()
	request, err := http.NewRequest(http.MethodGet, ts.URL+"/test", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	// Check if the cookie set is Secure and has SameSiteNone mode
	cookies := response.Cookies()
	if len(cookies) == 0 {
		t.Fatal("Expected a cookie to be set")
	}
	cookie := cookies[0]
	if !cookie.Secure {
		t.Error("Expected cookie Secure attribute to be true when request is secure")
	}
	if cookie.SameSite != http.SameSiteNoneMode {
		t.Error("Expected cookie SameSite attribute to be None when request is secure")
	}
}

func TestCookieHashPolicyWithFirstFallback(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	cookieHashPolicy := CookieHashSelection{
		FallbackRaw: caddyconfig.JSONModuleObject(FirstSelection{}, "policy", "first", nil),
	}
	if err := cookieHashPolicy.Provision(ctx); err != nil {
		t.Errorf("Provision error: %v", err)
		t.FailNow()
	}

	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(true)
	pool[1].setHealthy(true)
	pool[2].setHealthy(true)
	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()

	h := cookieHashPolicy.Select(pool, request, w)
	cookieServer1 := w.Result().Cookies()[0]
	if cookieServer1 == nil {
		t.Fatal("cookieHashPolicy should set a cookie")
	}
	if cookieServer1.Name != "lb" {
		t.Error("cookieHashPolicy should set a cookie with name lb")
	}
	if h != pool[0] {
		t.Errorf("Expected cookieHashPolicy host to be the first only available host, got %s", h)
	}
	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()
	request.AddCookie(cookieServer1)
	h = cookieHashPolicy.Select(pool, request, w)
	if h != pool[0] {
		t.Errorf("Expected cookieHashPolicy host to stick to the first host (matching cookie), got %s", h)
	}
	s := w.Result().Cookies()
	if len(s) != 0 {
		t.Error("Expected cookieHashPolicy to not set a new cookie.")
	}
	pool[0].setHealthy(false)
	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()
	request.AddCookie(cookieServer1)
	h = cookieHashPolicy.Select(pool, request, w)
	if h != pool[1] {
		t.Errorf("Expected cookieHashPolicy to select the next first available host, got %s", h)
	}
	if w.Result().Cookies() == nil {
		t.Error("Expected cookieHashPolicy to set a new cookie.")
	}
}

func TestCookieHashPolicyWithSecret(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	cookieHashPolicy := CookieHashSelection{Secret: "hunter2"}
	if err := cookieHashPolicy.Provision(ctx); err != nil {
		t.Errorf("Provision error: %v", err)
		t.FailNow()
	}

	pool := testPool()
	pool[0].Dial = "localhost:8080"
	pool[1].Dial = "localhost:8081"
	pool[2].Dial = "localhost:8082"
	pool[0].setHealthy(true)
	pool[1].setHealthy(true)
	pool[2].setHealthy(true)

	request := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()
	h := cookieHashPolicy.Select(pool, request, w)
	cookie := w.Result().Cookies()[0]

	// a matching cookie sticks to the same host
	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()
	request.AddCookie(cookie)
	if got := cookieHashPolicy.Select(pool, request, w); got != h {
		t.Errorf("Expected to stick to host %s, got %s", h, got)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("Expected no new cookie for a matching value")
	}

	// a tampered cookie value must not match any host and gets a fresh cookie
	request = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()
	request.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value[:len(cookie.Value)-1] + "0"})
	cookieHashPolicy.Select(pool, request, w)
	if len(w.Result().Cookies()) == 0 {
		t.Error("Expected a new cookie to be set for a non-matching value")
	}
}

func TestWeightedRoundRobinPolicyAvailableWeights(t *testing.T) {
	pool := testPool()
	pool[1].setHealthy(false)
	policy := WeightedRoundRobinSelection{Weights: []int{1, 8, 3}, totalWeight: 12}
	counts := make(map[*Upstream]int)
	for i := 0; i < 12; i++ {
		counts[policy.Select(pool, nil, nil)]++
	}
	if counts[pool[0]] != 3 || counts[pool[2]] != 9 || len(counts) != 2 {
		t.Fatalf("Expected a 1:3 distribution among available hosts, got %v", counts)
	}
}

func TestHashSelectionForwardsResponseWriterToFallback(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	cookieFallback := caddyconfig.JSONModuleObject(CookieHashSelection{
		FallbackRaw: caddyconfig.JSONModuleObject(FirstSelection{}, "policy", "first", nil),
	}, "policy", "cookie", nil)

	queryPolicy := &QueryHashSelection{
		Key:         "shard",
		FallbackRaw: cookieFallback,
	}
	if err := queryPolicy.Provision(ctx); err != nil {
		t.Fatalf("provisioning QueryHashSelection: %v", err)
	}

	headerPolicy := &HeaderHashSelection{
		Field:       "X-Tenant",
		FallbackRaw: cookieFallback,
	}
	if err := headerPolicy.Provision(ctx); err != nil {
		t.Fatalf("provisioning HeaderHashSelection: %v", err)
	}

	nestedPolicy := &HeaderHashSelection{
		Field: "X-Tenant",
		FallbackRaw: caddyconfig.JSONModuleObject(QueryHashSelection{
			Key:         "shard",
			FallbackRaw: cookieFallback,
		}, "policy", "query", nil),
	}
	if err := nestedPolicy.Provision(ctx); err != nil {
		t.Fatalf("provisioning nested HeaderHashSelection: %v", err)
	}

	for _, tc := range []struct {
		name       string
		selector   Selector
		target     string
		headers    map[string]string
		allDown    bool
		wantCookie bool
	}{
		{
			name:       "query missing falls back to cookie",
			selector:   queryPolicy,
			target:     "/test",
			wantCookie: true,
		},
		{
			name:       "query empty falls back to cookie",
			selector:   queryPolicy,
			target:     "/test?shard=",
			wantCookie: true,
		},
		{
			name:       "query present hashes without cookie fallback",
			selector:   queryPolicy,
			target:     "/test?shard=alpha",
			wantCookie: false,
		},
		{
			name:       "header missing falls back to cookie",
			selector:   headerPolicy,
			target:     "/test",
			wantCookie: true,
		},
		{
			name:       "header present hashes without cookie fallback",
			selector:   headerPolicy,
			target:     "/test",
			headers:    map[string]string{"X-Tenant": "acme"},
			wantCookie: false,
		},
		{
			name:       "nested header to query to cookie forwards writer",
			selector:   nestedPolicy,
			target:     "/test",
			wantCookie: true,
		},
		{
			name:       "fallback sets no cookie when all upstreams unavailable",
			selector:   headerPolicy,
			target:     "/test",
			allDown:    true,
			wantCookie: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := testPool()
			if tc.allDown {
				for _, u := range pool {
					u.setHealthy(false)
				}
			}

			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()

			got := tc.selector.Select(pool, req, rec)
			cookies := rec.Result().Cookies()

			if tc.allDown {
				if got != nil {
					t.Fatalf("expected nil upstream when all are unhealthy, got %v", got)
				}
				if len(cookies) != 0 {
					t.Fatalf("expected no cookies when no upstream is available, got %d", len(cookies))
				}
				return
			}

			if got == nil {
				t.Fatal("expected an available upstream, got nil")
			}
			if tc.wantCookie {
				if got != pool[0] {
					t.Errorf("expected fallback first upstream %s, got %s", pool[0], got)
				}
				if len(cookies) != 1 || cookies[0].Name != "lb" {
					t.Fatalf("expected one 'lb' cookie to be set, got %v", cookies)
				}
			} else if len(cookies) != 0 {
				t.Fatalf("expected no cookie to be set, got %v", cookies)
			}
		})
	}
}

func TestCookieHashPolicyMaxAge(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for i, tc := range []struct {
		maxAge  string
		expect  int
		wantErr bool
	}{
		{maxAge: "1s", expect: 1},
		{maxAge: "1h", expect: 3600},
		{maxAge: "500ms", wantErr: true},
		{maxAge: "0s", wantErr: true},
		{maxAge: "-1h", wantErr: true},
	} {
		var policy CookieHashSelection
		err := policy.UnmarshalCaddyfile(caddyfile.NewTestDispenser("cookie {\n\tmax_age " + tc.maxAge + "\n}"))
		if (err != nil) != tc.wantErr {
			t.Errorf("Test %d: wantErr=%v, got: %v", i, tc.wantErr, err)
		}
		if err != nil {
			continue
		}
		if err := policy.Provision(ctx); err != nil {
			t.Fatalf("Test %d: %v", i, err)
		}

		w := httptest.NewRecorder()
		policy.Select(testPool(), httptest.NewRequest(http.MethodGet, "/", nil), w)
		if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge != tc.expect {
			t.Errorf("Test %d: expected one cookie with Max-Age=%d, got %v", i, tc.expect, cookies)
		}
	}
}

// Clients would be sent to different upstreams if this changes.
func TestHashIsStable(t *testing.T) {
	const upstream = "10.0.0.1:8080"
	for _, key := range []string{"", "192.168.1.100", strings.Repeat("/long/key", 50)} {
		if got, want := hash(xxhash.New(), upstream, key), xxhash.Sum64String(upstream+key); got != want {
			t.Errorf("hash of %q and %q = %d, want %d", upstream, key, got, want)
		}
	}
}
