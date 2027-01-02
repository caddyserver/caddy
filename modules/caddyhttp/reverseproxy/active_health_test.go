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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
)

// newActiveHandler builds a minimal Handler with active health checks
// configured against addr, provisions its single upstream, and returns
// the handler, its upstream, and a cancel func the caller must defer.
func newActiveHandler(t *testing.T, addr, uri string, fails int) (*Handler, *Upstream, context.CancelFunc) {
	t.Helper()
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})

	eventsApp := new(caddyevents.App)
	if err := eventsApp.Provision(caddyCtx); err != nil {
		t.Fatalf("provisioning events app: %v", err)
	}

	u := &Upstream{Dial: addr}
	h := &Handler{
		ctx:       caddyCtx,
		logger:    zap.NewNop(),
		events:    eventsApp,
		Upstreams: UpstreamPool{u},
		HealthChecks: &HealthChecks{
			Active: &ActiveHealthChecks{
				URI:   uri,
				Fails: fails,
			},
		},
	}
	h.provisionUpstreams(UpstreamPool{u}, false)
	if err := h.HealthChecks.Active.Provision(caddyCtx, h); err != nil {
		t.Fatalf("provisioning active health checks: %v", err)
	}
	return h, u, cancel
}

// runActiveHealthCheck synchronously performs one active health check round
// for the handler's upstream (what doActiveHealthCheckForAllHosts does per
// tick, minus the goroutine).
func runActiveHealthCheck(t *testing.T, h *Handler, u *Upstream) {
	t.Helper()
	dialInfo, err := u.fillDialInfo(caddy.NewReplacer())
	if err != nil {
		t.Fatalf("filling dial info: %v", err)
	}
	if err := h.doActiveHealthCheck(dialInfo, dialInfo.Address, u.Dial, u); err != nil {
		t.Fatalf("active health check: %v", err)
	}
}

// drainHostsPool removes every entry from the global static host pool,
// deleting each exactly as many times as it was stored so the pool is
// empty for subsequent tests.
func drainHostsPool() {
	var keys []any
	hosts.Range(func(key, _ any) bool {
		keys = append(keys, key)
		return true
	})
	for _, key := range keys {
		if refs, ok := hosts.References(key); ok {
			for range refs {
				_, _ = hosts.Delete(key)
			}
		}
	}
}

// TestActiveHealthChecksSameAddressDifferentChecksAreIndependent is a
// regression test for https://github.com/caddyserver/caddy/issues/7870:
// two handlers that dial the same upstream address but run different
// active health checks (different health_uri) must keep independent
// health state. Before the fix, the consecutive pass/fail counters lived
// on the Host, which is shared by dial address, so both checkers mutated
// the same counters: one vhost's failing probes could push the other
// vhost's upstream over its own fails threshold and knock it out of that
// vhost's data path.
func TestActiveHealthChecksSameAddressDifferentChecksAreIndependent(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	// one backend node serving two vhosts: vhost A's health endpoint is
	// down, vhost B's is up (except for one transient failure below)
	var vhostBUp atomic.Bool
	vhostBUp.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vhost-a/health":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/vhost-b/health":
			if vhostBUp.Load() {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	hA, uA, cancelA := newActiveHandler(t, addr, "/vhost-a/health", 5)
	defer cancelA()
	hB, uB, cancelB := newActiveHandler(t, addr, "/vhost-b/health", 3)
	defer cancelB()

	// vhost A's checker observes two consecutive failures — below its own
	// fails=5 threshold, so these must affect no one's health status
	runActiveHealthCheck(t, hA, uA)
	runActiveHealthCheck(t, hA, uA)

	// vhost B's checker observes a single transient failure; B tolerates
	// up to fails=3 consecutive failures, so it must remain healthy
	vhostBUp.Store(false)
	runActiveHealthCheck(t, hB, uB)

	if !uA.Healthy() {
		t.Errorf("vhost A's upstream should still be healthy after 2 of 5 tolerated failures")
	}
	if !uB.Healthy() {
		t.Errorf("vhost B's upstream was marked unhealthy after a single failed probe (fails=3); " +
			"its health state was polluted by vhost A's health check against the same address")
	}
}

// TestActiveHealthCheckBodyKeepsUnknownPlaceholders is a regression test for
// https://github.com/caddyserver/caddy/issues/7021: an active health check
// body is user-supplied and is commonly JSON, so its braces must not be read
// as placeholders and blanked. Only globals are available to this replacer, so
// replacing everything sent an empty body for any JSON health_request_body.
func TestActiveHealthCheckBodyKeepsUnknownPlaceholders(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	const jsonBody = `{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}`

	var gotBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading request body: %v", err)
		}
		gotBody.Store(string(body))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	h, u, cancel := newActiveHandler(t, addr, "/health", 1)
	defer cancel()

	h.HealthChecks.Active.Body = jsonBody

	runActiveHealthCheck(t, h, u)

	if got, want := gotBody.Load(), jsonBody; got != want {
		t.Errorf("health check body = %q, want %q", got, want)
	}
}

// TestActiveHealthCheckBodyStillReplacesKnownPlaceholders guards the other
// direction: switching to ReplaceKnown must not stop real placeholders from
// being replaced.
func TestActiveHealthCheckBodyStillReplacesKnownPlaceholders(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	t.Setenv("CADDY_TEST_HEALTH_TOKEN", "s3cret")

	var gotBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading request body: %v", err)
		}
		gotBody.Store(string(body))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	h, u, cancel := newActiveHandler(t, addr, "/health", 1)
	defer cancel()

	h.HealthChecks.Active.Body = `{"token":"{env.CADDY_TEST_HEALTH_TOKEN}"}`

	runActiveHealthCheck(t, h, u)

	if got, want := gotBody.Load(), `{"token":"s3cret"}`; got != want {
		t.Errorf("health check body = %q, want %q", got, want)
	}
}

// schemeRecordingTransport keeps HTTPTransport's health check scheme
// override but answers every request itself, recording the URL used.
type schemeRecordingTransport struct {
	HTTPTransport
	got atomic.Value // string
}

func (rt *schemeRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.got.Store(req.URL.Scheme + "://" + req.URL.Host)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
}

// TestActiveHealthCheckSchemeUsesHealthCheckPort checks that tls_except_ports
// is applied to the port the active health check connects to, so a
// health_upstream or health_port on an excepted port is checked over plain
// HTTP even though the upstream itself uses TLS.
func TestActiveHealthCheckSchemeUsesHealthCheckPort(t *testing.T) {
	for _, tc := range []struct {
		name           string
		healthUpstream string
		healthPort     int
		want           string
	}{
		{name: "upstream port", want: "https://127.0.0.1:8443"},
		{name: "health_upstream on excepted port", healthUpstream: "127.0.0.1:8080", want: "http://127.0.0.1:8080"},
		{name: "health_upstream on TLS port", healthUpstream: "127.0.0.1:9443", want: "https://127.0.0.1:9443"},
		{name: "health_port on excepted port", healthPort: 8080, want: "http://127.0.0.1:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, u, cancel := newActiveHandler(t, "127.0.0.1:8443", "/health", 1)
			defer cancel()
			defer drainHostsPool()

			rt := &schemeRecordingTransport{HTTPTransport: HTTPTransport{TLS: &TLSConfig{ExceptPorts: []string{"8080"}}}}
			h.Transport = rt
			h.HealthChecks.Active.httpClient.Transport = rt
			h.HealthChecks.Active.Upstream = tc.healthUpstream
			h.HealthChecks.Active.Port = tc.healthPort

			hostAddr := u.Dial
			if tc.healthPort != 0 {
				hostAddr = "127.0.0.1:8080" // what doActiveHealthCheckForAllHosts passes
			}
			dialInfo, err := u.fillDialInfo(caddy.NewReplacer())
			if err != nil {
				t.Fatal(err)
			}
			if err := h.doActiveHealthCheck(dialInfo, hostAddr, u.Dial, u); err != nil {
				t.Fatalf("active health check: %v", err)
			}
			if got, _ := rt.got.Load().(string); got != tc.want {
				t.Errorf("health check URL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestActiveHealthCheckURIPreservesEscapedPathAndQuery(t *testing.T) {
	for _, tc := range []struct {
		name string
		uri  string
		want string
	}{
		{name: "escaped slash with query", uri: "/ready/a%2Fb?x=1", want: "/ready/a%2Fb?x=1"},
		{name: "lowercase escaped slash", uri: "/ready/a%2fb", want: "/ready/a%2fb"},
		{name: "explicit empty query", uri: "/ready?", want: "/ready?"},
		{name: "escaped slash with empty query", uri: "/ready/a%2Fb?", want: "/ready/a%2Fb?"},
		{name: "bare empty query", uri: "?", want: "/?"},
		{name: "encoded space", uri: "/ready%20now", want: "/ready%20now"},
		{name: "plain path", uri: "/ready/a/b", want: "/ready/a/b"},
		{name: "escaped query value", uri: "/ready?x=a%2Fb", want: "/ready?x=a%2Fb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetDynamicHosts()
			defer drainHostsPool()

			var gotURI atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotURI.Store(r.RequestURI)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			addr := strings.TrimPrefix(srv.URL, "http://")
			h, u, cancel := newActiveHandler(t, addr, tc.uri, 1)
			defer cancel()

			runActiveHealthCheck(t, h, u)

			if got, _ := gotURI.Load().(string); got != tc.want {
				t.Errorf("health check RequestURI = %q, want %q", got, tc.want)
			}
		})
	}
}

type eventRecorder struct{ events []caddy.Event }

func (er *eventRecorder) Handle(_ context.Context, e caddy.Event) error {
	er.events = append(er.events, e)
	return nil
}

func TestActiveHealthEventsIncludeAddr(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	// for unix sockets, the host is only a stand-in
	const addr = "unix//run/app.sock"
	host := srv.Listener.Addr().String()
	h, u, cancel := newActiveHandler(t, addr, "/health", 1)
	defer cancel()
	rec := new(eventRecorder)
	if err := h.events.Subscribe(&caddyevents.Subscription{Handlers: []caddyevents.Handler{rec}}); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		status int32
		event  string
	}{
		{http.StatusInternalServerError, "unhealthy"},
		{http.StatusOK, "healthy"},
	} {
		status.Store(tc.status)
		if err := h.doActiveHealthCheck(DialInfo{}, host, addr, u); err != nil {
			t.Fatal(err)
		}
		if len(rec.events) != i+1 {
			t.Fatalf("got %d events, want %d", len(rec.events), i+1)
		}
		e := rec.events[i]
		if e.Name() != tc.event || e.Data["host"] != host || e.Data["addr"] != addr {
			t.Errorf("got event %s with %v, want %s with host %s and addr %s", e.Name(), e.Data, tc.event, host, addr)
		}
	}
}

func TestActiveHealthCheckLogs(t *testing.T) {
	defer drainHostsPool()

	body := strings.Repeat("x", 300)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer backend.Close()

	addr := backend.Listener.Addr().String()
	h, u, cancel := newActiveHandler(t, addr, "/health?full", 1)
	defer cancel()
	h.HealthChecks.Active.Headers = http.Header{"Host": {"example.com"}, "X-Key": {"secret"}}
	h.HealthChecks.Active.bodyRegexp = regexp.MustCompile("ok")
	core, logs := observer.New(zapcore.DebugLevel)
	h.HealthChecks.Active.logger = zap.New(core)

	runActiveHealthCheck(t, h, u)
	if logs.Len() != 1 {
		t.Fatalf("expected 1 log entry, got %v", logs.All())
	}
	expected := map[string]any{
		"upstream":    addr,
		"request":     map[string]any{"method": "GET", "url": "http://" + addr + "/health?full", "host": "example.com"},
		"host":        addr,
		"body_length": int64(300),
		"body":        body[:256],
	}
	if actual := logs.All()[0].ContextMap(); !reflect.DeepEqual(actual, expected) {
		t.Errorf("expected %v, got %v", expected, actual)
	}
}

func TestActiveHealthCheckFollowsSameOriginRedirect(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	var readyHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			http.Redirect(w, r, "/ready", http.StatusFound)
			return
		}
		if r.URL.Path != "/ready" {
			t.Errorf("redirect path = %q, want /ready", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		readyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	h, u, cancel := newActiveHandler(t, addr, "/health", 1)
	defer cancel()
	h.HealthChecks.Active.FollowRedirects = true

	runActiveHealthCheck(t, h, u)

	if !u.Healthy() {
		t.Error("same-origin redirect marked the upstream unhealthy")
	}
	if got := readyHits.Load(); got != 1 {
		t.Errorf("redirect target requests = %d, want 1", got)
	}
}

func TestActiveHealthCheckRejectsCrossOriginRedirect(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	var sameOriginHits, targetHits, misdirectedHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if token := r.Header.Get("X-Health-Token"); token != "" {
			t.Errorf("cross-origin redirect forwarded health token %q", token)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			http.Redirect(w, r, "/redirect", http.StatusFound)
			return
		case "/redirect":
			sameOriginHits.Add(1)
			http.Redirect(w, r, target.URL+"/ready", http.StatusFound)
			return
		}
		misdirectedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	addr := strings.TrimPrefix(origin.URL, "http://")

	h, u, cancel := newActiveHandler(t, addr, "/health", 1)
	defer cancel()
	transport := new(HTTPTransport)
	if err := transport.Provision(h.ctx); err != nil {
		t.Fatalf("provisioning HTTP transport: %v", err)
	}
	defer transport.Cleanup()
	transport.Transport.Proxy = nil
	h.HealthChecks.Active.httpClient.Transport = transport
	h.HealthChecks.Active.FollowRedirects = true
	h.HealthChecks.Active.Headers = http.Header{"X-Health-Token": {"secret"}}

	runActiveHealthCheck(t, h, u)

	if u.Healthy() {
		t.Error("cross-origin redirect left the upstream healthy")
	}
	if got := sameOriginHits.Load(); got != 1 {
		t.Errorf("same-origin redirect requests = %d, want 1", got)
	}
	if got := targetHits.Load(); got != 0 {
		t.Errorf("cross-origin redirect target requests = %d, want 0", got)
	}
	if got := misdirectedHits.Load(); got != 0 {
		t.Errorf("redirect requests sent to the original backend = %d, want 0", got)
	}
}

// The backend can redirect to its own name if that name is the configured Host header.
func TestActiveHealthCheckFollowsRedirectToConfiguredHost(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "app.example.com" {
			t.Errorf("host = %q, want app.example.com", r.Host)
		}
		if r.URL.Path == "/health" {
			http.Redirect(w, r, "http://app.example.com/ready", http.StatusFound)
		}
	}))
	defer srv.Close()

	h, u, cancel := newActiveHandler(t, strings.TrimPrefix(srv.URL, "http://"), "/health", 1)
	defer cancel()
	h.HealthChecks.Active.FollowRedirects = true
	h.HealthChecks.Active.Headers = http.Header{"Host": {"app.example.com"}}

	runActiveHealthCheck(t, h, u)

	if !u.Healthy() {
		t.Error("redirect to the configured Host marked the upstream unhealthy")
	}
}

func TestActiveHealthCheckLimitsRedirects(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/health", http.StatusFound)
	}))
	defer srv.Close()

	h, u, cancel := newActiveHandler(t, strings.TrimPrefix(srv.URL, "http://"), "/health", 1)
	defer cancel()
	h.HealthChecks.Active.FollowRedirects = true

	runActiveHealthCheck(t, h, u)

	if u.Healthy() {
		t.Error("redirect loop left the upstream healthy")
	}
	if got := hits.Load(); got != 10 {
		t.Errorf("requests = %d, want 10", got)
	}
}

func TestSameURLOrigin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		first  string
		second string
		want   bool
	}{
		{name: "same origin", first: "http://example.com/path", second: "http://example.com/other", want: true},
		{name: "host case", first: "http://EXAMPLE.com", second: "http://example.com", want: true},
		{name: "implicit HTTP port", first: "http://example.com", second: "http://example.com:80", want: true},
		{name: "implicit HTTPS port", first: "https://example.com", second: "https://example.com:443", want: true},
		{name: "IPv6", first: "http://[::1]", second: "http://[::1]:80", want: true},
		{name: "different scheme", first: "http://example.com", second: "https://example.com"},
		{name: "different host", first: "http://example.com", second: "http://other.example.com"},
		{name: "different port", first: "http://example.com:80", second: "http://example.com:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, err := url.Parse(tc.first)
			if err != nil {
				t.Fatal(err)
			}
			second, err := url.Parse(tc.second)
			if err != nil {
				t.Fatal(err)
			}
			if got := sameURLOrigin(first, second); got != tc.want {
				t.Errorf("sameURLOrigin(%q, %q) = %t, want %t", tc.first, tc.second, got, tc.want)
			}
		})
	}
}

func TestActiveHealthCheckLogFields(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer backend.Close()

	defer drainHostsPool()
	h, u, cancel := newActiveHandler(t, backend.Listener.Addr().String(), "/health", 1)
	defer cancel()

	core, logs := observer.New(zapcore.InfoLevel)
	h.logger = zap.New(core)
	h.HealthChecks.Active.LogFields = map[string]string{"service_name": "demo", "route_id": "demo-route"}
	caddyCtx, cancelProvision := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancelProvision()
	if err := h.HealthChecks.Active.Provision(caddyCtx, h); err != nil {
		t.Fatal(err)
	}
	runActiveHealthCheck(t, h, u)

	entries := logs.FilterLoggerName("health_checker.active").AllUntimed()
	if len(entries) == 0 {
		t.Fatal("expected the failed health check to be logged")
	}
	for _, entry := range entries {
		fields := entry.ContextMap()
		if fields["service_name"] != "demo" || fields["route_id"] != "demo-route" {
			t.Errorf("expected custom fields in log %q, got %v", entry.Message, fields)
		}
	}
}
