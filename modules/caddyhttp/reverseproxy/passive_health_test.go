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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type recordCB struct {
	status int
	lat    time.Duration
	n      int
}

func (c *recordCB) OK() bool { return true }

func (c *recordCB) RecordMetric(statusCode int, latency time.Duration) {
	c.status = statusCode
	c.lat = latency
	c.n++
}

func TestRecordUpstreamRoundTrip(t *testing.T) {
	h, cancel := newPassiveHandler(t, 1, time.Minute)
	defer cancel()
	h.HealthChecks.Passive.UnhealthyLatency = caddy.Duration(time.Millisecond)
	u, cleanup := provisionedStaticUpstream(t, h, "127.0.0.1:9")
	defer cleanup()
	cb := &recordCB{}
	u.cb = cb

	repl := caddy.NewReplacer()
	lat := 5 * time.Millisecond
	h.recordUpstreamRoundTrip(DialInfo{Upstream: u}, repl, 200, lat)

	if cb.n != 1 || cb.status != 200 {
		t.Errorf("circuit breaker RecordMetric calls=%d status=%d, want 1 / 200", cb.n, cb.status)
	}
	if cb.lat != lat {
		t.Errorf("circuit breaker latency = %v, want %v", cb.lat, lat)
	}
	if got := u.Fails(); got != 1 {
		t.Errorf("passive fails = %d, want 1 (unhealthy latency)", got)
	}
	if got := u.Host.Fails(); got != 0 {
		t.Errorf("shared host fails = %d, want 0 (unhealthy latency is handler-scoped)", got)
	}
	got, _ := repl.Get("http.reverse_proxy.upstream.latency")
	if got != lat {
		t.Errorf("latency placeholder = %v, want %v", got, lat)
	}
}

// newPassiveHandler builds a minimal Handler with passive health checks
// configured and a live caddy.Context so the fail-forgetter goroutine can
// be cancelled cleanly. The caller must call cancel() when done.
func newPassiveHandler(t *testing.T, maxFails int, failDuration time.Duration) (*Handler, context.CancelFunc) {
	t.Helper()
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	h := &Handler{
		ctx: caddyCtx,
		HealthChecks: &HealthChecks{
			Passive: &PassiveHealthChecks{
				MaxFails:     maxFails,
				FailDuration: caddy.Duration(failDuration),
			},
		},
	}
	return h, cancel
}

// provisionedStaticUpstream creates a static upstream, registers it in the
// UsagePool, and returns a cleanup func that removes it from the pool.
func provisionedStaticUpstream(t *testing.T, h *Handler, addr string) (*Upstream, func()) {
	t.Helper()
	u := &Upstream{Dial: addr}
	h.provisionUpstream(u, false)
	return u, func() { _, _ = hosts.Delete(addr) }
}

// provisionedDynamicUpstream creates a dynamic upstream, registers it in
// dynamicHosts, and returns a cleanup func that removes it.
func provisionedDynamicUpstream(t *testing.T, h *Handler, addr string) (*Upstream, func()) {
	t.Helper()
	u := &Upstream{Dial: addr}
	h.provisionUpstream(u, true)
	return u, func() {
		dynamicHostsMu.Lock()
		delete(dynamicHosts, addr)
		dynamicHostsMu.Unlock()
	}
}

// --- countFailure behaviour ---

// TestCountFailureNoopWhenNoHealthChecks verifies that countFailure is a no-op
// when HealthChecks is nil.
func TestCountFailureNoopWhenNoHealthChecks(t *testing.T) {
	resetDynamicHosts()
	h := &Handler{}
	u := &Upstream{Dial: "10.1.0.1:80", Host: new(Host)}

	h.countFailure(u)

	if u.Host.Fails() != 0 {
		t.Errorf("expected 0 fails with no HealthChecks config, got %d", u.Host.Fails())
	}
}

// TestCountFailureNoopWhenZeroDuration verifies that countFailure is a no-op
// when FailDuration is 0 (the zero value disables passive checks).
func TestCountFailureNoopWhenZeroDuration(t *testing.T) {
	resetDynamicHosts()
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	h := &Handler{
		ctx: caddyCtx,
		HealthChecks: &HealthChecks{
			Passive: &PassiveHealthChecks{MaxFails: 1, FailDuration: 0},
		},
	}
	u := &Upstream{Dial: "10.1.0.2:80", Host: new(Host)}

	h.countFailure(u)

	if u.Host.Fails() != 0 {
		t.Errorf("expected 0 fails with zero FailDuration, got %d", u.Host.Fails())
	}
}

// TestCountFailureIncrementsCount verifies that countFailure increments the
// fail count on the upstream's Host.
func TestCountFailureIncrementsCount(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()
	u := &Upstream{Dial: "10.1.0.3:80", Host: new(Host)}

	h.countFailure(u)

	if u.Host.Fails() != 1 {
		t.Errorf("expected 1 fail after countFailure, got %d", u.Host.Fails())
	}
}

// TestCountFailureDecrementsAfterDuration verifies that the fail count is
// decremented back after FailDuration elapses.
func TestCountFailureDecrementsAfterDuration(t *testing.T) {
	resetDynamicHosts()
	const failDuration = 50 * time.Millisecond
	h, cancel := newPassiveHandler(t, 2, failDuration)
	defer cancel()
	u := &Upstream{Dial: "10.1.0.4:80", Host: new(Host)}

	h.countFailure(u)
	if u.Host.Fails() != 1 {
		t.Fatalf("expected 1 fail immediately after countFailure, got %d", u.Host.Fails())
	}

	// Wait long enough for the forgetter goroutine to fire.
	time.Sleep(3 * failDuration)

	if u.Host.Fails() != 0 {
		t.Errorf("expected fail count to return to 0 after FailDuration, got %d", u.Host.Fails())
	}
}

// TestCountFailureCancelledContextForgets verifies that cancelling the handler
// context (simulating a config unload) also triggers the forgetter to run,
// decrementing the fail count.
func TestCountFailureCancelledContextForgets(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Hour) // very long duration
	u := &Upstream{Dial: "10.1.0.5:80", Host: new(Host)}

	h.countFailure(u)
	if u.Host.Fails() != 1 {
		t.Fatalf("expected 1 fail immediately after countFailure, got %d", u.Host.Fails())
	}

	// Cancelling the context should cause the forgetter goroutine to exit and
	// decrement the count.
	cancel()
	time.Sleep(50 * time.Millisecond)

	if u.Host.Fails() != 0 {
		t.Errorf("expected fail count to be decremented after context cancel, got %d", u.Host.Fails())
	}
}

// --- static upstream passive health check ---

// TestStaticUpstreamHealthyWithNoFailures verifies that a static upstream with
// no recorded failures is considered healthy.
func TestStaticUpstreamHealthyWithNoFailures(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()

	u, cleanup := provisionedStaticUpstream(t, h, "10.2.0.1:80")
	defer cleanup()

	if !u.Healthy() {
		t.Error("upstream with no failures should be healthy")
	}
}

// TestStaticUpstreamUnhealthyAtMaxFails verifies that a static upstream is
// marked unhealthy once its fail count reaches MaxFails.
func TestStaticUpstreamUnhealthyAtMaxFails(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()

	u, cleanup := provisionedStaticUpstream(t, h, "10.2.0.2:80")
	defer cleanup()

	h.countFailure(u)
	if !u.Healthy() {
		t.Error("upstream should still be healthy after 1 of 2 allowed failures")
	}

	h.countFailure(u)
	if u.Healthy() {
		t.Error("upstream should be unhealthy after reaching MaxFails=2")
	}
}

// TestStaticUpstreamRecoversAfterFailDuration verifies that a static upstream
// returns to healthy once its failures expire.
func TestStaticUpstreamRecoversAfterFailDuration(t *testing.T) {
	resetDynamicHosts()
	const failDuration = 50 * time.Millisecond
	h, cancel := newPassiveHandler(t, 1, failDuration)
	defer cancel()

	u, cleanup := provisionedStaticUpstream(t, h, "10.2.0.3:80")
	defer cleanup()

	h.countFailure(u)
	if u.Healthy() {
		t.Fatal("upstream should be unhealthy immediately after MaxFails failure")
	}

	time.Sleep(3 * failDuration)

	if !u.Healthy() {
		t.Errorf("upstream should recover to healthy after FailDuration, Fails=%d", u.Host.Fails())
	}
}

// TestStaticUpstreamHealthPersistedAcrossReprovisioning verifies that static
// upstreams share a Host via the UsagePool, so a second call to provisionUpstream
// for the same address (as happens on config reload) sees the accumulated state.
func TestStaticUpstreamHealthPersistedAcrossReprovisioning(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()

	u1, cleanup1 := provisionedStaticUpstream(t, h, "10.2.0.4:80")
	defer cleanup1()

	h.countFailure(u1)
	h.countFailure(u1)

	// Simulate a second handler instance referencing the same upstream
	// (e.g. after a config reload that keeps the same backend address).
	u2, cleanup2 := provisionedStaticUpstream(t, h, "10.2.0.4:80")
	defer cleanup2()

	if u1.Host != u2.Host {
		t.Fatal("expected both Upstream structs to share the same *Host via UsagePool")
	}
	if u2.Healthy() {
		t.Error("re-provisioned upstream should still see the prior fail count and be unhealthy")
	}
}

// --- dynamic upstream passive health check ---

// TestDynamicUpstreamHealthyWithNoFailures verifies that a freshly provisioned
// dynamic upstream is healthy.
func TestDynamicUpstreamHealthyWithNoFailures(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()

	u, cleanup := provisionedDynamicUpstream(t, h, "10.3.0.1:80")
	defer cleanup()

	if !u.Healthy() {
		t.Error("dynamic upstream with no failures should be healthy")
	}
}

// TestDynamicUpstreamUnhealthyAtMaxFails verifies that a dynamic upstream is
// marked unhealthy once its fail count reaches MaxFails.
func TestDynamicUpstreamUnhealthyAtMaxFails(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()

	u, cleanup := provisionedDynamicUpstream(t, h, "10.3.0.2:80")
	defer cleanup()

	h.countFailure(u)
	if !u.Healthy() {
		t.Error("dynamic upstream should still be healthy after 1 of 2 allowed failures")
	}

	h.countFailure(u)
	if u.Healthy() {
		t.Error("dynamic upstream should be unhealthy after reaching MaxFails=2")
	}
}

// TestDynamicUpstreamFailCountPersistedBetweenRequests is the core regression
// test: it simulates two sequential (non-concurrent) requests to the same
// dynamic upstream. Before the fix, the UsagePool entry would be deleted
// between requests, wiping the fail count. Now it should survive.
func TestDynamicUpstreamFailCountPersistedBetweenRequests(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 2, time.Minute)
	defer cancel()

	// --- first request ---
	u1 := &Upstream{Dial: "10.3.0.3:80"}
	h.provisionUpstream(u1, true)
	h.countFailure(u1)

	if u1.Host.Fails() != 1 {
		t.Fatalf("expected 1 fail after first request, got %d", u1.Host.Fails())
	}

	// Simulate end of first request: no delete from any pool (key difference
	// vs. the old behaviour where hosts.Delete was deferred).

	// --- second request: brand-new *Upstream struct, same dial address ---
	u2 := &Upstream{Dial: "10.3.0.3:80"}
	h.provisionUpstream(u2, true)

	if u1.Host != u2.Host {
		t.Fatal("expected both requests to share the same *Host pointer from dynamicHosts")
	}
	if u2.Host.Fails() != 1 {
		t.Errorf("expected fail count to persist across requests, got %d", u2.Host.Fails())
	}

	// A second failure now tips it over MaxFails=2.
	h.countFailure(u2)
	if u2.Healthy() {
		t.Error("upstream should be unhealthy after accumulated failures across requests")
	}

	// Cleanup.
	dynamicHostsMu.Lock()
	delete(dynamicHosts, "10.3.0.3:80")
	dynamicHostsMu.Unlock()
}

// TestDynamicUpstreamRecoveryAfterFailDuration verifies that a dynamic
// upstream's fail count expires and it returns to healthy.
func TestDynamicUpstreamRecoveryAfterFailDuration(t *testing.T) {
	resetDynamicHosts()
	const failDuration = 50 * time.Millisecond
	h, cancel := newPassiveHandler(t, 1, failDuration)
	defer cancel()

	u, cleanup := provisionedDynamicUpstream(t, h, "10.3.0.4:80")
	defer cleanup()

	h.countFailure(u)
	if u.Healthy() {
		t.Fatal("upstream should be unhealthy immediately after MaxFails failure")
	}

	time.Sleep(3 * failDuration)

	// Re-provision (as a new request would) to get fresh *Upstream with policy set.
	u2 := &Upstream{Dial: "10.3.0.4:80"}
	h.provisionUpstream(u2, true)

	if !u2.Healthy() {
		t.Errorf("dynamic upstream should recover to healthy after FailDuration, Fails=%d", u2.Host.Fails())
	}
}

// TestDynamicUpstreamMaxRequestsFromUnhealthyRequestCount verifies that
// UnhealthyRequestCount is copied into MaxRequests so Full() works correctly.
func TestDynamicUpstreamMaxRequestsFromUnhealthyRequestCount(t *testing.T) {
	resetDynamicHosts()
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	h := &Handler{
		ctx: caddyCtx,
		HealthChecks: &HealthChecks{
			Passive: &PassiveHealthChecks{
				UnhealthyRequestCount: 3,
			},
		},
	}

	u, cleanup := provisionedDynamicUpstream(t, h, "10.3.0.5:80")
	defer cleanup()

	if u.MaxRequests != 3 {
		t.Errorf("expected MaxRequests=3 from UnhealthyRequestCount, got %d", u.MaxRequests)
	}

	// Should not be full with fewer requests than the limit.
	_ = u.Host.countRequest(2)
	if u.Full() {
		t.Error("upstream should not be full with 2 of 3 allowed requests")
	}

	_ = u.Host.countRequest(1)
	if !u.Full() {
		t.Error("upstream should be full at UnhealthyRequestCount concurrent requests")
	}
}

// --- per-handler isolation of response-based passive health checks ---

// waitFor polls cond until it returns true or timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// TestPassiveResponseFailuresIsolatedBetweenHandlers verifies that response-based
// passive failures (unhealthy_status and unhealthy_latency) are isolated per
// handler even when two handlers share the same upstream dial address and *Host.
func TestPassiveResponseFailuresIsolatedBetweenHandlers(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	const failDuration = 50 * time.Millisecond
	hA, cancelA := newPassiveHandler(t, 2, failDuration)
	defer cancelA()
	hA.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}
	hA.HealthChecks.Passive.UnhealthyLatency = caddy.Duration(time.Millisecond)

	hB, cancelB := newPassiveHandler(t, 2, failDuration)
	defer cancelB()
	hB.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}

	const addr = "10.4.0.1:80"
	uA, cleanupA := provisionedStaticUpstream(t, hA, addr)
	defer cleanupA()
	uB, cleanupB := provisionedStaticUpstream(t, hB, addr)
	defer cleanupB()

	if uA.Host != uB.Host {
		t.Fatal("expected both handlers to share the same *Host via UsagePool")
	}

	repl := caddy.NewReplacer()
	// Two 502 responses on handler A push A over MaxFails=2.
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA}, repl, http.StatusBadGateway, 0)
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA}, repl, http.StatusBadGateway, 0)

	if uA.Healthy() {
		t.Error("handler A upstream should be unhealthy after 2 unhealthy_status responses")
	}
	if got := uA.Fails(); got != 2 {
		t.Errorf("handler A fails = %d, want 2", got)
	}
	if !uB.Healthy() {
		t.Error("handler B upstream was marked unhealthy by handler A's unhealthy_status responses")
	}
	if got := uB.Fails(); got != 0 {
		t.Errorf("handler B fails = %d, want 0", got)
	}
	if got := uB.Host.Fails(); got != 0 {
		t.Errorf("shared host fails = %d, want 0", got)
	}

	// After FailDuration, handler A's strikes expire and it recovers.
	if !waitFor(t, 2*time.Second, func() bool { return uA.Healthy() && uA.Fails() == 0 }) {
		t.Fatalf("handler A did not recover after FailDuration, healthy=%v fails=%d", uA.Healthy(), uA.Fails())
	}

	// UnhealthyLatency strikes on handler A must likewise stay isolated from handler B.
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA}, repl, http.StatusOK, 5*time.Millisecond)
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA}, repl, http.StatusOK, 5*time.Millisecond)

	if uA.Healthy() {
		t.Error("handler A upstream should be unhealthy after 2 unhealthy_latency responses")
	}
	if !uB.Healthy() {
		t.Error("handler B upstream was marked unhealthy by handler A's unhealthy_latency responses")
	}
}

// TestPassiveTransportFailuresStillSharedBetweenHandlers verifies that
// transport/dial failures still count on the shared Host across handlers, and
// combine with a handler's own response-based failures against MaxFails.
func TestPassiveTransportFailuresStillSharedBetweenHandlers(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	hA, cancelA := newPassiveHandler(t, 2, time.Minute)
	defer cancelA()
	hA.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}

	hB, cancelB := newPassiveHandler(t, 2, time.Minute)
	defer cancelB()

	const addr = "10.4.0.2:80"
	uA, cleanupA := provisionedStaticUpstream(t, hA, addr)
	defer cleanupA()
	uB, cleanupB := provisionedStaticUpstream(t, hB, addr)
	defer cleanupB()

	// One transport failure on A is visible to both A and B.
	hA.countFailure(uA)
	if got := uB.Fails(); got != 1 {
		t.Fatalf("handler B fails = %d, want 1 after shared transport failure", got)
	}

	// One 502 response on A combines with the transport failure to trip A (1+1 >= 2),
	// while B still sees only the single transport failure and remains healthy.
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA}, caddy.NewReplacer(), http.StatusBadGateway, 0)
	if uA.Healthy() {
		t.Error("handler A should be unhealthy with 1 transport + 1 response failure (MaxFails=2)")
	}
	if !uB.Healthy() {
		t.Error("handler B should stay healthy with only 1 transport failure (MaxFails=2)")
	}

	// A second transport failure marks B unhealthy too.
	hA.countFailure(uA)
	if uB.Healthy() {
		t.Error("handler B should be unhealthy after 2 shared transport failures")
	}
}

// TestDynamicUpstreamResponseFailuresIsolatedAndPersisted verifies that
// response-based passive failures on dynamic upstreams persist across sequential
// requests for the same handler, stay isolated from other handlers dialing the
// same address, and clean up their map entries once FailDuration elapses.
func TestDynamicUpstreamResponseFailuresIsolatedAndPersisted(t *testing.T) {
	resetDynamicHosts()

	const failDuration = 50 * time.Millisecond
	hA, cancelA := newPassiveHandler(t, 2, failDuration)
	defer cancelA()
	hA.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}

	hB, cancelB := newPassiveHandler(t, 2, failDuration)
	defer cancelB()
	hB.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}

	const addr = "10.4.0.3:80"
	repl := caddy.NewReplacer()

	// Request 1 on handler A: one 502.
	uA1, cleanupA1 := provisionedDynamicUpstream(t, hA, addr)
	defer cleanupA1()
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA1}, repl, http.StatusBadGateway, 0)

	// Request 2 on handler A: fresh *Upstream struct still sees fail #1, records fail #2.
	uA2 := &Upstream{Dial: addr}
	hA.provisionUpstream(uA2, true)
	if got := uA2.Fails(); got != 1 {
		t.Fatalf("handler A second request fails = %d, want 1", got)
	}
	hA.recordUpstreamRoundTrip(DialInfo{Upstream: uA2}, repl, http.StatusBadGateway, 0)

	// Request 3 on handler A: fresh *Upstream struct is now unhealthy.
	uA3 := &Upstream{Dial: addr}
	hA.provisionUpstream(uA3, true)
	if uA3.Healthy() {
		t.Error("handler A dynamic upstream should be unhealthy after 2 502 responses")
	}

	// Sibling handler B dialing the exact same address remains healthy.
	uB := &Upstream{Dial: addr}
	hB.provisionUpstream(uB, true)
	if !uB.Healthy() || uB.Fails() != 0 {
		t.Errorf("handler B dynamic upstream polluted by handler A: healthy=%v fails=%d", uB.Healthy(), uB.Fails())
	}

	// After FailDuration, handler A recovers and cleans up its map entry.
	if !waitFor(t, 2*time.Second, func() bool {
		u := &Upstream{Dial: addr}
		hA.provisionUpstream(u, true)
		return u.Healthy() && u.Fails() == 0
	}) {
		t.Fatalf("handler A dynamic upstream did not recover after FailDuration")
	}
	hA.HealthChecks.Passive.dynamicFailsMu.RLock()
	remaining := len(hA.HealthChecks.Passive.dynamicFails)
	hA.HealthChecks.Passive.dynamicFailsMu.RUnlock()
	if remaining != 0 {
		t.Errorf("dynamicFails map leaked %d entries after expiration", remaining)
	}
	if got := hA.HealthChecks.Passive.dynamicFailCount.Load(); got != 0 {
		t.Errorf("dynamicFailCount = %d, want 0 after expiration", got)
	}
}

// TestDynamicUpstreamResponseFailuresCancelledContextCleansUp verifies that
// cancelling the handler context removes dynamic response failures from the
// per-handler map and resets dynamicFailCount to zero.
func TestDynamicUpstreamResponseFailuresCancelledContextCleansUp(t *testing.T) {
	resetDynamicHosts()

	h, cancel := newPassiveHandler(t, 2, time.Hour)
	h.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}

	const addr = "10.4.0.4:80"
	u, cleanup := provisionedDynamicUpstream(t, h, addr)
	defer cleanup()

	h.recordUpstreamRoundTrip(DialInfo{Upstream: u}, caddy.NewReplacer(), http.StatusBadGateway, 0)
	if got := u.Fails(); got != 1 {
		t.Fatalf("fails = %d, want 1", got)
	}

	cancel()
	if !waitFor(t, 2*time.Second, func() bool {
		return h.HealthChecks.Passive.dynamicFailCount.Load() == 0
	}) {
		t.Fatalf("dynamicFailCount did not return to 0 after context cancel (got %d)", h.HealthChecks.Passive.dynamicFailCount.Load())
	}

	h.HealthChecks.Passive.dynamicFailsMu.RLock()
	remaining := len(h.HealthChecks.Passive.dynamicFails)
	h.HealthChecks.Passive.dynamicFailsMu.RUnlock()
	if remaining != 0 {
		t.Errorf("dynamicFails map leaked %d entries after context cancel", remaining)
	}
}

// TestDynamicUpstreamResponseFailuresConcurrent exercises concurrent dynamic
// upstream provisioning, Healthy() checks, response failures, and expiration
// under the race detector.
func TestDynamicUpstreamResponseFailuresConcurrent(t *testing.T) {
	resetDynamicHosts()

	h, cancel := newPassiveHandler(t, 100, 20*time.Millisecond)
	defer cancel()
	h.HealthChecks.Passive.UnhealthyStatus = []int{http.StatusBadGateway}

	addrs := []string{"10.4.1.1:80", "10.4.1.2:80", "10.4.1.3:80"}
	defer func() {
		dynamicHostsMu.Lock()
		for _, a := range addrs {
			delete(dynamicHosts, a)
		}
		dynamicHostsMu.Unlock()
	}()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			repl := caddy.NewReplacer()
			for i := range 25 {
				addr := addrs[(id+i)%len(addrs)]
				u := &Upstream{Dial: addr}
				h.provisionUpstream(u, true)
				_ = u.Healthy()
				h.recordUpstreamRoundTrip(DialInfo{Upstream: u}, repl, http.StatusBadGateway, 0)
				_ = u.Fails()
			}
		}(g)
	}
	wg.Wait()

	if !waitFor(t, 2*time.Second, func() bool {
		return h.HealthChecks.Passive.dynamicFailCount.Load() == 0
	}) {
		t.Fatalf("dynamicFailCount did not drain to 0 (got %d)", h.HealthChecks.Passive.dynamicFailCount.Load())
	}
	h.HealthChecks.Passive.dynamicFailsMu.RLock()
	remaining := len(h.HealthChecks.Passive.dynamicFails)
	h.HealthChecks.Passive.dynamicFailsMu.RUnlock()
	if remaining != 0 {
		t.Errorf("dynamicFails map leaked %d entries after concurrent test", remaining)
	}
}

// TestPassiveUnhealthyStatusDoesNotPolluteSiblingVhost exercises ServeHTTP end
// to end with two reverse_proxy handlers dialing the same backend server:
// vhost A answers 502 and trips handler A's passive unhealthy_status check,
// while vhost B on the same backend continues to answer 200 through handler B.
func TestPassiveUnhealthyStatusDoesNotPolluteSiblingVhost(t *testing.T) {
	resetDynamicHosts()
	defer drainHostsPool()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "vhost-a.example":
			w.WriteHeader(http.StatusBadGateway)
		case "vhost-b.example":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	newHandler := func() (*Handler, func()) {
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		u := &Upstream{Dial: addr}
		h := minimalHandler(0, u)
		h.ctx = ctx
		h.HealthChecks = &HealthChecks{
			Passive: &PassiveHealthChecks{
				FailDuration:    caddy.Duration(time.Minute),
				MaxFails:        2,
				UnhealthyStatus: []int{http.StatusBadGateway},
			},
		}
		h.provisionUpstream(u, false)
		return h, func() {
			_, _ = hosts.Delete(addr)
			cancel()
		}
	}

	hA, cleanupA := newHandler()
	defer cleanupA()
	hB, cleanupB := newHandler()
	defer cleanupB()

	noopNext := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })

	// Send two requests to vhost A; both receive 502 and record strikes on hA.
	for i := range 2 {
		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://vhost-a.example/", nil))
		rec := httptest.NewRecorder()
		if err := hA.ServeHTTP(rec, req, noopNext); err != nil {
			t.Fatalf("vhost A request %d unexpected error: %v", i+1, err)
		}
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("vhost A request %d status = %d, want 502", i+1, rec.Code)
		}
		// Second request should observe the first response failure in the placeholder.
		if i == 1 {
			repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
			if got, _ := repl.Get("http.reverse_proxy.upstream.fails"); got != 1 {
				t.Errorf("http.reverse_proxy.upstream.fails = %v, want 1", got)
			}
		}
	}

	// Third request to vhost A finds no healthy upstream (503).
	reqA3 := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://vhost-a.example/", nil))
	if err := hA.ServeHTTP(httptest.NewRecorder(), reqA3, noopNext); err == nil {
		t.Fatal("vhost A third request should fail with no available upstreams")
	}

	// Request to vhost B through handler B must still succeed with 200.
	reqB := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://vhost-b.example/", nil))
	recB := httptest.NewRecorder()
	if err := hB.ServeHTTP(recB, reqB, noopNext); err != nil {
		t.Fatalf("vhost B request failed after vhost A tripped unhealthy_status: %v", err)
	}
	if recB.Code != http.StatusOK {
		t.Errorf("vhost B status = %d, want 200", recB.Code)
	}
	if got := hB.Upstreams[0].Host.Fails(); got != 0 {
		t.Errorf("shared Host.Fails() = %d, want 0", got)
	}
}
