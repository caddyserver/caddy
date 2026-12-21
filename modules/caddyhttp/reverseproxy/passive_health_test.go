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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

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
	if got := u.Host.Fails(); got != 1 {
		t.Errorf("passive fails = %d, want 1 (unhealthy latency)", got)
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
	h.provisionUpstreams(UpstreamPool{u}, false)
	return u, func() { _, _ = hosts.Delete(addr) }
}

// provisionedDynamicUpstream creates a dynamic upstream, registers it in
// dynamicHosts, and returns a cleanup func that removes it.
func provisionedDynamicUpstream(t *testing.T, h *Handler, addr string) (*Upstream, func()) {
	t.Helper()
	u := &Upstream{Dial: addr}
	h.provisionUpstreams(UpstreamPool{u}, true)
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
// upstreams share a Host via the UsagePool, so a second call to provisionUpstreams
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
	h.provisionUpstreams(UpstreamPool{u1}, true)
	h.countFailure(u1)

	if u1.Host.Fails() != 1 {
		t.Fatalf("expected 1 fail after first request, got %d", u1.Host.Fails())
	}

	// Simulate end of first request: no delete from any pool (key difference
	// vs. the old behaviour where hosts.Delete was deferred).

	// --- second request: brand-new *Upstream struct, same dial address ---
	u2 := &Upstream{Dial: "10.3.0.3:80"}
	h.provisionUpstreams(UpstreamPool{u2}, true)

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
	h.provisionUpstreams(UpstreamPool{u2}, true)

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

// TestCountFailureLogsWithPassiveLoggerWhenActiveIsNil verifies that
// countFailure logs errors using the passive health check logger instead of
// dereferencing a nil Active health check logger.
func TestCountFailureLogsWithPassiveLoggerWhenActiveIsNil(t *testing.T) {
	resetDynamicHosts()
	h, cancel := newPassiveHandler(t, 1, time.Millisecond)
	defer cancel()
	core, logs := observer.New(zapcore.ErrorLevel)
	h.HealthChecks.Passive.logger = zap.New(core)

	u, cleanup := provisionedStaticUpstream(t, h, "10.9.0.1:80")
	defer cleanup()

	// Drive fails negative so countFail(1) returns an error and triggers logging.
	u.Host.fails.Store(-2)
	h.countFailure(u)

	entries := logs.FilterMessage("could not count failure").All()
	if len(entries) != 1 {
		t.Fatalf("expected 1 'could not count failure' log entry, got %d", len(entries))
	}
}

type errTransport struct {
	err      error
	attempts int
}

func (e *errTransport) RoundTrip(*http.Request) (*http.Response, error) {
	e.attempts++
	return nil, e.err
}

// TestRequestErrorNotRetriedOrCounted checks that a 4xx from the transport
// ends the proxy loop without marking the upstream as failing.
func TestRequestErrorNotRetriedOrCounted(t *testing.T) {
	for _, tc := range []struct {
		status, attempts, fails int
	}{
		{status: http.StatusBadRequest, attempts: 1, fails: 0},
		{status: http.StatusBadGateway, attempts: 2, fails: 2},
	} {
		h, cancel := newPassiveHandler(t, 5, time.Minute)
		upstream, cleanup := provisionedStaticUpstream(t, h, "127.0.0.1:1")
		tr := &errTransport{err: fmt.Errorf("wrapped: %w", caddyhttp.Error(tc.status, errors.New("no")))}
		h.logger = zap.NewNop()
		h.Transport = tr
		h.Upstreams = UpstreamPool{upstream}
		h.LoadBalancing = &LoadBalancing{Retries: 1, SelectionPolicy: &RoundRobinSelection{}}

		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
		if err == nil {
			t.Errorf("status %d: expected an error", tc.status)
		}
		if tr.attempts != tc.attempts || upstream.Host.Fails() != tc.fails {
			t.Errorf("status %d: %d attempts and %d fails, want %d and %d",
				tc.status, tr.attempts, upstream.Host.Fails(), tc.attempts, tc.fails)
		}
		cleanup()
		cancel()
	}
}

type failingClientBody struct {
	err error
}

func (f failingClientBody) Read([]byte) (int, error) { return 0, f.err }

type blockingClientBody struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (b *blockingClientBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.closed
	return 0, net.ErrClosed
}

func (b *blockingClientBody) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

func newPassiveProxyHandler(t *testing.T, retries int, addrs ...string) (*Handler, []*Upstream, func()) {
	t.Helper()
	h, cancel := newPassiveHandler(t, 1, time.Minute)
	h.logger = zap.NewNop()
	h.LoadBalancing = &LoadBalancing{
		Retries:         retries,
		SelectionPolicy: &RoundRobinSelection{},
	}
	upstreams := make([]*Upstream, 0, len(addrs))
	cleanups := make([]func(), 0, len(addrs))
	for _, addr := range addrs {
		u, cleanup := provisionedStaticUpstream(t, h, addr)
		upstreams = append(upstreams, u)
		cleanups = append(cleanups, cleanup)
	}
	h.Upstreams = upstreams
	return h, upstreams, func() {
		for _, cleanup := range cleanups {
			cleanup()
		}
		cancel()
	}
}

func TestClientBodyReadErrorsDoNotCountAgainstUpstream(t *testing.T) {
	tests := []struct {
		name           string
		bodyErr        error
		requestBuffers int64
		wantStatus     int
	}{
		{
			name:       "request_body max_size",
			bodyErr:    caddyhttp.Error(http.StatusRequestEntityTooLarge, &http.MaxBytesError{Limit: 1024}),
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:       "body read deadline exceeded",
			bodyErr:    os.ErrDeadlineExceeded,
			wantStatus: http.StatusRequestTimeout,
		},
		{
			name:       "wrapped readfrom timeout",
			bodyErr:    &net.OpError{Op: "readfrom", Net: "tcp", Err: os.ErrDeadlineExceeded},
			wantStatus: http.StatusRequestTimeout,
		},
		{
			name:       "unexpected EOF",
			bodyErr:    io.ErrUnexpectedEOF,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:           "partial request_buffers then max_size",
			bodyErr:        caddyhttp.Error(http.StatusRequestEntityTooLarge, &http.MaxBytesError{Limit: 1024}),
			requestBuffers: 4,
			wantStatus:     http.StatusRequestEntityTooLarge,
		},
		{
			name:           "partial request_buffers then timeout",
			bodyErr:        os.ErrDeadlineExceeded,
			requestBuffers: 4,
			wantStatus:     http.StatusRequestTimeout,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr1 := "10.9.1." + string(rune('1'+i)) + ":80"
			addr2 := "10.9.2." + string(rune('1'+i)) + ":80"
			h, upstreams, cleanup := newPassiveProxyHandler(t, 1, addr1, addr2)
			defer cleanup()
			h.RequestBuffers = tc.requestBuffers

			var attempts int
			h.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts++
				_, err := io.Copy(io.Discard, r.Body)
				return nil, &net.OpError{Op: "readfrom", Net: "tcp", Err: err}
			})

			var body io.Reader = failingClientBody{err: tc.bodyErr}
			if tc.requestBuffers > 0 {
				body = io.MultiReader(strings.NewReader("abcd"), body)
			}
			req := httptest.NewRequest(http.MethodPost, "http://example.com/", body)
			req.ContentLength = -1
			req = prepareTestRequest(req)

			err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				return nil
			}))
			he, ok := errors.AsType[caddyhttp.HandlerError](err)
			if !ok {
				t.Fatalf("expected caddyhttp.HandlerError, got %T: %v", err, err)
			}
			if he.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d (err=%v)", he.StatusCode, tc.wantStatus, err)
			}
			if attempts != 1 {
				t.Errorf("attempts = %d, want 1 (must not retry client body read error)", attempts)
			}
			for j, u := range upstreams {
				if got := u.Host.Fails(); got != 0 {
					t.Errorf("upstream[%d] fails = %d, want 0", j, got)
				}
			}
		})
	}
}

func TestUpstreamFailuresStillCountAgainstUpstream(t *testing.T) {
	t.Run("upstream error with readable body", func(t *testing.T) {
		h, upstreams, cleanup := newPassiveProxyHandler(t, 0, "10.9.3.1:80")
		defer cleanup()

		upstreamErr := errors.New("upstream closed connection")
		h.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("unexpected body read error: %v", err)
			}
			return nil, upstreamErr
		})

		req := prepareTestRequest(httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("payload")))
		err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}))
		he, ok := errors.AsType[caddyhttp.HandlerError](err)
		if !ok {
			t.Fatalf("expected caddyhttp.HandlerError, got %T: %v", err, err)
		}
		if he.StatusCode != http.StatusBadGateway {
			t.Errorf("status = %d, want %d", he.StatusCode, http.StatusBadGateway)
		}
		if got := upstreams[0].Host.Fails(); got != 1 {
			t.Errorf("fails = %d, want 1", got)
		}
	})

	t.Run("upstream timeout", func(t *testing.T) {
		h, upstreams, cleanup := newPassiveProxyHandler(t, 0, "10.9.3.2:80")
		defer cleanup()

		h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
		})

		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}))
		he, ok := errors.AsType[caddyhttp.HandlerError](err)
		if !ok {
			t.Fatalf("expected caddyhttp.HandlerError, got %T: %v", err, err)
		}
		if he.StatusCode != http.StatusGatewayTimeout {
			t.Errorf("status = %d, want %d", he.StatusCode, http.StatusGatewayTimeout)
		}
		if got := upstreams[0].Host.Fails(); got != 1 {
			t.Errorf("fails = %d, want 1", got)
		}
	})

	t.Run("upstream failure interrupting blocked body read", func(t *testing.T) {
		h, upstreams, cleanup := newPassiveProxyHandler(t, 0, "10.9.3.3:80")
		defer cleanup()

		body := &blockingClientBody{
			started: make(chan struct{}),
			closed:  make(chan struct{}),
		}
		h.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			readErr := make(chan error, 1)
			go func() {
				_, err := r.Body.Read(make([]byte, 16))
				readErr <- err
			}()
			<-body.started
			_ = r.Body.Close()
			return nil, <-readErr
		})

		req := httptest.NewRequest(http.MethodPost, "http://example.com/", body)
		req.ContentLength = -1
		req = prepareTestRequest(req)

		err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}))
		he, ok := errors.AsType[caddyhttp.HandlerError](err)
		if !ok {
			t.Fatalf("expected caddyhttp.HandlerError, got %T: %v", err, err)
		}
		if he.StatusCode != http.StatusBadGateway {
			t.Errorf("status = %d, want %d (err=%v)", he.StatusCode, http.StatusBadGateway, err)
		}
		if got := upstreams[0].Host.Fails(); got != 1 {
			t.Errorf("fails = %d, want 1", got)
		}
	})
}
