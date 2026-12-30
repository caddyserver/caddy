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
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// resetDynamicHosts clears global dynamic host state between tests.
func resetDynamicHosts() {
	dynamicHostsMu.Lock()
	dynamicHosts = make(map[string]*dynamicHostEntry)
	dynamicHostsMu.Unlock()
	// Reset the Once so cleanup goroutine tests can re-trigger if needed.
	dynamicHostsCleanerOnce = sync.Once{}
}

func newDynamicHostEntry(host *Host, lastSeen time.Time) *dynamicHostEntry {
	entry := &dynamicHostEntry{host: host}
	entry.lastSeen.Store(lastSeen.Unix())
	return entry
}

// TestFillDynamicHostCreatesEntry verifies that calling fillDynamicHosts on a
// new address inserts an entry into dynamicHosts and assigns a non-nil Host.
func TestFillDynamicHostCreatesEntry(t *testing.T) {
	resetDynamicHosts()

	u := &Upstream{Dial: "192.0.2.1:80"}
	UpstreamPool{u}.fillDynamicHosts()

	if u.Host == nil {
		t.Fatal("expected Host to be set after fillDynamicHosts")
	}

	dynamicHostsMu.RLock()
	entry, ok := dynamicHosts["192.0.2.1:80"]
	dynamicHostsMu.RUnlock()

	if !ok {
		t.Fatal("expected entry in dynamicHosts map")
	}
	if entry.host != u.Host {
		t.Error("dynamicHosts entry host should be the same pointer assigned to Upstream.Host")
	}
	if entry.lastSeen.Load() == 0 {
		t.Error("expected lastSeen to be set")
	}
}

// TestFillDynamicHostReusesSameHost verifies that two calls for the same address
// return the exact same *Host pointer so that state (e.g. fail counts) is shared.
func TestFillDynamicHostReusesSameHost(t *testing.T) {
	resetDynamicHosts()

	u1 := &Upstream{Dial: "192.0.2.2:80"}
	UpstreamPool{u1}.fillDynamicHosts()

	u2 := &Upstream{Dial: "192.0.2.2:80"}
	UpstreamPool{u2}.fillDynamicHosts()

	if u1.Host != u2.Host {
		t.Error("expected both upstreams to share the same *Host pointer")
	}
}

// TestFillDynamicHostUpdatesLastSeen verifies that a second call for the same
// address advances the lastSeen timestamp.
func TestFillDynamicHostUpdatesLastSeen(t *testing.T) {
	resetDynamicHosts()

	first := time.Now().Add(-time.Minute)
	entry := newDynamicHostEntry(new(Host), first)
	dynamicHostsMu.Lock()
	dynamicHosts["192.0.2.3:80"] = entry
	dynamicHostsMu.Unlock()

	u := &Upstream{Dial: "192.0.2.3:80"}
	UpstreamPool{u}.fillDynamicHosts()

	if entry.lastSeen.Load() <= first.Unix() {
		t.Error("expected lastSeen to be updated by the fillDynamicHosts call")
	}
}

// TestFillDynamicHostIndependentAddresses verifies that different addresses get
// independent Host entries.
func TestFillDynamicHostIndependentAddresses(t *testing.T) {
	resetDynamicHosts()

	u1 := &Upstream{Dial: "192.0.2.4:80"}
	UpstreamPool{u1}.fillDynamicHosts()

	u2 := &Upstream{Dial: "192.0.2.5:80"}
	UpstreamPool{u2}.fillDynamicHosts()

	if u1.Host == u2.Host {
		t.Error("different addresses should have different *Host entries")
	}
}

// TestFillDynamicHostPreservesFailCount verifies that fail counts on a dynamic
// host survive across multiple fillDynamicHosts calls (simulating sequential
// requests), which is the core behaviour fixed by this change.
func TestFillDynamicHostPreservesFailCount(t *testing.T) {
	resetDynamicHosts()

	// First "request": provision and record a failure.
	u1 := &Upstream{Dial: "192.0.2.6:80"}
	UpstreamPool{u1}.fillDynamicHosts()
	_ = u1.Host.countFail(1)

	if u1.Host.Fails() != 1 {
		t.Fatalf("expected 1 fail, got %d", u1.Host.Fails())
	}

	// Second "request": provision the same address again (new *Upstream, same address).
	u2 := &Upstream{Dial: "192.0.2.6:80"}
	UpstreamPool{u2}.fillDynamicHosts()

	if u2.Host.Fails() != 1 {
		t.Errorf("expected fail count to persist across fillDynamicHosts calls, got %d", u2.Host.Fails())
	}
}

// TestProvisionUpstreamDynamic verifies that provisionUpstreams with dynamic=true
// uses fillDynamicHosts (not the UsagePool) and sets healthCheckPolicy /
// MaxRequests correctly from handler config.
func TestProvisionUpstreamDynamic(t *testing.T) {
	resetDynamicHosts()

	passive := &PassiveHealthChecks{
		FailDuration:          caddy.Duration(10 * time.Second),
		MaxFails:              3,
		UnhealthyRequestCount: 5,
	}
	h := Handler{
		HealthChecks: &HealthChecks{
			Passive: passive,
		},
	}

	u := &Upstream{Dial: "192.0.2.7:80"}
	h.provisionUpstreams(UpstreamPool{u}, true)

	if u.Host == nil {
		t.Fatal("Host should be set after provisionUpstreams")
	}
	if u.healthCheckPolicy != passive {
		t.Error("healthCheckPolicy should point to the handler's PassiveHealthChecks")
	}
	if u.MaxRequests != 5 {
		t.Errorf("expected MaxRequests=5 from UnhealthyRequestCount, got %d", u.MaxRequests)
	}

	// Must be in dynamicHosts, not in the static UsagePool.
	dynamicHostsMu.RLock()
	_, inDynamic := dynamicHosts["192.0.2.7:80"]
	dynamicHostsMu.RUnlock()
	if !inDynamic {
		t.Error("dynamic upstream should be stored in dynamicHosts")
	}
	_, inPool := hosts.References("192.0.2.7:80")
	if inPool {
		t.Error("dynamic upstream should NOT be stored in the static UsagePool")
	}
}

// TestProvisionUpstreamStatic verifies that provisionUpstreams with dynamic=false
// uses the UsagePool and does NOT insert into dynamicHosts.
func TestProvisionUpstreamStatic(t *testing.T) {
	resetDynamicHosts()

	h := Handler{}

	u := &Upstream{Dial: "192.0.2.8:80"}
	h.provisionUpstreams(UpstreamPool{u}, false)

	if u.Host == nil {
		t.Fatal("Host should be set after provisionUpstreams")
	}

	refs, inPool := hosts.References("192.0.2.8:80")
	if !inPool {
		t.Error("static upstream should be in the UsagePool")
	}
	if refs != 1 {
		t.Errorf("expected ref count 1, got %d", refs)
	}

	dynamicHostsMu.RLock()
	_, inDynamic := dynamicHosts["192.0.2.8:80"]
	dynamicHostsMu.RUnlock()
	if inDynamic {
		t.Error("static upstream should NOT be in dynamicHosts")
	}

	// Clean up the pool entry we just added.
	_, _ = hosts.Delete("192.0.2.8:80")
}

// TestDynamicHostHealthyConsultsFails verifies the end-to-end passive health
// check path: after enough failures are recorded against a dynamic upstream's
// shared *Host, Healthy() returns false for a newly provisioned *Upstream with
// the same address.
func TestDynamicHostHealthyConsultsFails(t *testing.T) {
	resetDynamicHosts()

	passive := &PassiveHealthChecks{
		FailDuration: caddy.Duration(time.Minute),
		MaxFails:     2,
	}
	h := Handler{
		HealthChecks: &HealthChecks{Passive: passive},
	}

	// First request: provision and record two failures.
	u1 := &Upstream{Dial: "192.0.2.9:80"}
	h.provisionUpstreams(UpstreamPool{u1}, true)

	_ = u1.Host.countFail(1)
	_ = u1.Host.countFail(1)

	// Second request: fresh *Upstream, same address.
	u2 := &Upstream{Dial: "192.0.2.9:80"}
	h.provisionUpstreams(UpstreamPool{u2}, true)

	if u2.Healthy() {
		t.Error("upstream should be unhealthy after MaxFails failures have been recorded against its shared Host")
	}
}

// TestDynamicHostCleanupEvictsStaleEntries verifies that the cleanup sweep
// removes entries whose lastSeen is older than dynamicHostIdleExpiry.
func TestDynamicHostCleanupEvictsStaleEntries(t *testing.T) {
	resetDynamicHosts()

	const addr = "192.0.2.10:80"

	// Insert an entry directly with a lastSeen far in the past.
	dynamicHostsMu.Lock()
	dynamicHosts[addr] = newDynamicHostEntry(new(Host), time.Now().Add(-2*dynamicHostIdleExpiry))
	dynamicHostsMu.Unlock()

	expireDynamicHosts()

	dynamicHostsMu.RLock()
	_, stillPresent := dynamicHosts[addr]
	dynamicHostsMu.RUnlock()

	if stillPresent {
		t.Error("stale dynamic host entry should have been evicted by cleanup sweep")
	}
}

// TestDynamicHostCleanupRetainsFreshEntries verifies that the cleanup sweep
// keeps entries whose lastSeen is within dynamicHostIdleExpiry.
func TestDynamicHostCleanupRetainsFreshEntries(t *testing.T) {
	resetDynamicHosts()

	const addr = "192.0.2.11:80"

	dynamicHostsMu.Lock()
	dynamicHosts[addr] = newDynamicHostEntry(new(Host), time.Now())
	dynamicHostsMu.Unlock()

	expireDynamicHosts()

	dynamicHostsMu.RLock()
	_, stillPresent := dynamicHosts[addr]
	dynamicHostsMu.RUnlock()

	if !stillPresent {
		t.Error("fresh dynamic host entry should be retained by cleanup sweep")
	}
}

// TestDynamicHostConcurrentFillHost verifies that concurrent calls to
// fillDynamicHosts for the same address all get the same *Host pointer and
// don't race (run with -race).
func TestDynamicHostConcurrentFillHost(t *testing.T) {
	resetDynamicHosts()

	const addr = "192.0.2.12:80"
	const goroutines = 50

	var wg sync.WaitGroup
	hosts := make([]*Host, goroutines)

	start := make(chan struct{})
	for i := range goroutines {
		wg.Go(func() {
			pool := UpstreamPool{{Dial: addr}, {Dial: "192.0.2.13:" + strconv.Itoa(i+1)}, {Dial: addr}}
			<-start
			pool.fillDynamicHosts()
			if pool[0].Host == nil || pool[0].Host != pool[2].Host || pool[0].Host == pool[1].Host {
				t.Error("expected one host per address during concurrent registration")
			}
			hosts[i] = pool[0].Host
		})
	}
	close(start)
	wg.Wait()

	first := hosts[0]
	for i, h := range hosts {
		if h != first {
			t.Errorf("goroutine %d got a different *Host pointer; expected all to share the same entry", i)
		}
	}
}

// TestProvisionDynamicPool verifies that upstreams of the same request that
// are already known, new, or listed twice each get the right shared Host.
func TestProvisionDynamicPool(t *testing.T) {
	resetDynamicHosts()
	t.Cleanup(resetDynamicHosts)
	passive := &PassiveHealthChecks{UnhealthyRequestCount: 5, MaxFails: 1}
	h := Handler{HealthChecks: &HealthChecks{Passive: passive}}
	const first = "192.0.2.1:80"
	const second = "192.0.2.2:80"
	initial := UpstreamPool{{Dial: first}}
	h.provisionUpstreams(initial, true)
	_ = initial[0].countFail(1)

	pool := UpstreamPool{{Dial: second}, {Dial: first, MaxRequests: 2}, {Dial: second}}
	h.provisionUpstreams(pool, true)
	if pool[0].Host == nil || pool[0].Host != pool[2].Host || pool[0].Host == pool[1].Host {
		t.Fatal("expected one shared host per address")
	}
	if pool[1].Host != initial[0].Host || pool[1].Healthy() || !pool[0].Healthy() {
		t.Fatal("expected only the previously failed host to be unhealthy")
	}
	if pool[0].MaxRequests != 5 || pool[1].MaxRequests != 2 || pool[2].MaxRequests != 5 {
		t.Fatal("expected explicit limits to override the passive health policy")
	}
}

func BenchmarkProvisionDynamicUpstreams(b *testing.B) {
	b.Cleanup(resetDynamicHosts)
	for _, size := range []int{1, 8, 128} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var h Handler
			addresses := make([]string, size)
			for i := range addresses {
				addresses[i] = "192.0.2." + strconv.Itoa(i+1) + ":80"
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				pool := make(UpstreamPool, size)
				for i, addr := range addresses {
					pool[i] = &Upstream{Dial: addr}
				}
				for pb.Next() {
					h.provisionUpstreams(pool, true)
				}
			})
		})
	}
}
