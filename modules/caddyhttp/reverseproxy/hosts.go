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
	"crypto/tls"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/pires/go-proxyproto/tlvparse"

	"github.com/caddyserver/caddy/v2"
)

// UpstreamPool is a collection of upstreams.
type UpstreamPool []*Upstream

// Upstream bridges this proxy's configuration to the
// state of the backend host it is correlated with.
// Upstream values must not be copied.
type Upstream struct {
	*Host `json:"-"`

	// The [network address](/docs/conventions#network-addresses)
	// to dial to connect to the upstream. Must represent precisely
	// one socket (i.e. no port ranges). A valid network address
	// either has a host and port or is a unix socket address.
	//
	// Placeholders may be used to make the upstream dynamic, but be
	// aware of the health check implications of this: a single
	// upstream that represents numerous (perhaps arbitrary) backends
	// can be considered down if one or enough of the arbitrary
	// backends is down. Also be aware of open proxy vulnerabilities.
	Dial string `json:"dial,omitempty"`

	// The maximum number of simultaneous requests to allow to
	// this upstream. If set, overrides the global passive health
	// check UnhealthyRequestCount value.
	MaxRequests int `json:"max_requests,omitempty"`

	// TODO: This could be really useful, to bind requests
	// with certain properties to specific backends
	// HeaderAffinity string
	// IPAffinity     string

	activeHealthCheckPort     int
	activeHealthCheckUpstream string
	healthCheckPolicy         *PassiveHealthChecks
	cb                        CircuitBreaker

	// state from the active health checker. It lives here rather than on
	// the shared Host because the Host is keyed by dial address alone,
	// while an active health check is configured per handler: two handlers
	// dialing the same address with different health_uri or health_headers
	// are checking distinct health targets, and must not push each other
	// over their own consecutive pass/fail thresholds.
	unhealthy    atomic.Int32
	activePasses atomic.Int64
	activeFails  atomic.Int64
}

// (pointer receiver necessary to avoid a race condition, since
// copying the Upstream reads the 'unhealthy' field which is
// accessed atomically)
func (u *Upstream) String() string { return u.Dial }

// Available returns true if the remote host
// is available to receive requests. This is
// the method that should be used by selection
// policies, etc. to determine if a backend
// should be able to be sent a request.
func (u *Upstream) Available() bool {
	return u.Healthy() && !u.Full()
}

// Healthy returns true if the remote host
// is currently known to be healthy or "up".
// It consults the circuit breaker, if any.
func (u *Upstream) Healthy() bool {
	healthy := u.healthy()
	if healthy && u.healthCheckPolicy != nil {
		healthy = u.Host.Fails() < u.healthCheckPolicy.MaxFails
	}
	if healthy && u.cb != nil {
		healthy = u.cb.OK()
	}
	return healthy
}

// Full returns true if the remote host
// cannot receive more requests at this time.
func (u *Upstream) Full() bool {
	return u.MaxRequests > 0 && u.Host.NumRequests() >= u.MaxRequests
}

// fillDialInfo returns a filled DialInfo for upstream u, using the request
// context. Note that the returned value is not a pointer.
func (u *Upstream) fillDialInfo(repl *caddy.Replacer) (DialInfo, error) {
	var addr caddy.NetworkAddress

	// use provided dial address
	var err error
	dial := repl.ReplaceAll(u.Dial, "")
	addr, err = caddy.ParseNetworkAddress(dial)
	if err != nil {
		return DialInfo{}, fmt.Errorf("upstream %s: invalid dial address %s: %v", u.Dial, dial, err)
	}
	if numPorts := addr.PortRangeSize(); numPorts != 1 {
		return DialInfo{}, fmt.Errorf("upstream %s: dial address must represent precisely one socket: %s represents %d",
			u.Dial, dial, numPorts)
	}

	return DialInfo{
		Upstream: u,
		Network:  addr.Network,
		Address:  addr.JoinHostPort(0),
		Host:     addr.Host,
		Port:     strconv.Itoa(int(addr.StartPort)),
	}, nil
}

func (u *Upstream) fillHost() {
	host := new(Host)
	existingHost, loaded := hosts.LoadOrStore(u.String(), host)
	if loaded {
		host = existingHost.(*Host)
	}
	u.Host = host
}

// fillDynamicHosts is like fillHost for all of the upstreams, but stores
// the hosts in the separate dynamicHosts map rather than the
// reference-counted UsagePool. Dynamic hosts are not reference-counted;
// instead, they are retained as long as they are actively seen and are
// evicted by a background cleanup goroutine after dynamicHostIdleExpiry of
// inactivity. This preserves health state (e.g. passive fail counts) across
// sequential requests.
func (pool UpstreamPool) fillDynamicHosts() {
	now := time.Now().Unix()

	// this runs for each request, and usually all hosts are
	// known already, so try with only a shared lock first
	var missing bool
	dynamicHostsMu.RLock()
	for _, u := range pool {
		entry, ok := dynamicHosts[u.String()]
		if !ok {
			u.Host = nil
			missing = true
			continue
		}
		// don't write if it's the same, that would slow down other requests
		if entry.lastSeen.Load() != now {
			entry.lastSeen.Store(now)
		}
		u.Host = entry.host
	}
	dynamicHostsMu.RUnlock()

	if missing {
		dynamicHostsMu.Lock()
		for _, u := range pool {
			if u.Host != nil {
				continue
			}
			// check again, since another request may have added it by now
			entry, ok := dynamicHosts[u.String()]
			if !ok {
				entry = &dynamicHostEntry{host: new(Host)}
				dynamicHosts[u.String()] = entry
			}
			entry.lastSeen.Store(now)
			u.Host = entry.host
		}
		dynamicHostsMu.Unlock()
	}

	// ensure the cleanup goroutine is running
	dynamicHostsCleanerOnce.Do(func() {
		go func() {
			for {
				time.Sleep(dynamicHostCleanupInterval)
				expireDynamicHosts()
			}
		}()
	})
}

// expireDynamicHosts evicts the dynamic hosts that
// were not seen for longer than dynamicHostIdleExpiry.
func expireDynamicHosts() {
	oldest := time.Now().Add(-dynamicHostIdleExpiry).Unix()
	dynamicHostsMu.Lock()
	defer dynamicHostsMu.Unlock()
	for addr, entry := range dynamicHosts {
		if entry.lastSeen.Load() < oldest {
			delete(dynamicHosts, addr)
		}
	}
}

// Host is the basic, in-memory representation of the state of a remote host.
// Its fields are accessed atomically and Host values must not be copied.
type Host struct {
	numRequests atomic.Int64
	fails       atomic.Int64
}

// NumRequests returns the number of active requests to the upstream.
func (h *Host) NumRequests() int {
	return int(h.numRequests.Load())
}

// Fails returns the number of recent failures with the upstream.
func (h *Host) Fails() int {
	return int(h.fails.Load())
}

// countRequest mutates the active request count by
// delta. It returns an error if the adjustment fails.
func (h *Host) countRequest(delta int) error {
	result := h.numRequests.Add(int64(delta))
	if result < 0 {
		return fmt.Errorf("count below 0: %d", result)
	}
	return nil
}

// countFail mutates the recent failures count by
// delta. It returns an error if the adjustment fails.
func (h *Host) countFail(delta int) error {
	result := h.fails.Add(int64(delta))
	if result < 0 {
		return fmt.Errorf("count below 0: %d", result)
	}
	return nil
}

// activeHealthPasses returns the number of consecutive passing
// active health checks observed by this upstream's checker.
func (u *Upstream) activeHealthPasses() int {
	return int(u.activePasses.Load())
}

// activeHealthFails returns the number of consecutive failing
// active health checks observed by this upstream's checker.
func (u *Upstream) activeHealthFails() int {
	return int(u.activeFails.Load())
}

// countHealthPass mutates the recent passes count by
// delta. It returns an error if the adjustment fails.
func (u *Upstream) countHealthPass(delta int) error {
	result := u.activePasses.Add(int64(delta))
	if result < 0 {
		return fmt.Errorf("count below 0: %d", result)
	}
	return nil
}

// countHealthFail mutates the recent failures count by
// delta. It returns an error if the adjustment fails.
func (u *Upstream) countHealthFail(delta int) error {
	result := u.activeFails.Add(int64(delta))
	if result < 0 {
		return fmt.Errorf("count below 0: %d", result)
	}
	return nil
}

// resetHealth resets the health check counters.
func (u *Upstream) resetHealth() {
	u.activePasses.Store(0)
	u.activeFails.Store(0)
}

// healthy returns true if the upstream is not actively marked as unhealthy.
// (This returns the status only from the "active" health checks.)
func (u *Upstream) healthy() bool {
	return u.unhealthy.Load() == 0
}

// SetHealthy sets the upstream has healthy or unhealthy
// and returns true if the new value is different. This
// sets the status only for the "active" health checks.
func (u *Upstream) setHealthy(healthy bool) bool {
	var unhealthy, compare int32 = 1, 0
	if healthy {
		unhealthy, compare = 0, 1
	}
	return u.unhealthy.CompareAndSwap(compare, unhealthy)
}

// DialInfo contains information needed to dial a
// connection to an upstream host. This information
// may be different than that which is represented
// in a URL (for example, unix sockets don't have
// a host that can be represented in a URL, but
// they certainly have a network name and address).
type DialInfo struct {
	// Upstream is the Upstream associated with
	// this DialInfo. It may be nil.
	Upstream *Upstream

	// The network to use. This should be one of
	// the values that is accepted by net.Dial:
	// https://golang.org/pkg/net/#Dial
	Network string

	// The address to dial. Follows the same
	// semantics and rules as net.Dial.
	Address string

	// Host and Port are components of Address.
	Host, Port string
}

// String returns the Caddy network address form
// by joining the network and address with a
// forward slash.
func (di DialInfo) String() string {
	return caddy.JoinNetworkAddress(di.Network, di.Host, di.Port)
}

// GetDialInfo gets the upstream dialing info out of the context,
// and returns true if there was a valid value; false otherwise.
func GetDialInfo(ctx context.Context) (DialInfo, bool) {
	dialInfo, ok := ctx.Value(dialInfoCtxKey).(DialInfo)
	return dialInfo, ok
}

// hosts is the global repository for hosts that are
// currently in use by active configuration(s). This
// allows the state of remote hosts to be preserved
// through config reloads.
var hosts = caddy.NewUsagePool()

// dynamicHosts tracks hosts that were provisioned from dynamic upstream
// sources. Unlike static upstreams which are reference-counted via the
// UsagePool, dynamic upstream hosts are not reference-counted. Instead,
// their last-seen time is updated on each request, and a background
// goroutine evicts entries that have been idle for dynamicHostIdleExpiry.
// This preserves health state (e.g. passive fail counts) across requests
// to the same dynamic backend.
var (
	dynamicHosts               = make(map[string]*dynamicHostEntry)
	dynamicHostsMu             sync.RWMutex
	dynamicHostsCleanerOnce    sync.Once
	dynamicHostCleanupInterval = 5 * time.Minute
	dynamicHostIdleExpiry      = time.Hour
)

// dynamicHostEntry holds a Host and the last time it was seen
// in a set of dynamic upstreams returned for a request.
type dynamicHostEntry struct {
	host     *Host
	lastSeen atomic.Int64 // Unix time in seconds
}

// dialInfoCtxKey is the context key used for the variable that holds
// the dial info for the upstream connection.
const dialInfoCtxKey caddy.CtxKey = "reverse_proxy.dial_info"

// proxyProtocolInfoVarKey is the key used for the variable that holds
// the proxy protocol info for the upstream connection.
const proxyProtocolInfoVarKey = "reverse_proxy.proxy_protocol_info"

// ProxyProtocolInfo contains information needed to write proxy protocol to a
// connection to an upstream host.
type ProxyProtocolInfo struct {
	AddrPort netip.AddrPort

	// how the client is connected to us; the zero value means without TLS
	tls proxyProtocolTLSInfo
}

// connKey returns a string that differs for clients which can't share
// a connection to the upstream, as it starts with their information.
func (p ProxyProtocolInfo) connKey() string {
	if p.tls == (proxyProtocolTLSInfo{}) {
		return p.AddrPort.String()
	}
	return fmt.Sprintf("%s,tls=%x.%x.%t", p.AddrPort, p.tls.version, p.tls.client, p.tls.verified)
}

// proxyProtocolTLSInfo is what the PP2_TYPE_SSL
// field of the PROXY protocol v2 consists of.
type proxyProtocolTLSInfo struct {
	version  uint16
	client   uint8 // bit field of tlvparse.PP2_BITFIELD_CLIENT_*
	verified bool  // whether a client certificate was presented and verified
}

func newProxyProtocolTLSInfo(state *tls.ConnectionState) proxyProtocolTLSInfo {
	if state == nil {
		return proxyProtocolTLSInfo{}
	}
	info := proxyProtocolTLSInfo{
		version: state.Version,
		client:  tlvparse.PP2_BITFIELD_CLIENT_SSL,
	}
	if len(state.PeerCertificates) > 0 {
		info.client |= tlvparse.PP2_BITFIELD_CLIENT_CERT_SESS
		if !state.DidResume {
			info.client |= tlvparse.PP2_BITFIELD_CLIENT_CERT_CONN
		}
		info.verified = len(state.VerifiedChains) > 0
	}
	return info
}

// tlvs returns the fields to add to the PROXY protocol v2 header.
func (i proxyProtocolTLSInfo) tlvs() ([]proxyproto.TLV, error) {
	if i.client == 0 {
		return nil, nil
	}
	ssl := tlvparse.PP2SSL{Client: i.client}
	if !i.verified {
		ssl.Verify = 1
	}
	// the names of versions in the specification are those of OpenSSL
	if version, ok := map[uint16]string{
		tls.VersionTLS10: "TLSv1",
		tls.VersionTLS11: "TLSv1.1",
		tls.VersionTLS12: "TLSv1.2",
		tls.VersionTLS13: "TLSv1.3",
	}[i.version]; ok {
		ssl.TLV = []proxyproto.TLV{{Type: proxyproto.PP2_SUBTYPE_SSL_VERSION, Value: []byte(version)}}
	}
	tlv, err := ssl.Marshal()
	if err != nil {
		return nil, err
	}
	return []proxyproto.TLV{tlv}, nil
}

// tlsH1OnlyVarKey is the key used that indicates the connection will use h1 only for TLS.
// https://github.com/caddyserver/caddy/issues/7292
const tlsH1OnlyVarKey = "reverse_proxy.tls_h1_only"

// proxyVarKey is the key used that indicates the proxy server used for a request.
const proxyVarKey = "reverse_proxy.proxy"
