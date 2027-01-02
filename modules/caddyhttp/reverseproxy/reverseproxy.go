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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dunglas/httpsfv"
	"github.com/quic-go/quic-go/http3"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/contrib/propagators/autoprop"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	oteltrace "go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/net/http/httpguts"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/rewrite"
	"github.com/caddyserver/caddy/v2/modules/internal/handleresponse"
)

// inFlightRequests uses sync.Map with atomic.Int64 for lock-free updates on the hot path
var inFlightRequests sync.Map

func incInFlightRequest(address string) {
	v, _ := inFlightRequests.LoadOrStore(address, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

func decInFlightRequest(address string) {
	if v, ok := inFlightRequests.Load(address); ok {
		if v.(*atomic.Int64).Add(-1) <= 0 {
			inFlightRequests.Delete(address)
		}
	}
}

func getInFlightRequests() map[string]int64 {
	copyMap := make(map[string]int64)
	inFlightRequests.Range(func(key, value any) bool {
		copyMap[key.(string)] = value.(*atomic.Int64).Load()
		return true
	})
	return copyMap
}

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler implements a highly configurable and production-ready reverse proxy.
//
// Upon proxying, this module sets the following placeholders (which can be used
// both within and after this handler; for example, in response headers):
//
// Placeholder | Description
// ------------|-------------
// `{http.reverse_proxy.upstream.address}` | The full address to the upstream as given in the config
// `{http.reverse_proxy.upstream.hostport}` | The host:port of the upstream
// `{http.reverse_proxy.upstream.host}` | The host of the upstream
// `{http.reverse_proxy.upstream.port}` | The port of the upstream
// `{http.reverse_proxy.upstream.requests}` | The approximate current number of requests to the upstream
// `{http.reverse_proxy.upstream.max_requests}` | The maximum approximate number of requests allowed to the upstream
// `{http.reverse_proxy.upstream.fails}` | The number of recent failed requests to the upstream
// `{http.reverse_proxy.upstream.latency}` | How long it took the proxy upstream to write the response header.
// `{http.reverse_proxy.upstream.latency_ms}` | Same as 'latency', but in milliseconds.
// `{http.reverse_proxy.upstream.duration}` | Time spent proxying to the upstream, including writing response body to client.
// `{http.reverse_proxy.upstream.duration_ms}` | Same as 'upstream.duration', but in milliseconds.
// `{http.reverse_proxy.duration}` | Total time spent proxying, including selecting an upstream, retries, and writing response.
// `{http.reverse_proxy.duration_ms}` | Same as 'duration', but in milliseconds.
// `{http.reverse_proxy.retries}` | The number of retries actually performed to communicate with an upstream.
type Handler struct {
	// Configures the method of transport for the proxy. A transport
	// is what performs the actual "round trip" to the backend.
	// The default transport is plaintext HTTP.
	TransportRaw json.RawMessage `json:"transport,omitempty" caddy:"namespace=http.reverse_proxy.transport inline_key=protocol"`

	// A circuit breaker may be used to relieve pressure on a backend
	// that is beginning to exhibit symptoms of stress or latency.
	// By default, there is no circuit breaker.
	CBRaw json.RawMessage `json:"circuit_breaker,omitempty" caddy:"namespace=http.reverse_proxy.circuit_breakers inline_key=type"`

	// Load balancing distributes load/requests between backends.
	LoadBalancing *LoadBalancing `json:"load_balancing,omitempty"`

	// Health checks update the status of backends, whether they are
	// up or down. Down backends will not be proxied to.
	HealthChecks *HealthChecks `json:"health_checks,omitempty"`

	// Upstreams is the static list of backends to proxy to.
	Upstreams UpstreamPool `json:"upstreams,omitempty"`

	// A module for retrieving the list of upstreams dynamically. Dynamic
	// upstreams are retrieved at every iteration of the proxy loop for
	// each request (i.e. before every proxy attempt within every request).
	// Active health checks do not work on dynamic upstreams, and passive
	// health checks are only effective on dynamic upstreams if the proxy
	// server is busy enough that concurrent requests to the same backends
	// are continuous. Instead of health checks for dynamic upstreams, it
	// is recommended that the dynamic upstream module only return available
	// backends in the first place.
	DynamicUpstreamsRaw json.RawMessage `json:"dynamic_upstreams,omitempty" caddy:"namespace=http.reverse_proxy.upstreams inline_key=source"`

	// Adjusts how often to flush the response buffer. By default,
	// no periodic flushing is done. A negative value disables
	// response buffering, and flushes immediately after each
	// write to the client. This option is ignored when the upstream's
	// response is recognized as a streaming response, or if its
	// content length is -1; for such responses, writes are flushed
	// to the client immediately.
	FlushInterval caddy.Duration `json:"flush_interval,omitempty"`

	// A list of IP ranges (supports CIDR notation) from which
	// X-Forwarded-* header values should be trusted. By default,
	// no proxies are trusted, so existing values will be ignored
	// when setting these headers. If the proxy is trusted, then
	// existing values will be used when constructing the final
	// header values.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`

	// Headers manipulates headers between Caddy and the backend.
	// By default, all headers are passed-thru without changes,
	// with the exceptions of special hop-by-hop headers.
	//
	// X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host
	// are also set implicitly.
	Headers *headers.Handler `json:"headers,omitempty"`

	// If nonzero, the entire request body up to this size will be read
	// and buffered in memory before being proxied to the backend. This
	// should be avoided if at all possible for performance reasons, but
	// could be useful if the backend is intolerant of read latency or
	// chunked encodings. An incremental request with an explicitly configured
	// buffer receives a 501 response. A transport-supplied default is bypassed
	// only when the request already meets the transport's framing requirements.
	// Only fully buffered bodies can be replayed after an upstream reads them.
	// Bodies reaching a positive limit remain streaming and cannot be retried
	// after data is read from them; -1 buffers without a size limit.
	RequestBuffers int64 `json:"request_buffers,omitempty"`

	// Extends request_buffers with opt-in disk buffering for unknown-length
	// request bodies. The entire body is buffered before dialing an upstream,
	// spilling to temporary files above the request_buffers memory threshold.
	// Requires a positive, finite request_buffers value. If omitted, the existing
	// memory-only buffering behavior is retained, including its streaming fallback.
	RequestBufferOptions *RequestBufferOptions `json:"request_buffer_options,omitempty"`

	// If nonzero, the entire response body up to this size will be read
	// and buffered in memory before being proxied to the client. This
	// should be avoided if at all possible for performance reasons, but
	// could be useful if the backend has tighter memory constraints. Forwarding
	// an incremental response with content produces a 501 response whenever
	// buffering is configured.
	ResponseBuffers int64 `json:"response_buffers,omitempty"`

	// The name identifying this proxy in the Proxy-Status response header
	// field (RFC 9209). It has to identify the deployment rather than the
	// software, so there is no sensible default: a service name
	// ("ExampleCDN"), a hostname ("proxy-3.example.com") or an IP address
	// are all appropriate. This is used when Caddy refuses to forward a
	// message marked Incremental. When empty, no Proxy-Status field is generated.
	ProxyStatusName string `json:"proxy_status_name,omitempty"`

	// If nonzero, streaming requests such as WebSockets will be
	// forcibly closed at the end of the timeout. Default: no timeout.
	StreamTimeout caddy.Duration `json:"stream_timeout,omitempty"`

	// The size of the buffer used for each direction of streaming
	// requests such as WebSockets. If zero, the default size is 32 KiB.
	// This only affects upgraded bidirectional streams, not normal
	// request or response buffering.
	StreamBufferSize int `json:"stream_buffer_size,omitempty"`

	// If nonzero, streaming requests such as WebSockets will not be
	// closed when the proxy config is unloaded, and instead the stream
	// will remain open until the delay is complete. In other words,
	// enabling this prevents streams from closing when Caddy's config
	// is reloaded. Enabling this may be a good idea to avoid a thundering
	// herd of reconnecting clients which had their connections closed
	// by the previous config closing. Default: no delay.
	StreamCloseDelay caddy.Duration `json:"stream_close_delay,omitempty"`

	// If true, upgraded connections such as WebSockets are detached from
	// the handler and retained across config reloads when their upstream
	// still exists in the new config. Connections using upstreams that are
	// removed are closed during cleanup. By default this is false, preserving
	// legacy behavior where upgraded connections are closed on reload
	// (optionally delayed by stream_close_delay).
	// Only http1.1 websocket connections are affected, websockets for h2/h3
	// are not affected. If true, bytes transferred for http1.1 in the access
	// logs will be zero but those stats can be found in the stream logs for
	// http1/2/3 regardless if this is enabled.
	StreamDetached bool `json:"stream_detached,omitempty"`

	// Controls logging behavior for upgraded stream lifecycle events.
	// If omitted, defaults are used (level=DEBUG, logger_name="http.handlers.reverse_proxy.stream").
	StreamLogs *StreamLogs `json:"stream_logs,omitempty"`

	// If configured, rewrites the copy of the upstream request.
	// Allows changing the request method and URI (path and query).
	// Since the rewrite is applied to the copy, it does not persist
	// past the reverse proxy handler.
	// If the method is changed to `GET` or `HEAD`, the request body
	// will not be copied to the backend. This allows a later request
	// handler -- either in a `handle_response` route, or after -- to
	// read the body.
	// By default, no rewrite is performed, and the method and URI
	// from the incoming request is used as-is for proxying.
	Rewrite *rewrite.Rewrite `json:"rewrite,omitempty"`

	// List of handlers and their associated matchers to evaluate
	// after successful roundtrips. The first handler that matches
	// the response from a backend will be invoked. The response
	// body from the backend will not be written to the client;
	// it is up to the handler to finish handling the response.
	// If passive health checks are enabled, any errors from the
	// handler chain will not affect the health status of the
	// backend.
	//
	// Three new placeholders are available in this handler chain:
	// - `{http.reverse_proxy.status_code}` The status code from the response
	// - `{http.reverse_proxy.status_text}` The status text from the response
	// - `{http.reverse_proxy.header.*}` The headers from the response
	HandleResponse []caddyhttp.ResponseHandler `json:"handle_response,omitempty"`

	// If set, the proxy will write very detailed logs about its
	// inner workings. Enable this only when debugging, as it
	// will produce a lot of output.
	//
	// EXPERIMENTAL: This feature is subject to change or removal.
	VerboseLogs bool `json:"verbose_logs,omitempty"`

	Transport        http.RoundTripper `json:"-"`
	CB               CircuitBreaker    `json:"-"`
	DynamicUpstreams UpstreamSource    `json:"-"`

	// transportHeaderOps is a set of header operations provided
	// by the transport at provision time, if the transport
	// implements TransportHeaderOpsProvider. These ops are
	// applied before any user-configured header ops so the
	// user can override transport defaults.
	transportHeaderOps *headers.HeaderOps

	// requestBuffersFromTransport distinguishes a transport default from an
	// operator-configured buffer. Incremental forwarding may bypass the former
	// only when the request already meets the transport's framing requirements.
	requestBuffersFromTransport bool

	// Holds the parsed CIDR ranges from TrustedProxies
	trustedProxies []netip.Prefix

	// Parses handle_response and replace_status while adapting a Caddyfile
	responseParser handleresponse.Parser

	// Tracks hijacked/upgraded connections (WebSocket etc.) so they can be
	// closed when their upstream is removed from the config.
	tunnelTracker *tunnelTracker

	// tracedTransport wraps Transport to emit OpenTelemetry client spans
	// for upstream round trips when the request is being traced.
	tracedTransport http.RoundTripper

	ctx    caddy.Context
	logger *zap.Logger
	events *caddyevents.App

	streamLogLevel      zapcore.Level
	streamLogLoggerName string
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.reverse_proxy",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision ensures that h is set up properly before use.
func (h *Handler) Provision(ctx caddy.Context) error {
	if h.RequestBufferOptions != nil {
		if err := h.RequestBufferOptions.provision(h.RequestBuffers); err != nil {
			return fmt.Errorf("request_buffer_options: %w", err)
		}
	}

	eventAppIface, err := ctx.App("events")
	if err != nil {
		return fmt.Errorf("getting events app: %v", err)
	}
	h.events = eventAppIface.(*caddyevents.App)
	h.ctx = ctx
	h.logger = ctx.Logger()
	h.tunnelTracker = newTunnelTracker(h.logger, time.Duration(h.StreamCloseDelay))
	h.streamLogLevel = defaultStreamLogLevel
	h.streamLogLoggerName = defaultStreamLoggerName
	if h.StreamLogs != nil {
		if h.StreamLogs.Level != "" {
			lvl, err := zapcore.ParseLevel(strings.ToLower(strings.TrimSpace(h.StreamLogs.Level)))
			if err != nil {
				return fmt.Errorf("invalid stream_logs.level %q: %w", h.StreamLogs.Level, err)
			}
			h.streamLogLevel = lvl
		}
		if name := strings.TrimSpace(h.StreamLogs.LoggerName); name != "" {
			h.streamLogLoggerName = name
		}
	}

	if h.StreamDetached {
		registerDetachedTunnelTrackers(h.tunnelTracker)
	}

	// warn about unsafe buffering config
	if h.RequestBuffers == -1 || h.ResponseBuffers == -1 {
		h.logger.Warn("UNLIMITED BUFFERING: buffering is enabled without any cap on buffer size, which can result in OOM crashes")
	}

	// start by loading modules
	if h.TransportRaw != nil {
		mod, err := ctx.LoadModule(h, "TransportRaw")
		if err != nil {
			return fmt.Errorf("loading transport: %v", err)
		}
		h.Transport = mod.(http.RoundTripper)

		// set default buffer sizes if applicable
		if bt, ok := h.Transport.(BufferedTransport); ok {
			reqBuffers, respBuffers := bt.DefaultBufferSizes()
			if h.RequestBuffers == 0 {
				h.RequestBuffers = reqBuffers
				h.requestBuffersFromTransport = reqBuffers != 0
			}
			if h.ResponseBuffers == 0 {
				h.ResponseBuffers = respBuffers
			}
		}
	}
	if h.LoadBalancing != nil && h.LoadBalancing.SelectionPolicyRaw != nil {
		mod, err := ctx.LoadModule(h.LoadBalancing, "SelectionPolicyRaw")
		if err != nil {
			return fmt.Errorf("loading load balancing selection policy: %s", err)
		}
		h.LoadBalancing.SelectionPolicy = mod.(Selector)
	}
	if h.CBRaw != nil {
		mod, err := ctx.LoadModule(h, "CBRaw")
		if err != nil {
			return fmt.Errorf("loading circuit breaker: %s", err)
		}
		h.CB = mod.(CircuitBreaker)
	}
	if h.DynamicUpstreamsRaw != nil {
		mod, err := ctx.LoadModule(h, "DynamicUpstreamsRaw")
		if err != nil {
			return fmt.Errorf("loading upstream source module: %v", err)
		}
		h.DynamicUpstreams = mod.(UpstreamSource)
	}

	// parse trusted proxy CIDRs ahead of time
	for _, str := range h.TrustedProxies {
		if strings.Contains(str, "/") {
			ipNet, err := netip.ParsePrefix(str)
			if err != nil {
				return fmt.Errorf("parsing CIDR expression: '%s': %v", str, err)
			}
			h.trustedProxies = append(h.trustedProxies, ipNet)
		} else {
			ipAddr, err := netip.ParseAddr(str)
			if err != nil {
				return fmt.Errorf("invalid IP address: '%s': %v", str, err)
			}
			ipNew := netip.PrefixFrom(ipAddr, ipAddr.BitLen())
			h.trustedProxies = append(h.trustedProxies, ipNew)
		}
	}

	// ensure any embedded headers handler module gets provisioned
	// (see https://caddy.community/t/set-cookie-manipulation-in-reverse-proxy/7666?u=matt
	// for what happens if we forget to provision it)
	if h.Headers != nil {
		err := h.Headers.Provision(ctx)
		if err != nil {
			return fmt.Errorf("provisioning embedded headers handler: %v", err)
		}
	}

	if h.Rewrite != nil {
		err := h.Rewrite.Provision(ctx)
		if err != nil {
			return fmt.Errorf("provisioning rewrite: %v", err)
		}
	}

	// set up transport
	if h.Transport == nil {
		t := &HTTPTransport{}
		err := t.Provision(ctx)
		if err != nil {
			return fmt.Errorf("provisioning default transport: %v", err)
		}
		h.Transport = t
	}

	h.tracedTransport = newTracedTransport(h.Transport)

	// If the transport can provide header ops, cache them now so we don't
	// have to compute them per-request. Provision the HeaderOps if present
	// so any runtime artifacts (like precompiled regex) are prepared.
	if tph, ok := h.Transport.(RequestHeaderOpsTransport); ok {
		h.transportHeaderOps = tph.RequestHeaderOps()
		if h.transportHeaderOps != nil {
			if err := h.transportHeaderOps.Provision(ctx); err != nil {
				return fmt.Errorf("provisioning transport header ops: %v", err)
			}
		}
	}

	// set up load balancing
	if h.LoadBalancing == nil {
		h.LoadBalancing = new(LoadBalancing)
	}
	if h.LoadBalancing.SelectionPolicy == nil {
		h.LoadBalancing.SelectionPolicy = RandomSelection{}
	}
	if h.LoadBalancing.TryDuration > 0 && h.LoadBalancing.TryInterval == 0 {
		// a non-zero try_duration with a zero try_interval
		// will always spin the CPU for try_duration if the
		// upstream is local or low-latency; avoid that by
		// defaulting to a sane wait period between attempts
		h.LoadBalancing.TryInterval = caddy.Duration(250 * time.Millisecond)
	}
	lbMatcherSets, err := ctx.LoadModule(h.LoadBalancing, "RetryMatchRaw")
	if err != nil {
		return err
	}
	err = h.LoadBalancing.RetryMatch.FromInterface(lbMatcherSets)
	if err != nil {
		return err
	}

	// set up upstreams
	h.provisionUpstreams(h.Upstreams, false)

	if h.HealthChecks != nil {
		// set defaults on passive health checks, if necessary
		if h.HealthChecks.Passive != nil {
			h.HealthChecks.Passive.logger = h.logger.Named("health_checker.passive")
			if h.HealthChecks.Passive.MaxFails == 0 {
				h.HealthChecks.Passive.MaxFails = 1
			}
		}

		// if active health checks are enabled, configure them and start a worker
		if h.HealthChecks.Active != nil {
			err := h.HealthChecks.Active.Provision(ctx, h)
			if err != nil {
				return err
			}

			if h.HealthChecks.Active.IsEnabled() {
				go h.activeHealthChecker()
			}
		}
	}

	// set up any response routes
	for i, rh := range h.HandleResponse {
		err := rh.Provision(ctx)
		if err != nil {
			return fmt.Errorf("provisioning response handler %d: %v", i, err)
		}
	}

	upstreamHealthyUpdater := newMetricsUpstreamsHealthyUpdater(h, ctx)
	upstreamHealthyUpdater.init()

	return nil
}

func (h Handler) streamLogsSkipHandshake() bool {
	return h.StreamLogs != nil && h.StreamLogs.SkipHandshake
}

func (h Handler) streamLoggerForRequest(req *http.Request) *zap.Logger {
	name := strings.TrimSpace(h.streamLogLoggerName)
	if name == "" {
		name = defaultStreamLoggerName
	}

	if name == streamLoggerNameUseAccess {
		logger := caddy.Log().Named(defaultAccessLoggerBase)
		names := caddyhttp.GetVar(req.Context(), caddyhttp.AccessLoggerNameVarKey)
		namesSlice, ok := names.([]any)
		if !ok {
			return logger
		}
		for _, v := range namesSlice {
			name, ok := v.(string)
			if !ok {
				continue
			}
			if name == "" {
				return logger
			}
			return logger.Named(name)
		}
		return logger
	}

	return caddy.Log().Named(name)
}

var (
	detachedTunnelTrackers   = make(map[*tunnelTracker]struct{})
	detachedTunnelTrackersMu sync.Mutex
)

func registerDetachedTunnelTrackers(ts *tunnelTracker) {
	detachedTunnelTrackersMu.Lock()
	defer detachedTunnelTrackersMu.Unlock()
	detachedTunnelTrackers[ts] = struct{}{}
}

func notifyDetachedTunnelTrackersOfUpstreamRemoval(upstream string, self *tunnelTracker) error {
	detachedTunnelTrackersMu.Lock()
	trackers := make([]*tunnelTracker, 0, len(detachedTunnelTrackers))
	for tunnel := range detachedTunnelTrackers {
		trackers = append(trackers, tunnel)
	}
	detachedTunnelTrackersMu.Unlock()

	// Connection deletion unregisters empty trackers. Do not hold the
	// registry lock while acquiring tracker locks or closing connections.
	// One deadline for every tracker; see closeConnectionsLocked.
	deadline := time.Now().Add(closeControlWriteTimeout)
	var err error
	for _, tunnel := range trackers {
		if closeErr := tunnel.closeConnectionsForUpstream(upstream, deadline); closeErr != nil && tunnel == self && err == nil {
			err = closeErr
		}
	}
	return err
}

func unregisterDetachedTunnelTrackers(ts *tunnelTracker) {
	detachedTunnelTrackersMu.Lock()
	defer detachedTunnelTrackersMu.Unlock()
	delete(detachedTunnelTrackers, ts)
}

// Cleanup cleans up the resources made by h.
func (h *Handler) Cleanup() error {
	// even if StreamDetached is true, extended connect websockets may still be running
	err := h.tunnelTracker.cleanupAttachedConnections()
	for _, upstream := range h.Upstreams {
		// hosts.Delete returns deleted=true when the ref count reaches zero,
		// meaning no other active config references this upstream. In that
		// case close any tunnels proxying to it; otherwise let them survive
		// to their natural end since the upstream is still in use.
		deleted, _ := hosts.Delete(upstream.String())
		if deleted {
			if closeErr := notifyDetachedTunnelTrackersOfUpstreamRemoval(upstream.String(), h.tunnelTracker); closeErr != nil && err == nil {
				err = closeErr
			}
		}
	}
	return err
}

// bodyNopCloserIfNotRead wraps a request body to prevent closing if not read, i.e., when
// dialing to upstream fails.
// It will close the body as normal if the body is read. A body that is empty on
// its first read (such as an HTTP/3 GET, which has an unknown length and is
// probed by the transport) is not considered consumed, so it remains retryable.
type bodyNopCloserIfNotRead struct {
	io.ReadCloser
	mu        sync.Mutex
	reading   int  // reads in progress
	consumed  bool // data, a read error, or an interrupted read was observed
	empty     bool // EOF was reached without consuming any data
	closed    bool
	readErr   error // first error reading from the client, other than EOF
	closeOnce sync.Once
	closeErr  error
}

func (b *bodyNopCloserIfNotRead) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, net.ErrClosed
	}
	if b.empty {
		b.mu.Unlock()
		return 0, io.EOF
	}
	b.reading++
	b.mu.Unlock()

	n, err := b.ReadCloser.Read(p)

	b.mu.Lock()
	b.reading--
	if err != nil && err != io.EOF && !b.closed && b.readErr == nil {
		b.readErr = err
	}
	if n > 0 || (err != nil && err != io.EOF) {
		b.consumed = true
	} else if err == io.EOF && !b.consumed {
		b.empty = true
	}
	b.mu.Unlock()
	return n, err
}

func (b *bodyNopCloserIfNotRead) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		// closing the stream is the only way to interrupt a blocked read,
		// after which the stream can no longer be replayed
		if b.reading > 0 {
			b.consumed = true
		}
		consumed := b.consumed
		b.mu.Unlock()
		if consumed {
			b.closeErr = b.ReadCloser.Close()
		}
	})
	return b.closeErr
}

// didRead reports whether the stream was (or may have been) partially consumed.
func (b *bodyNopCloserIfNotRead) didRead() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.consumed
}

// clientError returns the error that interrupted reading the body from the
// client, if any. Reads interrupted by closing the body don't count.
func (b *bodyNopCloserIfNotRead) clientError() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.readErr
}

// isEmpty reports whether the stream ended without yielding any data.
func (b *bodyNopCloserIfNotRead) isEmpty() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.empty && !b.consumed
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)

	// prepare the request for proxying; this is needed only once
	clonedReq, err := h.prepareRequest(r, repl)
	if err != nil {
		if errors.Is(err, errIncrementalRefused) {
			return h.refuseIncremental(w, nil)
		}
		return caddyhttp.Error(http.StatusInternalServerError,
			fmt.Errorf("preparing request for upstream round-trip: %w", err))
	}

	// The proxy owns this buffer until all attempts finish. Each attempt gets an
	// independent reader; transport Close calls must not remove the backing file.
	spooledReqBody, _ := clonedReq.Body.(*spooledBody)
	if spooledReqBody != nil {
		defer func() {
			if err := spooledReqBody.Close(); err != nil {
				h.logger.Warn("cleaning up request buffer", zap.Error(err))
			}
		}()
		clonedReq.Body = io.NopCloser(spooledReqBody.reader())
	}

	// websocket over http2 or http3 if extended connect is enabled, assuming backend doesn't support this, the request will be modified to http1.1 upgrade
	// Both use the same upgrade mechanism: server advertizes extended connect support, and client sends the pseudo header :protocol in a CONNECT request
	// The quic-go http3 implementation also puts :protocol in r.Proto for CONNECT requests (quic-go/http3/headers.go@70-72,185,203)
	// TODO: once we can reliably detect backend support this, it can be removed for those backends
	if (r.ProtoMajor == 2 && r.Method == http.MethodConnect && r.Header.Get(":protocol") == "websocket") ||
		(r.ProtoMajor == 3 && r.Method == http.MethodConnect && r.Proto == "websocket") {
		clonedReq.Header.Del(":protocol")
		// keep the body for later use. http1.1 upgrade uses http.NoBody
		caddyhttp.SetVar(clonedReq.Context(), "extended_connect_websocket_body", clonedReq.Body)
		clonedReq.Body = http.NoBody
		clonedReq.Method = http.MethodGet
		clonedReq.Header.Set("Upgrade", "websocket")
		clonedReq.Header.Set("Connection", "Upgrade")
		key := make([]byte, 16)
		_, randErr := rand.Read(key)
		if randErr != nil {
			return randErr
		}
		clonedReq.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))
	}

	// we will need the original headers and Host value if
	// header operations are configured; this is so that each
	// retry can apply the modifications, because placeholders
	// may be used which depend on the selected upstream for
	// their values
	reqHost := clonedReq.Host
	reqHeader := clonedReq.Header
	requestWasIncremental := caddyhttp.IsIncremental(reqHeader)

	// If the request contained a body, keep it open on dial errors.
	// cloneRequest does a shallow copy, so clonedReq.Body and
	// r.Body share the same io.ReadCloser — a dial-failure Close()
	// would kill the original body for all subsequent retry
	// attempts or subsequent handlers. The real body is closed by
	// the HTTP server when the handler returns.
	//
	// If the body was already fully buffered (via request_buffers),
	// we retain ownership so the retry loop can replay it
	// from the beginning on each attempt. (see #6259, #7546, #7713)
	var bufferedReqBody *bodyReadCloser
	var streamingReqBody io.ReadCloser
	if clonedReq.Body != nil {
		if reqBodyBuf, ok := clonedReq.Body.(*bodyReadCloser); ok {
			defer reqBodyBuf.Close()
			if reqBodyBuf.body == nil {
				bufferedReqBody = reqBodyBuf
			}
		}
		if bufferedReqBody == nil && spooledReqBody == nil {
			streamingReqBody = clonedReq.Body
		}
	}

	start := time.Now()
	defer func() {
		// total proxying duration, including time spent on LB and retries
		repl.Set("http.reverse_proxy.duration", time.Since(start))
		repl.Set("http.reverse_proxy.duration_ms", time.Since(start).Seconds()*1e3) // multiply seconds to preserve decimal (see #4666)
	}()

	// in the proxy loop, each iteration is an attempt to proxy the request,
	// and because we may retry some number of times, carry over the error
	// from previous tries because of the nuances of load balancing & retries
	var proxyErr error
	var retries int
	for {
		// if the request body was buffered (and only the entire body, hence no body
		// set to read from after the buffer), make reading from the body idempotent
		// and reusable, so if a backend partially or fully reads the body but then
		// produces an error, the request can be repeated to the next backend with
		// the full body (retries should only happen for idempotent requests) (see #6259)
		var attemptBody *bodyNopCloserIfNotRead
		if bufferedReqBody != nil {
			clonedReq.Body = &bufferedBodyReader{owner: bufferedReqBody}
		} else if streamingReqBody == http.NoBody {
			clonedReq.Body = http.NoBody
		} else if streamingReqBody != nil {
			attemptBody = &bodyNopCloserIfNotRead{ReadCloser: streamingReqBody}
			clonedReq.Body = attemptBody
		}
		if spooledReqBody != nil {
			clonedReq.Body = io.NopCloser(spooledReqBody.reader())
		}

		var done bool
		done, proxyErr = h.proxyLoopIteration(clonedReq, r, w, proxyErr, start, retries, repl, reqHeader, reqHost, requestWasIncremental, next)
		if attemptBody != nil {
			// Retire this attempt before deciding whether to reuse the stream.
			// RoundTrippers may close or read the body asynchronously.
			attemptBody.Close()
			if attemptBody.didRead() {
				done = true
			} else if attemptBody.isEmpty() {
				// the stream is drained but nothing was lost; replay it as empty
				streamingReqBody = http.NoBody
			}
		}
		if done {
			break
		}
		if h.VerboseLogs {
			var lbWait time.Duration
			if h.LoadBalancing != nil {
				lbWait = time.Duration(h.LoadBalancing.TryInterval)
			}
			if c := h.logger.Check(zapcore.DebugLevel, "retrying"); c != nil {
				c.Write(zap.Error(proxyErr), zap.Duration("after", lbWait))
			}
		}
		retries++
	}

	// number of retries actually performed
	repl.Set("http.reverse_proxy.retries", retries)

	if proxyErr != nil {
		return statusError(proxyErr)
	}

	return nil
}

// proxyLoopIteration implements an iteration of the proxy loop. Despite the enormous amount of local state
// that has to be passed in, we brought this into its own method so that we could run defer more easily.
// It returns true when the loop is done and should break; false otherwise. The error value returned should
// be assigned to the proxyErr value for the next iteration of the loop (or the error handled after break).
func (h *Handler) proxyLoopIteration(r *http.Request, origReq *http.Request, w http.ResponseWriter, proxyErr error, start time.Time, retries int,
	repl *caddy.Replacer, reqHeader http.Header, reqHost string, requestWasIncremental bool, next caddyhttp.Handler,
) (bool, error) {
	// get the updated list of upstreams
	upstreams := h.Upstreams
	if h.DynamicUpstreams != nil {
		if retries > 0 {
			// after a failure (and thus during a retry), give dynamic upstream modules an opportunity
			// to purge their relevant cache entries so we don't keep retrying bad upstreams
			if cachingDynamicUpstreams, ok := h.DynamicUpstreams.(CachingUpstreamSource); ok {
				if err := cachingDynamicUpstreams.ResetCache(r); err != nil {
					if c := h.logger.Check(zapcore.ErrorLevel, "failed clearing dynamic upstream source's cache"); c != nil {
						c.Write(zap.Error(err))
					}
				}
			}
		}
		dUpstreams, err := h.DynamicUpstreams.GetUpstreams(r)
		if err != nil {
			if c := h.logger.Check(zapcore.ErrorLevel, "failed getting dynamic upstreams; falling back to static upstreams"); c != nil {
				c.Write(zap.Error(err))
			}
		} else {
			upstreams = dUpstreams
			h.provisionUpstreams(dUpstreams, true)
			if c := h.logger.Check(zapcore.DebugLevel, "provisioned dynamic upstreams"); c != nil {
				c.Write(zap.Int("count", len(dUpstreams)))
			}
		}
	}

	// choose an available upstream
	upstream := h.LoadBalancing.SelectionPolicy.Select(upstreams, r, w)
	if upstream == nil {
		if proxyErr == nil {
			proxyErr = caddyhttp.Error(http.StatusServiceUnavailable, errNoUpstream)
		}
		if !h.LoadBalancing.tryAgain(h.ctx, start, retries, proxyErr, r, h.logger) {
			return true, proxyErr
		}
		return false, proxyErr
	}

	// the dial address may vary per-request if placeholders are
	// used, so perform those replacements here; the resulting
	// DialInfo struct should have valid network address syntax
	dialInfo, err := upstream.fillDialInfo(repl)
	if err != nil {
		return true, fmt.Errorf("making dial info: %v", err)
	}

	if c := h.logger.Check(zapcore.DebugLevel, "selected upstream"); c != nil {
		c.Write(
			zap.String("dial", dialInfo.Address),
			zap.Int("total_upstreams", len(upstreams)),
		)
	}

	// set placeholders with information about this upstream
	repl.Set("http.reverse_proxy.upstream.address", dialInfo.String())
	repl.Set("http.reverse_proxy.upstream.hostport", dialInfo.Address)
	repl.Set("http.reverse_proxy.upstream.host", dialInfo.Host)
	repl.Set("http.reverse_proxy.upstream.port", dialInfo.Port)
	repl.Set("http.reverse_proxy.upstream.requests", upstream.Host.NumRequests())
	repl.Set("http.reverse_proxy.upstream.max_requests", upstream.MaxRequests)
	repl.Set("http.reverse_proxy.upstream.fails", upstream.Host.Fails())

	// mutate request headers according to this upstream;
	// because we're in a retry loop, we have to copy headers
	// (and the r.Host value) from the original so that each
	// retry is identical to the first. If either transport or
	// user ops exist, apply them in order (transport first,
	// then user, so user's config wins).
	var userOps *headers.HeaderOps
	if h.Headers != nil {
		userOps = h.Headers.Request
	}
	transportOps := h.transportHeaderOps
	if transportOps != nil || userOps != nil {
		r.Header = make(http.Header)
		copyHeader(r.Header, reqHeader)
		r.Host = reqHost
		if transportOps != nil {
			transportOps.ApplyToRequest(r)
		}
		if userOps != nil {
			userOps.ApplyToRequest(r)
		}
	}
	if !requestWasIncremental && requestHasContent(r) && caddyhttp.IsIncremental(r.Header) &&
		(h.RequestBuffers != 0 || r.ContentLength < 0 && h.transportRequiresContentLength()) {
		return true, h.refuseIncremental(w, nil)
	}
	normalizeIncrementalRequest(r)

	// normalize websocket headers for compatibility with older servers
	if upgradeType(r.Header) != "" {
		normalizeWebsocketHeaders(r.Header)
	}

	// proxy the request to that upstream
	proxyErr = h.reverseProxy(w, r, origReq, repl, dialInfo, next)
	if proxyErr == nil {
		return true, nil
	}
	if errors.Is(proxyErr, context.Canceled) {
		// context.Canceled happens when the downstream client cancels the
		// request, which is not our failure; don't retry or ding the upstream.
		// Record a 499 (client closed request) so the access log reflects the
		// disconnect instead of a misleading 0 status (see #7396).
		w.WriteHeader(499)
		return true, nil
	}

	// if the handler has already committed a client-visible response
	// (e.g. a successful roundtrip whose handle_response route errored,
	// or a WebTransport upgrade that flushed 200 OK and hijacked the
	// stream), don't retry against another upstream and don't ding the
	// upstream's health status
	if term, ok := proxyErr.(terminalError); ok {
		return true, term.error
	}

	// if the client's request body couldn't be read, that's not the upstream's
	// fault either; not all transports return the error, so get it from the body
	if body, ok := r.Body.(*bodyNopCloserIfNotRead); ok {
		if err := body.clientError(); err != nil {
			return true, clientBodyError(err)
		}
	}

	// a 4xx from the transport means the request itself can't be proxied,
	// so don't retry it or count it against the upstream
	if herr, ok := errors.AsType[caddyhttp.HandlerError](proxyErr); ok && herr.StatusCode >= 400 && herr.StatusCode < 500 {
		return true, proxyErr
	}

	// remember this failure (if enabled); response-based retries
	// are not counted as failures since the upstream did respond
	// successfully - only the response content triggered a retry
	if _, isRetryableResponse := proxyErr.(retryableResponseError); !isRetryableResponse {
		h.countFailure(upstream)
	}

	// if we've tried long enough, break
	if !h.LoadBalancing.tryAgain(h.ctx, start, retries, proxyErr, r, h.logger) {
		return true, proxyErr
	}

	return false, proxyErr
}

// Mapping of the canonical form of the headers, to the RFC 6455 form,
// i.e. `WebSocket` with uppercase 'S'.
var websocketHeaderMapping = map[string]string{
	"Sec-Websocket-Accept":     "Sec-WebSocket-Accept",
	"Sec-Websocket-Extensions": "Sec-WebSocket-Extensions",
	"Sec-Websocket-Key":        "Sec-WebSocket-Key",
	"Sec-Websocket-Protocol":   "Sec-WebSocket-Protocol",
	"Sec-Websocket-Version":    "Sec-WebSocket-Version",
}

// normalizeWebsocketHeaders ensures we use the standard casing as per
// RFC 6455, i.e. `WebSocket` with uppercase 'S'. Most servers don't
// care about this difference (read headers case insensitively), but
// some do, so this maximizes compatibility with upstreams.
// See https://github.com/caddyserver/caddy/pull/6621
func normalizeWebsocketHeaders(header http.Header) {
	for k, rk := range websocketHeaderMapping {
		if v, ok := header[k]; ok {
			delete(header, k)
			header[rk] = v
		}
	}
}

// prepareRequest clones req so that it can be safely modified without
// changing the original request or introducing data races. It then
// modifies it so that it is ready to be proxied, except for directing
// to a specific upstream. This method adjusts headers and other relevant
// properties of the cloned request and should be done just once (before
// proxying) regardless of proxy retries. This assumes that no mutations
// of the cloned request are performed by h during or after proxying.
func (h Handler) prepareRequest(req *http.Request, repl *caddy.Replacer) (*http.Request, error) {
	// before cloning, so that a later handler also gets the whole body
	normalizeEmptyHTTP3Body(req)

	origReq := req
	req = cloneRequest(req)

	// if enabled, perform rewrites on the cloned request; if
	// a method rewrite results in GET or HEAD, prevent the
	// request body from being copied to the upstream
	if h.Rewrite != nil {
		changed := h.Rewrite.Rewrite(req, repl)
		if changed && h.Rewrite.Method != "" && (req.Method == http.MethodGet || req.Method == http.MethodHead) {
			req.ContentLength = 0
			req.Body = nil
		}
	}

	if req.Body != nil {
		// net/http fills in the incoming trailers only when Body.Read reaches
		// EOF. Keep an independent map, but update it in that same Read before
		// the transport writes the trailers. Install this before buffering,
		// which may itself consume the body to EOF before the round trip.
		filter := h.newRequestTrailerFilter(req, repl)
		if req.Trailer == nil {
			req.Trailer = make(http.Header)
		}
		maps.DeleteFunc(req.Trailer, filter.drop)
		req.Body = &requestBodyWithTrailers{ReadCloser: req.Body, original: origReq, trailer: req.Trailer, filter: filter}
	}

	// Fully buffering the request is incompatible with incremental forwarding.
	// A negative length is treated as potential content because determining
	// whether it is empty would itself require waiting for the stream to end.
	if h.incrementalRequestConflicts(req) {
		return nil, errIncrementalRefused
	}
	normalizeIncrementalRequest(req)

	// if enabled, buffer client request; this should only be
	// enabled if the upstream requires it and does not work
	// with "slow clients" (gunicorn, etc.) - this obviously
	// has a perf overhead and makes the proxy at risk of
	// exhausting memory and more susceptible to slowloris
	// attacks, so it is strongly recommended to only use this
	// feature if absolutely required, if read timeouts are
	// set, and if body size is limited
	if h.RequestBufferOptions != nil && req.ContentLength < 0 && req.Body != nil {
		body, err := h.RequestBufferOptions.buffer(req.Context(), req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = body
		req.ContentLength = body.size
		req.Header.Set("Content-Length", strconv.FormatInt(body.size, 10))
		if body.size == 0 {
			_ = body.Close()
		}
	} else if h.RequestBuffers != 0 && req.Body != nil && !caddyhttp.IsIncremental(req.Header) {
		var readBytes int64
		req.Body, readBytes = h.bufferedBody(req.Body, h.RequestBuffers)
		// set Content-Length when body is fully buffered, and clear any
		// incoming chunked transfer encoding so net/http sends Content-Length
		if b, ok := req.Body.(*bodyReadCloser); ok && b.body == nil {
			req.ContentLength = readBytes
			req.Header["Content-Length"] = []string{strconv.FormatInt(req.ContentLength, 10)}
			req.TransferEncoding = nil
		}
	}

	// HTTP/1 upstreams require chunked framing to carry trailers, including
	// when buffering has made the body length known (or the body is empty).
	// Length-required transports such as FastCGI need the buffered length and
	// do not carry HTTP trailers.
	if len(req.Trailer) > 0 && req.Body != nil && !h.transportRequiresContentLength() {
		req.ContentLength = -1
		req.Header.Del("Content-Length")
	}

	if req.ContentLength == 0 {
		if b, ok := req.Body.(*bodyReadCloser); ok {
			b.Close()
		}
		req.Body = nil // Issue golang/go#16036: nil Body for http.Transport retries
	}

	req.Close = false

	// if User-Agent is not set by client, then explicitly
	// disable it so it's not set to default value by std lib
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""}
	}

	// Indicate if request has been conveyed in early data.
	// RFC 8470: "An intermediary that forwards a request prior to the
	// completion of the TLS handshake with its client MUST send it with
	// the Early-Data header field set to “1” (i.e., it adds it if not
	// present in the request). An intermediary MUST use the Early-Data
	// header field if the request might have been subject to a replay and
	// might already have been forwarded by it or another instance
	// (see Section 6.2)."
	if req.TLS != nil && !req.TLS.HandshakeComplete {
		req.Header["Early-Data"] = []string{"1"}
	}

	reqUpgradeType := upgradeType(req.Header)
	removeConnectionHeaders(req.Header)

	// Remove hop-by-hop headers to the backend. Especially
	// important is "Connection" because we want a persistent
	// connection, regardless of what the client sent to us.
	// Issue golang/go#46313: don't skip if field is empty.
	for _, h := range hopHeaders {
		// Issue golang/go#21096: tell backend applications that care about trailer support
		// that we support trailers. (We do, but we don't go out of our way to
		// advertise that unless the incoming client request thought it was worth
		// mentioning.)
		if h == "Te" && httpguts.HeaderValuesContainsToken(req.Header["Te"], "trailers") {
			req.Header["Te"] = []string{"trailers"}
			continue
		}
		// hopHeaders are already canonical, so skip the normalization Del does
		delete(req.Header, h)
	}

	// After stripping all the hop-by-hop connection headers above, add back any
	// necessary for protocol upgrades, such as for websockets.
	if reqUpgradeType != "" {
		req.Header["Connection"] = []string{"Upgrade"}
		req.Header["Upgrade"] = []string{reqUpgradeType}
	}

	// Set up the PROXY protocol info
	address := caddyhttp.GetVar(req.Context(), caddyhttp.ClientIPVarKey).(string)
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		// OK; probably didn't have a port
		if addr, err := netip.ParseAddr(address); err == nil {
			// Ok, only the port was missing
			addrPort = netip.AddrPortFrom(addr, 0)
		}
	}
	proxyProtocolInfo := ProxyProtocolInfo{AddrPort: addrPort}
	caddyhttp.SetVar(req.Context(), proxyProtocolInfoVarKey, proxyProtocolInfo)

	// some of the outbound requests require h1 (e.g. websocket)
	// https://github.com/golang/go/blob/4837fbe4145cd47b43eed66fee9eed9c2b988316/src/net/http/request.go#L1579
	if isWebsocket(req) {
		caddyhttp.SetVar(req.Context(), tlsH1OnlyVarKey, true)
	}

	// Add the supported X-Forwarded-* headers
	err = h.addForwardedHeaders(req)
	if err != nil {
		return nil, err
	}

	// Via header(s)
	req.Header["Via"] = append(req.Header["Via"],
		strconv.Itoa(req.ProtoMajor)+"."+strconv.Itoa(req.ProtoMinor)+" Caddy")

	return req, nil
}

// addForwardedHeaders adds the de-facto standard X-Forwarded-*
// headers to the request before it is sent upstream.
//
// These headers are security sensitive, so care is taken to only
// use existing values for these headers from the incoming request
// if the client IP is trusted (i.e. coming from a trusted proxy
// sitting in front of this server). If the request didn't have
// the headers at all, then they will be added with the values
// that we can glean from the request.
func (h Handler) addForwardedHeaders(req *http.Request) error {
	// Check if the client is a trusted proxy
	trusted := caddyhttp.GetVar(req.Context(), caddyhttp.TrustedProxyVarKey).(bool)

	var clientIP string

	if req.RemoteAddr == "@" {
		// For Unix socket connections, RemoteAddr is "@" which cannot
		// be parsed as host:port. If untrusted, strip forwarded headers
		// for security. If trusted, there is no peer IP to append to
		// X-Forwarded-For, so clientIP stays empty.
		if !trusted {
			delete(req.Header, "X-Forwarded-For")
			delete(req.Header, "X-Forwarded-Proto")
			delete(req.Header, "X-Forwarded-Host")
			return nil
		}
	} else {
		// Parse the remote IP, ignore the error as non-fatal,
		// but the remote IP is required to continue, so we
		// just return early. This should probably never happen
		// though, unless some other module manipulated the request's
		// remote address and used an invalid value.
		var err error
		clientIP, _, err = net.SplitHostPort(req.RemoteAddr)
		if err != nil {
			// Remove the `X-Forwarded-*` headers to avoid upstreams
			// potentially trusting a header that came from the client
			delete(req.Header, "X-Forwarded-For")
			delete(req.Header, "X-Forwarded-Proto")
			delete(req.Header, "X-Forwarded-Host")
			return nil
		}

		// Client IP may contain a zone if IPv6, so we need
		// to pull that out before parsing the IP
		clientIP, _, _ = strings.Cut(clientIP, "%")
		ipAddr, err := netip.ParseAddr(clientIP)

		// If ParseAddr fails (e.g. non-IP network like SCION), we cannot check
		// if it is a trusted proxy by IP range. In this case, we ignore the
		// error and treat the connection as untrusted (or retain existing status).
		if err == nil {
			for _, ipRange := range h.trustedProxies {
				if ipRange.Contains(ipAddr) {
					trusted = true
					break
				}
			}
		}
	}

	// If we aren't the first proxy, and the proxy is trusted,
	// retain prior X-Forwarded-For information as a comma+space
	// separated list and fold multiple headers into one.
	prior, ok, omit := allHeaderValues(req.Header, "X-Forwarded-For")
	if !omit {
		if trusted && ok && prior != "" {
			if clientIP != "" {
				req.Header["X-Forwarded-For"] = []string{prior + ", " + clientIP}
			} else {
				req.Header["X-Forwarded-For"] = []string{prior}
			}
		} else if clientIP != "" {
			req.Header["X-Forwarded-For"] = []string{clientIP}
		}
	}

	// Set X-Forwarded-Proto; many backend apps expect this,
	// so that they can properly craft URLs with the right
	// scheme to match the original request
	proto := "https"
	if req.TLS == nil {
		proto = "http"
	}
	prior, ok, omit = lastHeaderValue(req.Header, "X-Forwarded-Proto")
	if trusted && ok && prior != "" {
		proto = prior
	}
	if !omit {
		req.Header["X-Forwarded-Proto"] = []string{proto}
	}

	// Set X-Forwarded-Host; often this is redundant because
	// we pass through the request Host as-is, but in situations
	// where we proxy over HTTPS, the user may need to override
	// Host themselves, so it's helpful to send the original too.
	host := req.Host
	prior, ok, omit = lastHeaderValue(req.Header, "X-Forwarded-Host")
	if trusted && ok && prior != "" {
		host = prior
	}
	if !omit {
		req.Header["X-Forwarded-Host"] = []string{host}
	}

	return nil
}

// reverseProxy performs a round-trip to the given backend and processes the response with the client.
// (This method is mostly the beginning of what was borrowed from the net/http/httputil package in the
// Go standard library which was used as the foundation.)
func (h *Handler) reverseProxy(rw http.ResponseWriter, req *http.Request, origReq *http.Request, repl *caddy.Replacer, di DialInfo, next caddyhttp.Handler) error {
	_ = di.Upstream.Host.countRequest(1)

	// Increment the in-flight request count
	incInFlightRequest(di.Address)

	//nolint:errcheck
	defer func() {
		di.Upstream.Host.countRequest(-1)
		// Decrement the in-flight request count
		decInFlightRequest(di.Address)
	}()

	// point the request to this upstream
	h.directRequest(req, di)

	server := req.Context().Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
	shouldLogCredentials := server.Logs != nil && server.Logs.ShouldLogCredentials

	// WebTransport: Extended CONNECT :protocol=webtransport can't flow
	// through the normal HTTP round-trip — the session hosts many QUIC
	// streams and datagrams that need bidirectional pumping. Swap
	// RoundTrip for a small hijack helper. Upstream dial failures
	// surface as DialError so the loop can retry across upstreams;
	// pre-upgrade misconfig and post-upgrade failures return
	// terminalError because the response is already committed to the
	// client or no upstream can fix the condition.
	if isWebTransportExtendedConnect(origReq) {
		return h.webTransportHijack(rw, req, origReq, repl, di, server)
	}

	// Forward 1xx status codes, backported from https://github.com/golang/go/pull/53164
	var (
		roundTripMutex sync.Mutex
		roundTripDone  bool
	)
	trace := &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			// Except for HTTP/3, our own server sends 100 Continue once we read
			// the request body, so relaying the upstream's would duplicate it.
			// That makes some clients hang, such as Mono's HttpClient.
			if code == http.StatusContinue && origReq.ProtoMajor != 3 {
				return nil
			}

			roundTripMutex.Lock()
			defer roundTripMutex.Unlock()
			if roundTripDone {
				// If RoundTrip has returned, don't try to further modify
				// the ResponseWriter's header map.
				return nil
			}
			h := rw.Header()
			ownHeaders := maps.Clone(h)
			upstreamHeaders := http.Header(header).Clone()
			stripHopByHopHeaders(upstreamHeaders)
			copyHeader(h, upstreamHeaders)
			rw.WriteHeader(code)

			// Clear headers coming from the backend, keeping our own
			// (it's not automatically done by ResponseWriter.WriteHeader() for 1xx responses)
			clear(h)
			maps.Copy(h, ownHeaders)

			return nil
		},
	}
	// attach to the request information about how to dial the upstream;
	// this is necessary because the information cannot be sufficiently
	// or satisfactorily represented in a URL
	// it's set before request is roundtripped to avoid a race condition when
	// http.Transport reads a newer value to dial a new connection when that new
	// value is updated by another reverse proxy handler, typically forward_auth.
	ctx := context.WithValue(req.Context(), dialInfoCtxKey, di)
	// Record the upstream socket for the websocket close message, since an
	// upgraded HTTP/1 body hides it; see upstreamWriteCloser.
	if isWebsocket(req) {
		upstreamConn := new(atomic.Pointer[net.Conn])
		trace.GotConn = func(info httptrace.GotConnInfo) {
			conn := info.Conn
			upstreamConn.Store(&conn)
		}
		ctx = context.WithValue(ctx, upstreamConnCtxKey, upstreamConn)
	}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))

	// do the round-trip
	start := time.Now()
	res, err := h.roundTrip(req) //nolint:bodyclose // closed after the handle_response routes, or by finalizeResponse
	duration := time.Since(start)

	// record that the round trip is done for the 1xx response handler
	roundTripMutex.Lock()
	roundTripDone = true
	roundTripMutex.Unlock()

	// emit debug log with values we know are safe,
	// or if there is no error, emit fuller log entry
	// (req is only encoded once something is logged; that is safe since it's
	// our own clone, and http.RoundTripper forbids changing it from here on)
	logger := h.logger.WithLazy(
		zap.String("upstream", di.Upstream.String()),
		zap.Duration("duration", duration),
		zap.Object("request", caddyhttp.LoggableHTTPRequest{
			Request:              req,
			ShouldLogCredentials: shouldLogCredentials,
		}),
	)

	const logMessage = "upstream roundtrip"

	if err != nil {
		if c := logger.Check(zapcore.DebugLevel, logMessage); c != nil {
			c.Write(zap.Error(err))
		}
		return err
	}
	if c := logger.Check(zapcore.DebugLevel, logMessage); c != nil {
		c.Write(
			zap.Object("headers", caddyhttp.LoggableHTTPHeader{
				Header:               res.Header,
				ShouldLogCredentials: shouldLogCredentials,
			}),
			zap.Int("status", res.StatusCode),
		)
	}

	h.recordUpstreamRoundTrip(di, repl, res.StatusCode, duration)

	// if enabled, buffer the response body
	if h.ResponseBuffers != 0 && !caddyhttp.IsIncremental(res.Header) {
		res.Body, _ = h.bufferedBody(res.Body, h.ResponseBuffers)
	}

	// set response placeholders so they can be used in retry match
	// expressions and handle_response routes; clear stale header
	// placeholders from a previous attempt first so they don't
	// leak into the next retry evaluation
	repl.DeleteByPrefix("http.reverse_proxy.header.")
	for field, value := range res.Header {
		repl.Set("http.reverse_proxy.header."+field, strings.Join(value, ","))
	}
	repl.Set("http.reverse_proxy.status_code", res.StatusCode)
	repl.Set("http.reverse_proxy.status_text", res.Status)

	// check if the response matches a retry match entry; if so,
	// close the body and return a retryable error so the request
	// is retried with the next upstream. Only evaluate matcher sets
	// with an expression that references response data ({rp.status_code},
	// {rp.header.*}). Request-only matchers (method, path, or an
	// expression without response placeholders) are skipped to avoid
	// retrying every response that matches a request condition
	if h.LoadBalancing != nil && len(h.LoadBalancing.RetryMatch) > 0 {
		for _, matcherSet := range h.LoadBalancing.RetryMatch {
			if !matcherSetReferencesResponse(matcherSet) {
				continue
			}
			match, err := matcherSet.MatchWithError(req)
			if err != nil {
				h.logger.Error("error matching request for retry", zap.Error(err))
				break
			}
			if match {
				res.Body.Close()
				return retryableResponseError{
					error:      fmt.Errorf("upstream response matched retry_match (status %d)", res.StatusCode),
					statusCode: res.StatusCode,
				}
			}
		}
	}

	// see if any response handler is configured for this response from the backend
	for i, rh := range h.HandleResponse {
		if rh.Match != nil && !rh.Match.Match(res.StatusCode, res.Header) {
			continue
		}

		// if configured to only change the status code,
		// do that then continue regular proxy response
		if statusCodeStr := rh.StatusCode.String(); statusCodeStr != "" {
			statusCode, err := strconv.Atoi(repl.ReplaceAll(statusCodeStr, ""))
			if err != nil {
				res.Body.Close()
				return caddyhttp.Error(http.StatusInternalServerError, err)
			}
			if statusCode != 0 {
				res.StatusCode = statusCode
			}
			break
		}

		if c := logger.Check(zapcore.DebugLevel, "handling response"); c != nil {
			c.Write(zap.Int("handler", i))
		}

		// we make some data available via request context to child routes
		// so that they may inherit some options and functions from the
		// handler, and be able to copy the response.
		// we use the original request here, so that any routes from 'next'
		// see the original request rather than the proxy cloned request.
		isFinalized := false
		original := &handleresponse.Response{
			StatusCode: res.StatusCode,
			Header: func() http.Header {
				// hop-by-hop headers belong to the upstream connection
				h := res.Header.Clone()
				stripHopByHopHeaders(h)
				return h
			},
			Write: func(w http.ResponseWriter, r *http.Request, status int) error {
				res.StatusCode = status
				isFinalized = true
				return h.finalizeResponse(w, r, res, repl, start, logger, di.Upstream.String())
			},
		}

		// if this proxy is in another handle_response route, handlers past
		// this proxy (e.g. in forward_auth's 2xx response flow) get the
		// response of that route again
		routeNext := next
		if outer := handleresponse.FromRequest(origReq); outer != nil {
			routeNext = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				return next.ServeHTTP(w, handleresponse.WithResponse(r, outer))
			})
		}

		// pass the request through the response handler routes
		routeErr := rh.Routes.Compile(routeNext).ServeHTTP(rw, handleresponse.WithResponse(origReq, original))

		// close the response body afterwards, since we don't need it anymore;
		// either a route had 'copy_response' which already consumed the body,
		// or some other terminal handler ran which doesn't need the response
		// body after that point (e.g. 'file_server' for X-Accel-Redirect flow),
		// or we fell through to subsequent handlers past this proxy
		// (e.g. forward auth's 2xx response flow).
		if !isFinalized {
			res.Body.Close()
		}

		// wrap any route error in terminalError so the outer loop knows
		// the response is committed and must not be retried
		if routeErr != nil {
			return terminalError{routeErr}
		}

		// we're done handling the response, and we don't want to
		// fall through to the default finalize/copy behaviour
		return nil
	}

	// copy the response body and headers back to the upstream client
	return h.finalizeResponse(rw, req, res, repl, start, logger, di.Upstream.String())
}

// finalizeResponse prepares and copies the response.
func (h *Handler) finalizeResponse(
	rw http.ResponseWriter,
	req *http.Request,
	res *http.Response,
	repl *caddy.Replacer,
	start time.Time,
	logger *zap.Logger,
	upstreamAddr string,
) error {
	responseWasIncremental := caddyhttp.IsIncremental(res.Header)

	// Strip hop-by-hop headers from the upstream response.
	// For 101 Switching Protocols, save the Upgrade value
	// first (handleUpgradeResponse needs it for validation)
	// and restore it with a canonical Connection header.
	upgradeVal := res.Header.Get("Upgrade")

	stripHopByHopHeaders(res.Header)

	if res.StatusCode == http.StatusSwitchingProtocols && upgradeVal != "" {
		res.Header.Set("Upgrade", upgradeVal)
		res.Header.Set("Connection", "Upgrade")
	}

	// deal with 101 Switching Protocols responses: (WebSocket, h2c, etc)
	if res.StatusCode == http.StatusSwitchingProtocols {
		h.handleUpgradeResponse(logger, rw, req, res, upstreamAddr)
		return nil
	}

	// delete our Server header and use Via instead (see #6275)
	rwHeader := rw.Header()
	delete(rwHeader, "Server")
	var protoPrefix string
	if !strings.HasPrefix(strings.ToUpper(res.Proto), "HTTP/") {
		protoPrefix = res.Proto[:strings.Index(res.Proto, "/")+1]
	}
	rwHeader["Via"] = append(rwHeader["Via"], protoPrefix+strconv.Itoa(res.ProtoMajor)+"."+strconv.Itoa(res.ProtoMinor)+" Caddy")

	// apply any response header operations
	if h.Headers != nil && h.Headers.Response != nil {
		if h.Headers.Response.Require == nil ||
			h.Headers.Response.Require.Match(res.StatusCode, res.Header) {
			h.Headers.Response.ApplyTo(res.Header, repl)
		}
	}
	if responseHasContent(req, res) && h.ResponseBuffers != 0 &&
		(responseWasIncremental || caddyhttp.IsIncremental(res.Header)) {
		res.Body.Close()
		return terminalError{h.refuseIncremental(rw, res.Header)}
	}

	copyHeader(rw.Header(), res.Header)

	// The "Trailer" header isn't included in the Transport's response,
	// at least for *http.Transport. Build it up from Trailer.
	maps.DeleteFunc(res.Trailer, dropTrailer)
	announcedTrailers := len(res.Trailer)
	if announcedTrailers > 0 {
		trailerKeys := make([]string, 0, len(res.Trailer))
		for k := range res.Trailer {
			trailerKeys = append(trailerKeys, k)
		}
		rw.Header().Add("Trailer", strings.Join(trailerKeys, ", "))
	}

	rw.WriteHeader(res.StatusCode)
	if h.VerboseLogs {
		logger.Debug("wrote header")
	}

	err := h.copyResponse(rw, res.Body, h.flushInterval(req, res, responseWasIncremental), logger)
	errClose := res.Body.Close() // close now, instead of defer, to populate res.Trailer
	if h.VerboseLogs || errClose != nil {
		if c := logger.Check(zapcore.DebugLevel, "closed response body from upstream"); c != nil {
			c.Write(zap.Error(errClose))
		}
	}
	if err != nil {
		// we're streaming the response and we've already written headers, so
		// there's nothing an error handler can do to recover at this point;
		// we'll just log the error and abort the stream here and panic just as
		// the standard lib's proxy to propagate the stream error.
		// see issue https://github.com/caddyserver/caddy/issues/5951
		lvl := zapcore.WarnLevel
		if isClientCanceledH3(err) {
			// the client canceled the request; expected and not actionable
			// see issue https://github.com/caddyserver/caddy/issues/5766
			lvl = zapcore.DebugLevel
		}
		if c := logger.Check(lvl, "aborting with incomplete response"); c != nil {
			c.Write(zap.Error(err))
		}
		// flush the buffer to ensure the client sees the partial response
		// see: https://github.com/caddyserver/caddy/issues/7845
		//nolint:bodyclose
		http.NewResponseController(rw).Flush()
		// no extra logging from stdlib
		panic(http.ErrAbortHandler)
	}

	// more trailers than announced may have been received
	maps.DeleteFunc(res.Trailer, dropTrailer)

	if len(res.Trailer) > 0 {
		// Force chunking if we saw a response trailer.
		// This prevents net/http from calculating the length for short
		// bodies and adding a Content-Length.
		//nolint:bodyclose
		http.NewResponseController(rw).Flush()
	}

	// total duration spent proxying, including writing response body
	repl.Set("http.reverse_proxy.upstream.duration", time.Since(start))
	repl.Set("http.reverse_proxy.upstream.duration_ms", time.Since(start).Seconds()*1e3)

	if len(res.Trailer) == announcedTrailers {
		copyHeader(rw.Header(), res.Trailer)
		return nil
	}

	for k, vv := range res.Trailer {
		k = http.TrailerPrefix + k
		for _, v := range vv {
			rw.Header().Add(k, v)
		}
	}

	if h.VerboseLogs {
		logger.Debug("response finalized")
	}

	return nil
}

// isClientCanceledH3 returns true if err is an HTTP/3 client canceling
// its request (H3_REQUEST_CANCELLED) while the response was being written.
// The same error read from an HTTP/3 backend is the backend's doing.
func isClientCanceledH3(err error) bool {
	if !errors.Is(err, errWritingDownstream) {
		return false
	}
	h3Err, ok := errors.AsType[*http3.Error](err)
	return ok && h3Err.Remote && h3Err.ErrorCode == http3.ErrCodeRequestCanceled
}

// tryAgain takes the time that the handler was initially invoked,
// the amount of retries already performed, as well as any error
// currently obtained, and the request being tried, and returns
// true if another attempt should be made at proxying the request.
// If true is returned, it has already blocked long enough before
// the next retry (i.e. no more sleeping is needed). If false is
// returned, the handler should stop trying to proxy the request.
func (lb LoadBalancing) tryAgain(ctx caddy.Context, start time.Time, retries int, proxyErr error, req *http.Request, logger *zap.Logger) bool {
	// no retries are configured
	if lb.TryDuration == 0 && lb.Retries == 0 {
		return false
	}

	// if we've tried long enough, break
	if lb.TryDuration > 0 && time.Since(start) >= time.Duration(lb.TryDuration) {
		return false
	}

	// if we've reached the retry limit, break
	if lb.Retries > 0 && retries >= lb.Retries {
		return false
	}

	// if the error occurred while dialing (i.e. a connection
	// could not even be established to the upstream), then it
	// should be safe to retry, since without a connection, no
	// HTTP request can be transmitted; but if the error is not
	// specifically a dialer error, we need to be careful; the
	// dial error may be wrapped, e.g. net/http wraps it in a
	// *net.OpError ("proxyconnect") when a forward proxy is used
	if proxyErr != nil {
		var dialErr DialError
		isDialError := errors.As(proxyErr, &dialErr)
		_, isRetryableResponse := proxyErr.(retryableResponseError)
		herr, isHandlerError := proxyErr.(caddyhttp.HandlerError)

		// if the error occurred after a connection was established,
		// we have to assume the upstream received the request, and
		// retries need to be carefully decided, because some requests
		// are not idempotent; retryableResponseError is excluded here
		// because its retry decision was already made in reverseProxy()
		// when the response matchers were evaluated
		if !isDialError && !isRetryableResponse && (!isHandlerError || !errors.Is(herr, errNoUpstream)) {
			if lb.RetryMatch == nil && req.Method != "GET" {
				// by default, don't retry requests if they aren't GET
				return false
			}

			// set transport error flag so CEL expressions can use
			// {rp.is_transport_error} to decide whether to retry
			repl, _ := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
			if repl != nil {
				repl.Set("http.reverse_proxy.is_transport_error", true)
				defer repl.Delete("http.reverse_proxy.is_transport_error")
			}

			match, err := lb.RetryMatch.AnyMatchWithError(req)
			if err != nil {
				logger.Error("error matching request for retry", zap.Error(err))
				return false
			}
			if !match {
				return false
			}
		}
	}

	// fast path; if the interval is zero, we don't need to wait
	if lb.TryInterval == 0 {
		return true
	}

	// otherwise, wait and try the next available host
	timer := time.NewTimer(time.Duration(lb.TryInterval))
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		if !timer.Stop() {
			// if the timer has been stopped then read from the channel
			<-timer.C
		}
		return false
	}
}

// newTracedTransport wraps rt so that round trips are recorded as
// OpenTelemetry client spans. The tracer provider is taken from the span
// in the request context (set by the tracing handler), so the wrapper does
// not depend on any global tracer provider.
func newTracedTransport(rt http.RoundTripper) http.RoundTripper {
	return otelhttp.NewTransport(rt,
		otelhttp.WithPropagators(autoprop.NewTextMapPropagator()),
		otelhttp.WithClientTrace(tracePeer),
	)
}

// tracePeer records the address of the upstream in the client span of ctx.
// The span's server.address doesn't show it, since that is the Host header.
func tracePeer(ctx context.Context) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			span := oteltrace.SpanFromContext(ctx)
			addr := info.Conn.RemoteAddr().String()
			if ip, err := netip.ParseAddrPort(addr); err == nil {
				addr = ip.Addr().String()
				span.SetAttributes(semconv.NetworkPeerPort(int(ip.Port())))
			}
			span.SetAttributes(semconv.NetworkPeerAddress(addr))
		},
	}
}

// roundTrip sends req to the upstream. If req carries a valid span context,
// the round trip is recorded as an OpenTelemetry client span and that span's
// context is propagated to the upstream.
func (h *Handler) roundTrip(req *http.Request) (*http.Response, error) {
	if h.tracedTransport == nil || !oteltrace.SpanContextFromContext(req.Context()).IsValid() {
		return h.Transport.RoundTrip(req)
	}
	// the traced transport clones req, so set the scheme beforehand
	// to keep it visible to the span attributes and to req itself
	if ss, ok := h.Transport.(interface{ SetScheme(*http.Request) }); ok {
		ss.SetScheme(req)
	}
	return h.tracedTransport.RoundTrip(req)
}

// directRequest modifies only req.URL so that it points to the upstream
// in the given DialInfo. It must modify ONLY the request URL.
func (h *Handler) directRequest(req *http.Request, di DialInfo) {
	// we need a host, so set the upstream's host address
	reqHost := di.Address

	// if the port equates to the scheme, strip the port because
	// it's weird to make a request like http://example.com:80/.
	if (req.URL.Scheme == "http" && di.Port == "80") ||
		(req.URL.Scheme == "https" && di.Port == "443") {
		reqHost = di.Host
	}

	// add client address to the host to let transport differentiate requests from different clients
	if ppt, ok := h.Transport.(ProxyProtocolTransport); ok && ppt.ProxyProtocolEnabled() {
		if proxyProtocolInfo, ok := caddyhttp.GetVar(req.Context(), proxyProtocolInfoVarKey).(ProxyProtocolInfo); ok {
			// encode the request so it plays well with h2 transport, it's unnecessary for h1 but anyway
			// The issue is that h2 transport will use the address to determine if new connections are needed
			// to roundtrip requests but the without escaping, new connections are constantly created and closed until
			// file descriptors are exhausted.
			// see: https://github.com/caddyserver/caddy/issues/7529
			reqHost = url.QueryEscape(proxyProtocolInfo.AddrPort.String() + "->" + reqHost)
		}
	}

	req.URL.Host = reqHost
}

func (h *Handler) provisionUpstreams(upstreams UpstreamPool, dynamic bool) {
	// create or get the host representation for each upstream;
	// dynamic upstreams are tracked in a separate map with last-seen
	// timestamps so their health state persists across requests without
	// being reference-counted (and thus discarded between requests).
	if dynamic {
		upstreams.fillDynamicHosts()
	} else {
		for _, upstream := range upstreams {
			upstream.fillHost()
		}
	}

	for _, upstream := range upstreams {
		h.configureUpstream(upstream)
	}
}

// configureUpstream sets the options of h that the upstream needs.
func (h *Handler) configureUpstream(upstream *Upstream) {
	// give it the circuit breaker, if any
	upstream.cb = h.CB

	// if the passive health checker has a non-zero UnhealthyRequestCount
	// but the upstream has no MaxRequests set (they are the same thing,
	// but the passive health checker is a default value for upstreams
	// without MaxRequests), copy the value into this upstream, since the
	// value in the upstream (MaxRequests) is what is used during
	// availability checks
	if h.HealthChecks != nil &&
		h.HealthChecks.Passive != nil &&
		h.HealthChecks.Passive.UnhealthyRequestCount > 0 &&
		upstream.MaxRequests == 0 {
		upstream.MaxRequests = h.HealthChecks.Passive.UnhealthyRequestCount
	}

	// upstreams need independent access to the passive
	// health check policy because passive health checks
	// run without access to h.
	if h.HealthChecks != nil {
		upstream.healthCheckPolicy = h.HealthChecks.Passive
	}
}

// bufferedBody reads originalBody into a buffer with maximum size of limit (-1 for unlimited),
// then returns a reader for the buffer along with how many bytes were buffered. Always close
// the return value when done with it, just like if it was the original body! If limit is 0
// (which it shouldn't be), this function returns its input; i.e. is a no-op, for safety.
// Otherwise, it returns *bodyReadCloser, the original body will be closed and body will be nil
// if it's explicitly configured to buffer all or EOF is reached when reading.
// If reading fails, the body is returned as partially buffered, so the read error
// is not hidden from the caller.
func (h Handler) bufferedBody(originalBody io.ReadCloser, limit int64) (io.ReadCloser, int64) {
	if limit == 0 {
		return originalBody, 0
	}
	var written int64
	var err error
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	if limit > 0 {
		written, err = io.CopyN(buf, originalBody, limit)
	} else {
		written, err = io.Copy(buf, originalBody)
	}
	if (err != nil && err != io.EOF) || written == limit {
		return &bodyReadCloser{
			buf:  buf,
			body: originalBody,
		}, written
	}
	originalBody.Close() // no point in keeping it open
	return &bodyReadCloser{
		buf: buf,
	}, written
}

// requestBodyWithTrailers publishes a snapshot of the incoming trailers at EOF.
// Close only closes the underlying body; it must not read or publish trailers.
type requestBodyWithTrailers struct {
	io.ReadCloser
	original *http.Request
	trailer  http.Header
	filter   trailerFilter
}

func (b *requestBodyWithTrailers) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.original != nil {
		clear(b.trailer)
		for k, vv := range b.original.Trailer {
			if !b.filter.drop(k, vv) {
				b.trailer[k] = slices.Clone(vv)
			}
		}
		b.original = nil // repeated EOF reads must not recopy or append values
	}
	return n, err
}

// cloneRequest makes a semi-deep clone of origReq.
//
// Most of this code is borrowed from the Go stdlib reverse proxy,
// but we make a shallow-ish clone the request (deep clone only
// the headers and URL) so we can avoid manipulating the original
// request when using it to proxy upstream. This prevents request
// corruption and data races.
func cloneRequest(origReq *http.Request) *http.Request {
	req := new(http.Request)
	*req = *origReq
	if origReq.URL != nil {
		newURL := new(url.URL)
		*newURL = *origReq.URL
		if origReq.URL.User != nil {
			newURL.User = new(url.Userinfo)
			*newURL.User = *origReq.URL.User
		}
		// sanitize the request URL; we expect it to not contain the
		// scheme and host since those should be determined by r.TLS
		// and r.Host respectively, but some clients may include it
		// in the request-line, which is technically valid in HTTP,
		// but breaks reverseproxy behaviour, overriding how the
		// dialer will behave. See #4237 for context.
		newURL.Scheme = ""
		newURL.Host = ""
		newURL.Opaque = ""
		req.URL = newURL
	}
	if origReq.Header != nil {
		req.Header = origReq.Header.Clone()
	}
	if origReq.Trailer != nil {
		req.Trailer = origReq.Trailer.Clone()
	}
	return req
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// recordUpstreamRoundTrip publishes latency placeholders, records circuit
// breaker metrics, and applies passive health-check strikes for one
// completed upstream attempt. Used by both the HTTP round-trip path and
// the WebTransport hijack path.
func (h *Handler) recordUpstreamRoundTrip(di DialInfo, repl *caddy.Replacer, status int, duration time.Duration) {
	repl.Set("http.reverse_proxy.upstream.latency", duration)
	repl.Set("http.reverse_proxy.upstream.latency_ms", duration.Seconds()*1e3) // multiply seconds to preserve decimal (see #4666)

	if di.Upstream != nil && di.Upstream.cb != nil {
		di.Upstream.cb.RecordMetric(status, duration)
	}

	if h.HealthChecks != nil && h.HealthChecks.Passive != nil {
		for _, badStatus := range h.HealthChecks.Passive.UnhealthyStatus {
			if caddyhttp.StatusCodeMatches(status, badStatus) {
				h.countFailure(di.Upstream)
			}
		}
		if h.HealthChecks.Passive.UnhealthyLatency > 0 &&
			duration >= time.Duration(h.HealthChecks.Passive.UnhealthyLatency) {
			h.countFailure(di.Upstream)
		}
	}
}

// allHeaderValues gets all values for a given header field,
// joined by a comma and space if more than one is set. If the
// header field is nil, then the omit is true, meaning some
// earlier logic in the server wanted to prevent this header from
// getting written at all. If the header is empty, then ok is
// false. Callers should still check that the value is not empty
// (the header field may be set but have an empty value).
func allHeaderValues(h http.Header, field string) (value string, ok bool, omit bool) {
	values, ok := h[http.CanonicalHeaderKey(field)]
	if ok && values == nil {
		return "", true, true
	}
	if len(values) == 0 {
		return "", false, false
	}
	return strings.Join(values, ", "), true, false
}

// lastHeaderValue gets the last value for a given header field
// if more than one is set. If the header field is nil, then
// the omit is true, meaning some earlier logic in the server
// wanted to prevent this header from getting written at all.
// If the header is empty, then ok is false. Callers should
// still check that the value is not empty (the header field
// may be set but have an empty value).
func lastHeaderValue(h http.Header, field string) (value string, ok bool, omit bool) {
	values, ok := h[http.CanonicalHeaderKey(field)]
	if ok && values == nil {
		return "", true, true
	}
	if len(values) == 0 {
		return "", false, false
	}
	return values[len(values)-1], true, false
}

func upgradeType(h http.Header) string {
	if !httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		return ""
	}
	if v := h["Upgrade"]; len(v) > 0 {
		return strings.ToLower(v[0])
	}
	return ""
}

// removeConnectionHeaders removes hop-by-hop headers listed in the "Connection" header of h.
// See RFC 7230, section 6.1
func removeConnectionHeaders(h http.Header) {
	for _, f := range h["Connection"] {
		for sf := range strings.SplitSeq(f, ",") {
			if sf = textproto.TrimString(sf); sf != "" {
				h.Del(sf)
			}
		}
	}
}

// stripHopByHopHeaders removes hop-by-hop headers from h, including any
// headers nominated by the Connection header.
// See RFC 7230, section 6.1.
func stripHopByHopHeaders(h http.Header) {
	removeConnectionHeaders(h)
	for _, hop := range hopHeaders {
		h.Del(hop)
	}
}

// statusError returns an error value that has a status code.
func statusError(err error) error {
	// if a response-based retry was exhausted, use the actual upstream
	// status code instead of a generic 502
	if rre, ok := err.(retryableResponseError); ok {
		return caddyhttp.Error(rre.statusCode, err)
	}

	// errors proxying usually mean there is a problem with the upstream(s)
	statusCode := http.StatusBadGateway

	// timeout errors have a standard status code (see issue #4823)
	if err, ok := err.(net.Error); ok && err.Timeout() {
		statusCode = http.StatusGatewayTimeout
	}

	// if the client canceled the request (usually this means they closed
	// the connection, so they won't see any response), we can report it
	// as a client error (4xx) and not a server error (5xx); unfortunately
	// the Go standard library, at least at time of writing in late 2020,
	// obnoxiously wraps the exported, standard context.Canceled error with
	// an unexported garbage value that we have to do a substring check for:
	// https://github.com/golang/go/blob/6965b01ea248cabb70c3749fd218b36089a21efb/src/net/net.go#L416-L430
	if errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "operation was canceled") {
		// regrettably, there is no standard error code for "client closed connection", but
		// for historical reasons we can use a code that a lot of people are already using;
		// using 5xx is problematic for users; see #3748
		statusCode = 499
	}
	return caddyhttp.Error(statusCode, err)
}

// clientBodyError maps an error reading the client's request body to a 4xx
// status, unless it already has one (such as 413 from request_body).
func clientBodyError(err error) error {
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return caddyhttp.Error(http.StatusRequestTimeout, err)
	}
	return caddyhttp.Error(http.StatusBadRequest, err)
}

// LoadBalancing has parameters related to load balancing.
type LoadBalancing struct {
	// A selection policy is how to choose an available backend.
	// The default policy is random selection.
	SelectionPolicyRaw json.RawMessage `json:"selection_policy,omitempty" caddy:"namespace=http.reverse_proxy.selection_policies inline_key=policy"`

	// How many times to retry selecting available backends for each
	// request if the next available host is down. If try_duration is
	// also configured, then retries may stop early if the duration
	// is reached. By default, retries are disabled (zero).
	Retries int `json:"retries,omitempty"`

	// How long to try selecting available backends for each request
	// if the next available host is down. Clients will wait for up
	// to this long while the load balancer tries to find an available
	// upstream host. If retries is also configured, tries may stop
	// early if the maximum retries is reached. By default, retries
	// are disabled (zero duration).
	TryDuration caddy.Duration `json:"try_duration,omitempty"`

	// How long to wait between selecting the next host from the pool.
	// Default is 250ms if try_duration is enabled, otherwise zero. Only
	// relevant when a request to an upstream host fails. Be aware that
	// setting this to 0 with a non-zero try_duration can cause the CPU
	// to spin if all backends are down and latency is very low.
	TryInterval caddy.Duration `json:"try_interval,omitempty"`

	// A list of matcher sets that controls retry behavior. Matcher sets
	// without expression matchers (e.g. method, path) restrict which
	// requests are retried on transport errors - if unspecified, only
	// GET requests will be retried. Matcher sets with CEL expression
	// matchers are evaluated against upstream responses and can
	// reference {rp.status_code}, {rp.header.*}, and
	// {rp.is_transport_error}. Dial errors are always retried
	// regardless of this setting. Retries use the next available
	// upstream per the load balancing policy
	RetryMatchRaw caddyhttp.RawMatcherSets `json:"retry_match,omitempty" caddy:"namespace=http.matchers"`

	SelectionPolicy Selector              `json:"-"`
	RetryMatch      caddyhttp.MatcherSets `json:"-"`
}

// Selector selects an available upstream from the pool.
type Selector interface {
	Select(UpstreamPool, *http.Request, http.ResponseWriter) *Upstream
}

// UpstreamSource gets the list of upstreams that can be used when
// proxying a request. Returned upstreams will be load balanced and
// health-checked. This should be a very fast function -- instant
// if possible -- and the return value must be as stable as possible.
// In other words, the list of upstreams should ideally not change much
// across successive calls. If the list of upstreams changes or the
// ordering is not stable, load balancing will suffer. This function
// may be called during each retry, multiple times per request, and as
// such, needs to be instantaneous. The returned slice will not be
// modified.
//
// For upstream sources that cache results, implement the
// [CachingUpstreamSource] interface for optimal performance.
type UpstreamSource interface {
	GetUpstreams(*http.Request) ([]*Upstream, error)
}

// CachingUpstreamSource is an upstream source that caches its upstreams.
// The relevant cache entry can be cleared/reset for a given request during
// retries if a request fails. This can help ensure that failing backends
// are not retried.
//
// EXPERIMENTAL: Subject to change.
type CachingUpstreamSource interface {
	UpstreamSource

	// ResetCache clears any cache entry related to the given request.
	// The next time GetUpstreams is called, it should have new upstream
	// information for the given request.
	ResetCache(*http.Request) error
}

// Hop-by-hop headers. These are removed when sent to the backend.
// As of RFC 7230, hop-by-hop headers are required to appear in the
// Connection header field. These are the headers defined by the
// obsoleted RFC 2616 (section 13.5.1) and are used for backward
// compatibility.
var hopHeaders = []string{
	"Alt-Svc",
	"Connection",
	"Proxy-Connection", // non-standard but still sent by libcurl and rejected by e.g. google
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",      // canonicalized version of "TE"
	"Trailer", // not Trailers per URL above; https://www.rfc-editor.org/errata_search.php?eid=4522
	"Transfer-Encoding",
	"Upgrade",
}

// DialError is an error that specifically occurs
// in a call to Dial or DialContext.
type DialError struct{ error }

// Unwrap returns the underlying dial error.
func (e DialError) Unwrap() error { return e.error }

// NewDialError wraps err as a DialError for transports outside this package.
func NewDialError(err error) DialError {
	return DialError{err}
}

// TLSTransport is implemented by transports
// that are capable of using TLS.
type TLSTransport interface {
	// TLSEnabled returns true if the transport
	// has TLS enabled, false otherwise.
	TLSEnabled() bool

	// EnableTLS enables TLS within the transport
	// if it is not already, using the provided
	// value as a basis for the TLS config.
	EnableTLS(base *TLSConfig) error
}

// H2CTransport is implemented by transports
// that are capable of using h2c.
type H2CTransport interface {
	EnableH2C() error
}

// ProxyProtocolTransport is implemented by transports
// that are capable of using proxy protocol.
type ProxyProtocolTransport interface {
	ProxyProtocolEnabled() bool
}

// HealthCheckSchemeOverriderTransport is implemented by transports
// that can override the scheme used for health checks.
type HealthCheckSchemeOverriderTransport interface {
	OverrideHealthCheckScheme(base *url.URL, port string)
}

// proxyErrorIncrementalRefused is the Proxy-Status error type (RFC 9209) for
// a message we refuse to forward incrementally, as registered by RFC 10036
// section 5.
const proxyErrorIncrementalRefused = "incremental_refused"

// errIncrementalRefused is the cause reported when a message asking for
// incremental forwarding cannot be forwarded that way.
var errIncrementalRefused = errors.New("refusing to forward the message incrementally")

// refuseIncremental reports that a message asking for incremental forwarding
// cannot be forwarded that way without overriding configured buffering or the
// transport's framing requirements. RFC 10036 section 3 requires an error
// response when incremental forwarding is refused. Section 4.1 recommends this
// status and Proxy-Status error type. Upstream carries the headers of the
// response being refused when present. This preserves its valid existing
// members.
func (h *Handler) refuseIncremental(rw http.ResponseWriter, upstream http.Header) error {
	if value, ok := h.proxyStatus(upstream, proxyErrorIncrementalRefused); ok {
		rw.Header().Set("Proxy-Status", value)
	}

	return caddyhttp.Error(http.StatusNotImplemented, errIncrementalRefused)
}

// proxyStatus builds a Proxy-Status field value (RFC 9209) reporting proxyErr,
// appending this proxy to the members upstream already reported so the whole
// chain stays visible. It reports false if no name identifies this deployment,
// since a software name identifies no intermediary and generating the field at
// all is optional.
func (h *Handler) proxyStatus(upstream http.Header, proxyErr string) (string, bool) {
	if h.ProxyStatusName == "" {
		return "", false
	}

	// a malformed field from upstream is dropped rather than propagated
	list, err := httpsfv.UnmarshalList(upstream.Values("Proxy-Status"))
	if err != nil {
		list = httpsfv.List{}
	}
	for _, member := range list {
		item, ok := member.(httpsfv.Item)
		if !ok {
			list = httpsfv.List{}
			break
		}
		valid := false
		switch item.Value.(type) {
		case string, httpsfv.Token:
			valid = true
		}
		if !valid {
			list = httpsfv.List{}
			break
		}
	}

	// the name is a token where it can be, as the examples in RFC 9209 are,
	// and a string where a token cannot hold it (a space, say)
	item := httpsfv.NewItem(httpsfv.Token(h.ProxyStatusName))
	item.Params.Add("error", httpsfv.Token(proxyErr))
	if _, err := httpsfv.Marshal(item); err != nil {
		item.Value = h.ProxyStatusName
	}

	value, err := httpsfv.Marshal(append(list, item))
	if err != nil {
		return "", false
	}

	return value, true
}

// responseHasContent reports whether res can carry content for req. This uses
// the response semantics as well as Body because custom transports are not
// required to represent an empty body with http.NoBody.
func responseHasContent(req *http.Request, res *http.Response) bool {
	if req.Method == http.MethodHead || res.Body == nil || res.Body == http.NoBody || res.ContentLength == 0 {
		return false
	}
	if req.Method == http.MethodConnect && res.StatusCode >= 200 && res.StatusCode < 300 {
		return false
	}
	if res.StatusCode >= 100 && res.StatusCode < 200 ||
		res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusResetContent ||
		res.StatusCode == http.StatusNotModified {
		return false
	}
	return true
}

// requestHasContent reports whether r may carry content that matters for
// incremental forwarding. HTTP/3 uses an unknown length for bodyless GET and
// HEAD requests (see issue #6678), so their usual no-body semantics are used
// rather than waiting for the request stream to end.
func requestHasContent(r *http.Request) bool {
	if r.ContentLength > 0 {
		return true
	}
	if r.ContentLength == 0 {
		return false
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		http.MethodDelete, http.MethodTrace, http.MethodConnect:
		return false
	}

	return true
}

func normalizeIncrementalRequest(req *http.Request) {
	if caddyhttp.IsIncremental(req.Header) && !requestHasContent(req) {
		// HTTP/3 can represent a bodyless GET or HEAD with an unknown length.
		// Do not pass that sentinel to transports that require framing.
		req.ContentLength = 0
		req.Body = nil
	}
}

// normalizeEmptyHTTP3Body sets the length of an empty HTTP/3 request body to 0.
// HTTP/3 bodies have an unknown length even if there is none, and forwarding
// that over HTTP/2 sends an empty DATA frame, which some upstreams reject. Only
// methods that usually lack a body are checked, because it blocks until the
// client sends data or ends the stream. See issue #7835.
func normalizeEmptyHTTP3Body(req *http.Request) {
	if req.ProtoMajor != 3 || req.ContentLength >= 0 || req.Body == nil ||
		req.Method == http.MethodConnect || requestHasContent(req) || caddyhttp.IsIncremental(req.Header) {
		return
	}
	first := make([]byte, 1)
	n, err := io.ReadFull(req.Body, first)
	if err == io.EOF {
		req.ContentLength = 0
		return
	}
	// put back what was read; a read error is returned again by the next read
	req.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(first[:n]), req.Body), req.Body}
}

// incrementalRequestConflicts reports whether honouring an incremental request
// would override an explicit buffer or violate the transport's framing needs.
func (h *Handler) incrementalRequestConflicts(req *http.Request) bool {
	if !requestHasContent(req) || !caddyhttp.IsIncremental(req.Header) {
		return false
	}
	needsLength := h.transportRequiresContentLength()
	if h.RequestBuffers != 0 {
		if !h.requestBuffersFromTransport || !needsLength {
			return true
		}
	}
	return req.ContentLength < 0 && needsLength
}

// ContentLengthRequiredTransport is implemented by transports that cannot
// forward a request body whose length they do not know, and so need it
// buffered in full when the request does not carry a Content-Length.
type ContentLengthRequiredTransport interface {
	// RequiresContentLength returns true if the transport needs the length of
	// a request body before it can forward it.
	RequiresContentLength() bool
}

// transportRequiresContentLength reports whether the transport in use cannot
// forward a request body of unknown length.
func (h *Handler) transportRequiresContentLength() bool {
	clt, ok := h.Transport.(ContentLengthRequiredTransport)

	return ok && clt.RequiresContentLength()
}

// BufferedTransport is implemented by transports
// that needs to buffer requests and/or responses.
type BufferedTransport interface {
	// DefaultBufferSizes returns the default buffer sizes
	// for requests and responses, respectively if buffering isn't enabled.
	DefaultBufferSizes() (int64, int64)
}

// RequestHeaderOpsTransport may be implemented by a transport to provide
// header operations to apply to requests immediately before the RoundTrip.
// For example, overriding the default Host when TLS is enabled.
type RequestHeaderOpsTransport interface {
	// RequestHeaderOps allows a transport to provide header operations
	// to apply to the request. The transport is asked at provision time
	// to return a HeaderOps (or nil) that will be applied before
	// user-configured header ops.
	RequestHeaderOps() *headers.HeaderOps
}

// responsePlaceholders are the placeholders that are only set once the
// upstream round trip completes ({rp.status_code} is adapted to
// {http.reverse_proxy.status_code}, and so on)
var responsePlaceholders = []string{
	"http.reverse_proxy.status_code",
	"http.reverse_proxy.status_text",
	"http.reverse_proxy.upstream.latency",
	"http.reverse_proxy.upstream.latency_ms",
}

// responseHeaderPlaceholderPrefix is the prefix of the response
// header placeholders, {http.reverse_proxy.header.*}
const responseHeaderPlaceholderPrefix = "http.reverse_proxy.header."

// matcherSetReferencesResponse reports whether a matcher set contains an
// expression matcher that reads response data, or a placeholder whose name
// is only known at evaluation time. Other matcher sets only test request or
// upstream selection properties and should not be evaluated for
// response-based retry decisions
func matcherSetReferencesResponse(matcherSet caddyhttp.MatcherSet) bool {
	for _, m := range matcherSet {
		expr, ok := m.(*caddyhttp.MatchExpression)
		if !ok {
			continue
		}
		for _, name := range expr.Placeholders() {
			if name == "" ||
				slices.Contains(responsePlaceholders, name) ||
				strings.HasPrefix(name, responseHeaderPlaceholderPrefix) {
				return true
			}
		}
	}
	return false
}

// terminalError signals that the proxy loop must stop and the wrapped
// error must be propagated unchanged. It is emitted in any situation
// where the handler has committed enough client-visible state that
// retrying against another upstream would be unsafe — for example, a
// handle_response route that ran after a successful round-trip, or a
// WebTransport upgrade that already flushed 200 OK and hijacked the
// stream. The inner error may be nil to signal terminal success.
type terminalError struct{ error }

func (e terminalError) Unwrap() error { return e.error }

// retryableResponseError is returned when the upstream response matched
// a retry_match entry, indicating the request should be retried with the
// next upstream. It preserves the original status code so that if retries
// are exhausted, the actual upstream status is reported instead of a
// generic 502
type retryableResponseError struct {
	error
	statusCode int
}

// bodyReadCloser is a reader that, upon closing, will return
// its buffer to the pool and close the underlying body reader exactly once.
// Buffer reads and release are serialized, but stream reads must remain
// interruptible by Close.
type bodyReadCloser struct {
	mu        sync.Mutex
	buf       *bytes.Buffer
	body      io.ReadCloser
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func (brc *bodyReadCloser) Read(p []byte) (int, error) {
	brc.mu.Lock()
	if brc.closed {
		brc.mu.Unlock()
		return 0, net.ErrClosed
	}
	if brc.buf.Len() > 0 {
		n, err := brc.buf.Read(p)
		brc.mu.Unlock()
		return n, err
	}
	body := brc.body
	brc.mu.Unlock()
	if body != nil {
		// Do not hold the buffer lock across a blocking stream read:
		// Close must be able to close the stream to unblock it.
		return body.Read(p)
	}
	return 0, io.EOF
}

func (brc *bodyReadCloser) Close() error {
	brc.closeOnce.Do(func() {
		brc.mu.Lock()
		brc.closed = true
		brc.buf.Reset()
		bufPool.Put(brc.buf)
		brc.buf = nil
		brc.mu.Unlock()
		if brc.body != nil {
			brc.closeErr = brc.body.Close()
		}
	})
	return brc.closeErr
}

// bufferedBodyReader is an independent replay cursor. The owner serializes
// buffer access with release, including reads after a RoundTripper returns.
type bufferedBodyReader struct {
	owner  *bodyReadCloser
	offset int
	closed bool
}

func (r *bufferedBodyReader) Read(p []byte) (int, error) {
	r.owner.mu.Lock()
	defer r.owner.mu.Unlock()
	if r.closed || r.owner.closed {
		return 0, net.ErrClosed
	}
	if r.offset == r.owner.buf.Len() {
		return 0, io.EOF
	}
	n := copy(p, r.owner.buf.Bytes()[r.offset:])
	r.offset += n
	return n, nil
}

func (r *bufferedBodyReader) Close() error {
	r.owner.mu.Lock()
	r.closed = true
	r.owner.mu.Unlock()
	return nil
}

// StreamLogs controls logging for upgraded stream lifecycle events.
type StreamLogs struct {
	// The minimum level at which stream lifecycle events are logged.
	// Supported values are debug, info, warn, and error. Default: debug.
	Level string `json:"level,omitempty"`

	// Logger name for stream lifecycle logs. Default: "http.handlers.reverse_proxy.stream".
	// Special value "access" uses the access logger namespace and, if set,
	// respects the first value in access_logger_names/log_name for the request.
	LoggerName string `json:"logger_name,omitempty"`

	// If true, suppresses the access log entry normally emitted when an
	// upgraded stream handshake completes and the request unwinds.
	SkipHandshake bool `json:"skip_handshake,omitempty"`
}

// bufPool is used for buffering requests and responses.
var bufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// errNoUpstream occurs when there are no upstream available.
var errNoUpstream = fmt.Errorf("no upstreams available")

const (
	defaultStreamLogLevel     = zapcore.DebugLevel
	defaultStreamLoggerName   = "http.handlers.reverse_proxy.stream"
	streamLoggerNameUseAccess = "access"
	defaultAccessLoggerBase   = "http.log.access"
)

// Interface guards
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
