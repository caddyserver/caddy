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

package caddyhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/webtransport-go"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/net/http/httpguts"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

// Server describes an HTTP server.
type Server struct {
	// Socket addresses to which to bind listeners. Accepts
	// [network addresses](/docs/conventions#network-addresses)
	// that may include port ranges. Listener addresses must
	// be unique; they cannot be repeated across all defined
	// servers.
	Listen []string `json:"listen,omitempty"`

	// A list of listener wrapper modules, which can modify the behavior
	// of the base listener. They are applied in the given order.
	ListenerWrappersRaw []json.RawMessage `json:"listener_wrappers,omitempty" caddy:"namespace=caddy.listeners inline_key=wrapper"`

	// A list of packet conn wrapper modules, which can modify the behavior
	// of the base packet conn. They are applied in the given order.
	PacketConnWrappersRaw []json.RawMessage `json:"packet_conn_wrappers,omitempty" caddy:"namespace=caddy.packetconns inline_key=wrapper"`

	// How long to allow a read from a client's upload. Setting this
	// to a short, non-zero value can mitigate slowloris attacks, but
	// may also affect legitimately slow clients.
	ReadTimeout caddy.Duration `json:"read_timeout,omitempty"`

	// ReadHeaderTimeout is like ReadTimeout but for request headers.
	// Default is 1 minute.
	ReadHeaderTimeout caddy.Duration `json:"read_header_timeout,omitempty"`

	// How long to allow a read from a client's upload to stall before
	// aborting the connection, reset on every successful read. Unlike
	// ReadTimeout, which bounds the whole transfer with a single
	// deadline, this only fires if the connection actually stalls, so
	// it mitigates slowloris-style attacks without penalizing large
	// uploads from legitimately slow clients. Combine with ReadTimeout
	// for a hard ceiling on top.
	// Default is 1 minute. A negative value disables it, for instance
	// behind a proxy that already buffers request bodies.
	ReadIdleTimeout caddy.Duration `json:"read_idle_timeout,omitempty"`

	// ReadMinRate, if set, requires the client to sustain at least this
	// many bytes/second, averaged from the start of the request body
	// read, or the connection is aborted. Unlike ReadIdleTimeout alone,
	// this also catches a trickle that sends just enough to never go
	// idle, but never accumulates real throughput (a "MinRate" in
	// Apache mod_reqtimeout terms). If zero, no rate is enforced and
	// ReadIdleTimeout resets to a flat window on every read instead.
	ReadMinRate int64 `json:"read_min_rate,omitempty"`

	// WriteTimeout is how long to allow a write to a client. Note
	// that setting this to a small value when serving large files
	// may negatively affect legitimately slow clients.
	WriteTimeout caddy.Duration `json:"write_timeout,omitempty"`

	// How long to allow a write to a client to stall before aborting
	// the connection, reset on every successful write, the same way
	// ReadIdleTimeout works for reads. A handler that streams a large
	// response, or pauses between writes (e.g. SSE), is unaffected as
	// long as each individual write keeps making progress. Combine
	// with WriteTimeout for a hard ceiling on top.
	// Default is 1 minute. A negative value disables it, for instance
	// behind a proxy that already times out slow clients.
	WriteIdleTimeout caddy.Duration `json:"write_idle_timeout,omitempty"`

	// WriteMinRate is like ReadMinRate, but for writes to the client.
	WriteMinRate int64 `json:"write_min_rate,omitempty"`

	// MaxWriteChunk bounds how many bytes a single underlying write
	// operation is allowed to cover, so that WriteIdleTimeout/WriteMinRate
	// can actually apply between chunks of a large response instead of
	// being bounded by one deadline for the whole thing (nginx's
	// sendfile_max_chunk exists for the same reason). Default: 64 KiB.
	MaxWriteChunk int `json:"max_write_chunk,omitempty"`

	// IdleTimeout is the maximum time to wait for the next request
	// when keep-alives are enabled. If zero, a default timeout of
	// 5m is applied to help avoid resource exhaustion.
	IdleTimeout caddy.Duration `json:"idle_timeout,omitempty"`

	// KeepAliveInterval is the interval at which TCP keepalive packets
	// are sent to keep the connection alive at the TCP layer when no other
	// data is being transmitted.
	// If zero, the default is 15s.
	// If negative, keepalive packets are not sent and other keepalive parameters
	// are ignored.
	KeepAliveInterval caddy.Duration `json:"keepalive_interval,omitempty"`

	// KeepAliveIdle is the time that the connection must be idle before
	// the first TCP keep-alive probe is sent when no other data is being
	// transmitted.
	// If zero, the default is 15s.
	// If negative, underlying socket value is unchanged.
	KeepAliveIdle caddy.Duration `json:"keepalive_idle,omitempty"`

	// KeepAliveCount is the maximum number of TCP keep-alive probes that
	// should be sent before dropping a connection.
	// If zero, the default is 9.
	// If negative, underlying socket value is unchanged.
	KeepAliveCount int `json:"keepalive_count,omitempty"`

	// MaxHeaderBytes is the maximum size to parse from a client's
	// HTTP request headers. Default: 16 KiB.
	MaxHeaderBytes int `json:"max_header_bytes,omitempty"`

	// Enable full-duplex communication for HTTP/1 requests.
	// Only has an effect if Caddy was built with Go 1.21 or later.
	//
	// For HTTP/1 requests, the Go HTTP server by default consumes any
	// unread portion of the request body before beginning to write the
	// response, preventing handlers from concurrently reading from the
	// request and writing the response. Enabling this option disables
	// this behavior and permits handlers to continue to read from the
	// request while concurrently writing the response.
	//
	// For HTTP/2 requests, the Go HTTP server always permits concurrent
	// reads and responses, so this option has no effect.
	//
	// Test thoroughly with your HTTP clients, as some older clients may
	// not support full-duplex HTTP/1 which can cause them to deadlock.
	// See https://github.com/golang/go/issues/57786 for more info.
	//
	// TODO: This is an EXPERIMENTAL feature. Subject to change or removal.
	EnableFullDuplex bool `json:"enable_full_duplex,omitempty"`

	// WebTransport, if non-nil, enables WebTransport (draft-ietf-webtrans-http3)
	// on this server's HTTP/3 listener. When set, the HTTP/3 server
	// advertises WebTransport in SETTINGS, enables HTTP/3 DATAGRAMs and
	// QUIC stream-reset partial delivery, and dispatches each QUIC
	// connection through webtransport.Server.ServeQUICConn so that
	// handlers can upgrade Extended CONNECT requests with
	// `:protocol=webtransport`. When nil, the HTTP/3 path is
	// bit-for-bit identical to the pre-WebTransport behavior: clients
	// that don't speak WebTransport see nothing new.
	//
	// The object is currently empty; it exists so future options can be
	// added without renaming the config key. Specifying `{}` enables it.
	//
	// Requires HTTP/3.
	//
	// TODO: This is an EXPERIMENTAL feature. Subject to change or removal.
	WebTransport *WebTransportConfig `json:"webtransport,omitempty"`

	// A list of header field names containing underscores that should
	// be preserved instead of being dropped. By default, Caddy drops
	// ALL headers with underscores to prevent ambiguity with
	// CGI/FastCGI backends that map hyphens to underscores
	// (GHSA-f59h-q822-g45g). When this list is configured, only the
	// specified headers are kept; their hyphenated variants are
	// actively dropped to prevent confusion. Entries are
	// case-insensitive. A trailing "*" acts as a prefix glob
	// (e.g., "webhook_*" matches any header starting with
	// "webhook_"). If an allowlisted header arrives with
	// multiple values (repeated field), all values are dropped
	// as a safeguard against header injection.
	//
	// If the same logical header name is also allowlisted (in dot form)
	// in ExpectedDotHeaders, both spellings are kept independently. Only
	// do this if you know your backend doesn't fold both forms onto the
	// same variable name; PHP/CGI-style backends do (see
	// ExpectedDotHeaders), so allowlisting both there reintroduces the
	// ambiguity this filter exists to remove.
	//
	// A header name containing both an underscore and a dot (e.g.
	// "webhook_user.id") is never matched by a prefix glob here, even
	// one whose prefix matches, because the free-form suffix a glob
	// allows can't be vetted for an embedded dot; only an exact (non-glob)
	// entry for that literal spelling is honored.
	//
	// TODO: This is an EXPERIMENTAL feature. Subject to change or removal.
	ExpectedUnderscoreHeaders []string `json:"expected_underscore_headers,omitempty"`

	// A list of header field names containing dots that should be
	// preserved instead of being dropped. By default, Caddy drops ALL
	// headers with dots to prevent ambiguity with backends that fold
	// dots to underscores when registering CGI-style variables, e.g.
	// PHP's $_SERVER (GHSA-49wc-4hcv-v58q). When this list is
	// configured, only the specified headers are kept; their
	// hyphenated variants are actively dropped to prevent confusion.
	// Entries are case-insensitive. A trailing "*" acts as a prefix
	// glob (e.g., "webhook.*" matches any header starting with
	// "webhook."). If an allowlisted header arrives with multiple
	// values (repeated field), all values are dropped as a safeguard
	// against header injection.
	//
	// Dotted headers are legal HTTP tokens and some non-CGI backends
	// (e.g. Node.js, Go) use them as ordinary, unrelated header names.
	// If your backend is one of those, this poses no risk. Only
	// PHP/CGI/FastCGI-style backends fold '.', '_', and '-' onto the
	// same variable name; avoid allowlisting both the dot and
	// underscore form of the same logical name if such a backend is in
	// the request path, since Caddy will not stop you and the backend
	// may then see either value depending on map iteration order.
	//
	// A header name containing both a dot and an underscore is never
	// matched by a prefix glob here, for the same reason described on
	// ExpectedUnderscoreHeaders; only an exact (non-glob) entry for
	// that literal spelling is honored.
	//
	// TODO: This is an EXPERIMENTAL feature. Subject to change or removal.
	ExpectedDotHeaders []string `json:"expected_dot_headers,omitempty"`

	// Routes describes how this server will handle requests.
	// Routes are executed sequentially. First a route's matchers
	// are evaluated, then its grouping. If it matches and has
	// not been mutually-excluded by its grouping, then its
	// handlers are executed sequentially. The sequence of invoked
	// handlers comprises a compiled middleware chain that flows
	// from each matching route and its handlers to the next.
	//
	// By default, all unrouted requests receive a 200 OK response
	// to indicate the server is working.
	Routes RouteList `json:"routes,omitempty"`

	// Errors is how this server will handle errors returned from any
	// of the handlers in the primary routes. If the primary handler
	// chain returns an error, the error along with its recommended
	// status code are bubbled back up to the HTTP server which
	// executes a separate error route, specified using this property.
	// The error routes work exactly like the normal routes.
	Errors *HTTPErrorConfig `json:"errors,omitempty"`

	// NamedRoutes describes a mapping of reusable routes that can be
	// invoked by their name. This can be used to optimize memory usage
	// when the same route is needed for many subroutes, by having
	// the handlers and matchers be only provisioned once, but used from
	// many places. These routes are not executed unless they are invoked
	// from another route.
	//
	// EXPERIMENTAL: Subject to change or removal.
	NamedRoutes map[string]*Route `json:"named_routes,omitempty"`

	// How to handle TLS connections. At least one policy is
	// required to enable HTTPS on this server if automatic
	// HTTPS is disabled or does not apply.
	TLSConnPolicies caddytls.ConnectionPolicies `json:"tls_connection_policies,omitempty"`

	// AutoHTTPS configures or disables automatic HTTPS within this server.
	// HTTPS is enabled automatically and by default when qualifying names
	// are present in a Host matcher and/or when the server is listening
	// only on the HTTPS port.
	AutoHTTPS *AutoHTTPSConfig `json:"automatic_https,omitempty"`

	// If true, will require that a request's Host header match
	// the value of the ServerName sent by the client's TLS
	// ClientHello; often a necessary safeguard when using TLS
	// client authentication.
	StrictSNIHost *bool `json:"strict_sni_host,omitempty"`

	// A module which provides a source of IP ranges, from which
	// requests should be trusted. By default, no proxies are
	// trusted.
	//
	// On its own, this configuration will not do anything,
	// but it can be used as a default set of ranges for
	// handlers or matchers in routes to pick up, instead
	// of needing to configure each of them. See the
	// `reverse_proxy` handler for example, which uses this
	// to trust sensitive incoming `X-Forwarded-*` headers.
	TrustedProxiesRaw json.RawMessage `json:"trusted_proxies,omitempty" caddy:"namespace=http.ip_sources inline_key=source"`

	// The headers from which the client IP address could be
	// read from. These will be considered in order, with the
	// first good value being used as the client IP.
	// By default, only `X-Forwarded-For` is considered.
	//
	// This depends on `trusted_proxies` being configured and
	// the request being validated as coming from a trusted
	// proxy, otherwise the client IP will be set to the direct
	// remote IP address.
	ClientIPHeaders []string `json:"client_ip_headers,omitempty"`

	// If greater than zero, enables strict ClientIPHeaders
	// (default X-Forwarded-For) parsing. If enabled, the
	// ClientIPHeaders will be parsed from right to left, and
	// the first value that is both valid and doesn't match the
	// trusted proxy list will be used as client IP. If zero,
	// the ClientIPHeaders will be parsed from left to right,
	// and the first value that is a valid IP address will be
	// used as client IP.
	//
	// This depends on `trusted_proxies` being configured.
	// This option is disabled by default.
	TrustedProxiesStrict int `json:"trusted_proxies_strict,omitempty"`

	// If greater than zero, enables trusting socket connections
	// (e.g. Unix domain sockets) as coming from a trusted
	// proxy.
	//
	// This option is disabled by default.
	TrustedProxiesUnix bool `json:"trusted_proxies_unix,omitempty"`

	// Enables access logging and configures how access logs are handled
	// in this server. To minimally enable access logs, simply set this
	// to a non-null, empty struct.
	Logs *ServerLogConfig `json:"logs,omitempty"`

	// Protocols specifies which HTTP protocols to enable.
	// Supported values are:
	//
	// - `h1` (HTTP/1.1)
	// - `h2` (HTTP/2)
	// - `h2c` (cleartext HTTP/2)
	// - `h3` (HTTP/3)
	//
	// If enabling `h2` or `h2c`, `h1` must also be enabled;
	// this is due to current limitations in the Go standard
	// library.
	//
	// HTTP/2 operates only over TLS (HTTPS). HTTP/3 opens
	// a UDP socket to serve QUIC connections.
	//
	// H2C operates over plain TCP if the client supports it;
	// however, because this is not implemented by the Go
	// standard library, other server options are not compatible
	// and will not be applied to H2C requests. Do not enable this
	// only to achieve maximum client compatibility. In practice,
	// very few clients implement H2C, and even fewer require it.
	// Enabling H2C can be useful for serving/proxying gRPC
	// if encryption is not possible or desired.
	//
	// We recommend for most users to simply let Caddy use the
	// default settings.
	//
	// Default: `[h1 h2 h3]`
	Protocols []string `json:"protocols,omitempty"`

	// ListenProtocols overrides Protocols for each parallel address in Listen.
	// A nil value or element indicates that Protocols will be used instead.
	ListenProtocols [][]string `json:"listen_protocols,omitempty"`

	// If set, overrides whether QUIC listeners allow 0-RTT (early data).
	// If nil, the default behavior is used (currently allowed).
	//
	// One reason to disable 0-RTT is if a remote IP matcher is used,
	// which introduces a dependency on the remote address being verified
	// if routing happens before the TLS handshake completes. An HTTP 425
	// response is written in that case, but some clients misbehave and
	// don't perform a retry, so disabling 0-RTT can smooth it out.
	Allow0RTT *bool `json:"allow_0rtt,omitempty"`

	// If set, metrics observations will be enabled.
	// This setting is EXPERIMENTAL and subject to change.
	// DEPRECATED: Use the app-level `metrics` field.
	Metrics *Metrics `json:"metrics,omitempty"`

	name string

	primaryHandlerChain Handler
	errorHandlerChain   Handler
	listenerWrappers    []caddy.ListenerWrapper
	packetConnWrappers  []caddy.PacketConnWrapper
	listeners           []net.Listener
	quicListeners       []http3.QUICListener // http3 now leave the quic.Listener management to us

	tlsApp       *caddytls.TLS
	events       *caddyevents.App
	logger       *zap.Logger
	accessLogger *zap.Logger
	errorLogger  *zap.Logger
	traceLogger  *zap.Logger
	ctx          caddy.Context

	server    *http.Server
	h3server  *http3.Server
	wtServer  *webtransport.Server
	addresses []caddy.NetworkAddress

	// wtSessions are upgraded WebTransport sessions. A finite grace
	// period closes them when the deadline passes, without closing the
	// shared HTTP/3 server. Eternal grace leaves them until the peer
	// ends the session. wtConns counts ServeQUICConn accept loops.
	// wtStopping is set before waiting on wtConns so Add cannot race
	// with Wait.
	//
	// rawConns are the QUIC connections passed to ServeQUICConn. reqs
	// counts in-flight HTTP/3 requests on that connection, including a
	// WebTransport extended CONNECT that is still inside ServeHTTP.
	// Shutdown closes connections with no in-flight requests so an idle
	// keepalive cannot retain the old config for the QUIC idle timeout.
	// h3Fallbacks are plain HTTP/3 servers used when a pooled listener
	// cannot offer WebTransport. Shutdown must drain them itself;
	// s.h3server does not track their connections.
	wtServeMu   sync.Mutex
	wtStopping  bool
	wtConns     sync.WaitGroup
	wtSessions  map[io.Closer]struct{}
	rawConns    map[*quic.Conn]*rawQUICConn
	h3Fallbacks []*http3.Server

	trustedProxies IPRangeSource

	shutdownAt atomic.Pointer[time.Time]

	// precomputed underscore header allowlist (built during provisioning)
	underscoreExactAllow  map[string]struct{}
	underscoreExactDrop   map[string]struct{}
	underscorePrefixRules []aliasPrefixRule

	// precomputed dot header allowlist (built during provisioning)
	dotExactAllow  map[string]struct{}
	dotExactDrop   map[string]struct{}
	dotPrefixRules []aliasPrefixRule

	// registered callback functions
	connStateFuncs   []func(net.Conn, http.ConnState)
	connContextFuncs []func(ctx context.Context, c net.Conn) context.Context
	onShutdownFuncs  []func()
	onStopFuncs      []func(context.Context) error // TODO: Experimental (Nov. 2023)

	acceptLoops sync.WaitGroup
	newConns    sync.Map // when connections without a request so far were accepted (net.Conn -> time.Time)
	stopping    atomic.Bool

	activeRequests atomic.Int64
}

// aliasPrefixRule pairs a canonical allowed prefix (underscore- or
// dot-named) with its hyphenated counterpart. Used for prefix-glob
// matching in the underscore/dot allowlists.
type aliasPrefixRule struct {
	allow string // canonical allowed form, e.g. "Webhook_" or "Webhook."
	drop  string // canonical hyphenated form, e.g. "Webhook-"
}

// provisionHeaderAliasAllowlist validates entries for a header-alias
// allowlist (ExpectedUnderscoreHeaders or ExpectedDotHeaders) and builds
// the precomputed maps and prefix rules used by the hot-path filter in
// serveHTTP. sep is the separator the entries must contain ('_' or '.');
// directive is the Caddyfile/JSON name used in error messages.
func provisionHeaderAliasAllowlist(entries []string, sep rune, directive string) (exactAllow, exactDrop map[string]struct{}, prefixRules []aliasPrefixRule, err error) {
	exactAllow = make(map[string]struct{}, len(entries))
	exactDrop = make(map[string]struct{}, len(entries))

	for _, entry := range entries {
		// Reject non-ASCII bytes: Go's HTTP parser returns 400 for
		// non-ASCII header names, so such entries can never match.
		for i := 0; i < len(entry); i++ {
			if entry[i] >= 0x80 {
				return nil, nil, nil, fmt.Errorf("%s: entry %q contains non-ASCII characters", directive, entry)
			}
		}

		isGlob := strings.HasSuffix(entry, "*")
		name := entry
		if isGlob {
			name = strings.TrimSuffix(entry, "*")
		}

		// Reject entries with '*' not at the trailing position.
		if strings.ContainsRune(name, '*') {
			return nil, nil, nil, fmt.Errorf("%s: entry %q has '*' in an invalid position (only a trailing '*' is allowed)", directive, entry)
		}

		// The name (without trailing '*') must contain at least one separator.
		if !strings.ContainsRune(name, sep) {
			return nil, nil, nil, fmt.Errorf("%s: entry %q does not contain a %q", directive, entry, sep)
		}

		canonAllow := http.CanonicalHeaderKey(name)
		canonDrop := http.CanonicalHeaderKey(strings.ReplaceAll(name, string(sep), "-"))

		if isGlob {
			prefixRules = append(prefixRules, aliasPrefixRule{
				allow: canonAllow,
				drop:  canonDrop,
			})
		} else {
			exactAllow[canonAllow] = struct{}{}
			exactDrop[canonDrop] = struct{}{}
		}
	}

	return exactAllow, exactDrop, prefixRules, nil
}

// provisionUnderscoreHeaders validates the ExpectedUnderscoreHeaders
// entries and builds the precomputed maps and prefix rules used by
// the hot-path filter in serveHTTP.
func (s *Server) provisionUnderscoreHeaders() error {
	if len(s.ExpectedUnderscoreHeaders) == 0 {
		return nil
	}
	var err error
	s.underscoreExactAllow, s.underscoreExactDrop, s.underscorePrefixRules, err = provisionHeaderAliasAllowlist(s.ExpectedUnderscoreHeaders, '_', "expected_underscore_headers")
	return err
}

// provisionDotHeaders validates the ExpectedDotHeaders entries and
// builds the precomputed maps and prefix rules used by the hot-path
// filter in serveHTTP.
func (s *Server) provisionDotHeaders() error {
	if len(s.ExpectedDotHeaders) == 0 {
		return nil
	}
	var err error
	s.dotExactAllow, s.dotExactDrop, s.dotPrefixRules, err = provisionHeaderAliasAllowlist(s.ExpectedDotHeaders, '.', "expected_dot_headers")
	return err
}

// isAllowedUnderscoreHeader reports whether key (a canonical header
// name containing an underscore) is permitted by the allowlist.
func (s *Server) isAllowedUnderscoreHeader(key string) bool {
	if _, ok := s.underscoreExactAllow[key]; ok {
		return true
	}
	for _, rule := range s.underscorePrefixRules {
		if strings.HasPrefix(key, rule.allow) {
			return true
		}
	}
	return false
}

// isAllowedDotHeader reports whether key (a canonical header name
// containing a dot) is permitted by the allowlist.
func (s *Server) isAllowedDotHeader(key string) bool {
	if _, ok := s.dotExactAllow[key]; ok {
		return true
	}
	for _, rule := range s.dotPrefixRules {
		if strings.HasPrefix(key, rule.allow) {
			return true
		}
	}
	return false
}

// isHyphenatedVariant reports whether key (a canonical header name
// containing neither an underscore nor a dot) is the hyphenated variant
// of an allowlisted underscore or dot header and should therefore be
// dropped.
func (s *Server) isHyphenatedVariant(key string) bool {
	if _, ok := s.underscoreExactDrop[key]; ok {
		return true
	}
	if _, ok := s.dotExactDrop[key]; ok {
		return true
	}
	for _, rule := range s.underscorePrefixRules {
		if strings.HasPrefix(key, rule.drop) {
			return true
		}
	}
	for _, rule := range s.dotPrefixRules {
		if strings.HasPrefix(key, rule.drop) {
			return true
		}
	}
	return false
}

var defaultProtocols = []string{"h1", "h2", "h3"}

// errRejected marks a request whose method or host the server refused.
var errRejected = errors.New("request rejected")

var (
	ServerHeader = "Caddy"
	serverHeader = []string{ServerHeader}
)

// ServeHTTP is the entry point for all HTTP requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.activeRequests.Add(1)
	defer s.activeRequests.Add(-1)
	s.newConns.Delete(r.Context().Value(newConnCtxKey{}))
	if r.ProtoMajor == 2 && s.stopping.Load() {
		// net/http sends a GOAWAY frame for this, so that
		// the client's next request uses the new config
		w.Header().Set("Connection", "close")
		w = goAwayWriter{&ResponseWriterWrapper{ResponseWriter: w}}
	}
	start := time.Now()

	// Opaque URIs have no routable path but can override the serialized target
	// when forwarded. Reject them before either normal or error routes run.
	if r.URL.Opaque != "" {
		s.logger.Debug("rejecting opaque HTTP request target")
		http.Error(w, "invalid request target", http.StatusBadRequest)
		return
	}

	// An absolute-form target without a path means "/" (RFC 9110 section 4.2.3),
	// and is forwarded as such, so match it as such. CONNECT targets have no path.
	if r.URL.Path == "" && r.Method != http.MethodConnect {
		r.URL.Path = "/"
	}

	// Count HTTP/3 requests on connections ServeQUICConn owns. http3.Server
	// does not track those, so shutdown uses this to tell an idle keepalive
	// from work that still has to drain.
	if finish := s.trackRawHTTP3Request(r); finish != nil {
		defer finish()
	}

	// enable full-duplex for HTTP/1, ensuring the entire
	// request body gets consumed before writing the response
	if s.EnableFullDuplex && r.ProtoMajor == 1 {
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil { //nolint:bodyclose
			if c := s.logger.Check(zapcore.WarnLevel, "failed to enable full duplex"); c != nil {
				c.Write(zap.Error(err))
			}
		}
	}

	// guard against slowloris-style attacks by aborting the connection
	// if a read from the request body or a write to the response
	// stalls for longer than the configured timeout; the deadline is
	// reset on every successful read/write, so this doesn't affect
	// legitimately slow clients as long as they keep making progress.
	// hardDeadline, anchored to this handler's start, caps how far
	// that reset can push the deadline out, so an explicitly configured
	// ReadTimeout/WriteTimeout ceiling still applies on top instead of
	// being silently overwritten by the first read/write.
	rc := http.NewResponseController(w)
	var readHardDeadline, writeHardDeadline time.Time
	// There is no body read to bound when net/http already supplied NoBody.
	// Installing a synthetic deadline here can cancel a bodyless request
	// after its handler explicitly clears the connection read deadline.
	if s.ReadTimeout > 0 && r.Body != http.NoBody {
		readHardDeadline = start.Add(time.Duration(s.ReadTimeout))
	}
	if s.WriteTimeout > 0 {
		writeHardDeadline = start.Add(time.Duration(s.WriteTimeout))
	}
	var idleReader *IdleTimeoutReader
	var idleWriter *IdleTimeoutWriter
	if s.ReadIdleTimeout > 0 && r.Body != nil {
		idleReader = &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       rc,
			Deadline: IdleDeadline{
				Start:        start,
				Timeout:      time.Duration(s.ReadIdleTimeout),
				MinRate:      s.ReadMinRate,
				HardDeadline: readHardDeadline,
			},
			Logger:            s.logger,
			DrainDeadline:     r.ProtoMajor == 1 && r.ContentLength != 0,
			ClearBetweenReads: r.ProtoMajor == 2,
		}
		defer idleReader.HandlerDone()
		r.Body = idleReader
		w = idleReader.WrapResponseWriter(w)
	}
	if s.WriteIdleTimeout > 0 {
		idleWriter = &IdleTimeoutWriter{
			ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: w},
			Ctrl:                  rc,
			Deadline: IdleDeadline{
				Start:        start,
				Timeout:      time.Duration(s.WriteIdleTimeout),
				MinRate:      s.WriteMinRate,
				HardDeadline: writeHardDeadline,
			},
			MaxChunk:           s.MaxWriteChunk,
			Logger:             s.logger,
			ClearBetweenWrites: r.ProtoMajor == 2,
		}
		defer idleWriter.HandlerDone()
		w = idleWriter
	}

	// set the Server header
	h := w.Header()
	h["Server"] = serverHeader

	// advertise HTTP/3, if enabled
	if s.h3server != nil && r.ProtoMajor < 3 {
		if err := s.h3server.SetQUICHeaders(h); err != nil {
			lvl := zapcore.ErrorLevel
			if errors.Is(err, http3.ErrNoAltSvcPort) {
				lvl = zapcore.DebugLevel
			}
			if c := s.logger.Check(lvl, "setting HTTP/3 Alt-Svc header"); c != nil {
				c.Write(zap.Error(err))
			}
		}
	}

	// prepare internals of the request for the handler pipeline
	repl := caddy.NewReplacer()
	r = prepareRequest(r, repl, w, s, idleTimeouts{reader: idleReader, writer: idleWriter})

	// clone the request for logging purposes before it enters any handler chain;
	// this is necessary to capture the original request in case it gets modified
	// during handling (cloning the request and using .WithLazy is considerably
	// faster than using .With, which will JSON-encode the request immediately)
	shouldLogCredentials := s.Logs != nil && s.Logs.ShouldLogCredentials
	loggableReq := zap.Object("request", LoggableHTTPRequest{
		Request:              r.Clone(r.Context()),
		ShouldLogCredentials: shouldLogCredentials,
	})
	errLog := s.errorLogger.WithLazy(loggableReq)

	var duration time.Duration
	var wrec ResponseRecorder
	var writeErr error

	if s.shouldLogRequest(r) {
		wrec = NewResponseRecorder(w, nil, nil)
		w = wrec

		// wrap the request body in a LengthReader
		// so we can track the number of bytes read from it
		var bodyReader *lengthReader
		if r.Body != nil {
			bodyReader = &lengthReader{Source: r.Body}
			r.Body = bodyReader
			// should always be true, private interface can only be referenced in the same package
			if setReadSizer, ok := wrec.(interface{ setReadSize(*int) }); ok {
				setReadSizer.setReadSize(&bodyReader.Length)
			}
		}

		// capture the original version of the request
		accLog := s.accessLogger.WithLazy(loggableReq)

		defer s.logRequest(accLog, r, wrec, &duration, &writeErr, repl, bodyReader, shouldLogCredentials)

		// if the request went past the write timeout, flush so the access log can
		// see the write error. deferred because flushing before the error routes
		// run would commit a 200 and lose the error status. it sits after the
		// access log defer so it still runs first.
		defer func() {
			if s.WriteTimeout <= 0 ||
				r.ProtoMajor != 1 ||
				duration < time.Duration(s.WriteTimeout) {
				return
			}
			// over wrec, not the rc above: this reaches the recorder's
			// FlushError, which skips buffered responses (#6144); rc sits
			// below the recorder and would flush them anyway.
			flushErr := http.NewResponseController(wrec).Flush()
			if flushErr != nil &&
				!errors.Is(flushErr, http.ErrHijacked) &&
				!errors.Is(flushErr, http.ErrNotSupported) {
				writeErr = flushErr
			}
		}()
	}

	// guarantee ACME HTTP challenges; handle them separately from any user-defined handlers
	if s.tlsApp.HandleHTTPChallenge(w, r) {
		duration = time.Since(start)
		return
	}

	err := s.serveHTTP(w, r)
	duration = time.Since(start)

	if err == nil {
		return
	}

	// restore original request before invoking error handler chain (issue #3717)
	// NOTE: this does not restore original headers if modified (for efficiency)
	origReq, ok := r.Context().Value(OriginalRequestCtxKey).(http.Request)
	if ok {
		r.Method = origReq.Method
		r.RemoteAddr = origReq.RemoteAddr
		r.RequestURI = origReq.RequestURI
		cloneURL(origReq.URL, r.URL)
	}

	// prepare the error log
	errLog = errLog.With(zap.Duration("duration", duration))
	errLoggers := []*zap.Logger{errLog}
	if s.Logs != nil {
		errLoggers = s.Logs.wrapLogger(errLog, r)
	}

	// get the values that will be used to log the error
	errStatus, errMsg, errFields := errLogValues(err)

	// add HTTP error information to request context
	r = s.Errors.WithError(r, err)

	var fields []zapcore.Field
	// error routes may use the host, or rely on the root that normal routes set,
	// so don't run them for a request that was rejected before routing
	if s.Errors != nil && len(s.Errors.Routes) > 0 && !errors.Is(err, errRejected) {
		// execute user-defined error handling route
		if err2 := s.errorHandlerChain.ServeHTTP(w, r); err2 == nil {
			// user's error route handled the error response successfully, so now just log the error
			for _, logger := range errLoggers {
				if c := logger.Check(zapcore.DebugLevel, errMsg); c != nil {
					if fields == nil {
						fields = errFields()
					}
					c.Write(fields...)
				}
			}
		} else {
			// well... this is awkward
			for _, logger := range errLoggers {
				if c := logger.Check(zapcore.ErrorLevel, "error handling handler error"); c != nil {
					if fields == nil {
						fields = errFields()
						fields = append([]zapcore.Field{
							zap.String("error", err2.Error()),
							zap.Namespace("first_error"),
							zap.String("msg", errMsg),
						}, fields...)
					}
					c.Write(fields...)
				}
			}
			if handlerErr, ok := err.(HandlerError); ok {
				w.WriteHeader(handlerErr.StatusCode)
			} else {
				w.WriteHeader(http.StatusInternalServerError)
			}
		}
	} else {
		logLevel := zapcore.DebugLevel
		if errStatus >= 500 {
			logLevel = zapcore.ErrorLevel
		}

		for _, logger := range errLoggers {
			if c := logger.Check(logLevel, errMsg); c != nil {
				if fields == nil {
					fields = errFields()
				}
				c.Write(fields...)
			}
		}
		w.WriteHeader(errStatus)
	}
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) error {
	// Drop headers whose names contain `_` or `.`: once FastCGI/CGI/FrankenPHP etc.
	// rewrites `-` to `_` (and PHP additionally folds `.` to `_` when registering
	// $_SERVER keys), an underscore or dot alias collides with the legitimate
	// hyphenated header and can bypass `forward_auth copy_headers`
	// (GHSA-f59h-q822-g45g, GHSA-49wc-4hcv-v58q).
	//
	// The two allowlists (ExpectedUnderscoreHeaders, ExpectedDotHeaders) are
	// otherwise independent: each only keeps headers spelled with its own
	// character, and either allowlist actively drops the plain-hyphenated
	// variant of its entries.
	for k := range r.Header {
		hasUnderscore := strings.ContainsRune(k, '_')
		hasDot := strings.ContainsRune(k, '.')

		switch {
		case hasUnderscore && hasDot:
			// A name containing both separators still collides with the
			// hyphenated, underscore-only, and dot-only spellings once a
			// CGI/FastCGI/PHP backend folds them onto the same variable
			// name. A prefix glob can't vet its free-form suffix for an
			// embedded "other" separator, so only an exact allowlist entry
			// for this literal spelling is honored here.
			_, underscoreOK := s.underscoreExactAllow[k]
			_, dotOK := s.dotExactAllow[k]
			if !underscoreOK && !dotOK {
				delete(r.Header, k)

				if c := s.logger.Check(zapcore.DebugLevel, "dropping header containing both underscore and dot"); c != nil {
					c.Write(zap.String("header", k))
				}
			} else if n := len(r.Header[k]); n > 1 {
				delete(r.Header, k)

				if c := s.logger.Check(zapcore.WarnLevel, "dropping allowlisted underscore/dot header with repeated values (possible spoofing)"); c != nil {
					c.Write(zap.String("header", k), zap.Int("count", n))
				}
			}

		case hasUnderscore:
			if len(s.ExpectedUnderscoreHeaders) == 0 || !s.isAllowedUnderscoreHeader(k) {
				delete(r.Header, k)

				if c := s.logger.Check(zapcore.DebugLevel, "dropping header containing underscore"); c != nil {
					c.Write(zap.String("header", k))
				}
			} else if n := len(r.Header[k]); n > 1 {
				delete(r.Header, k)

				if c := s.logger.Check(zapcore.WarnLevel, "dropping allowlisted underscore header with repeated values (possible spoofing)"); c != nil {
					c.Write(zap.String("header", k), zap.Int("count", n))
				}
			}

		case hasDot:
			if len(s.ExpectedDotHeaders) == 0 || !s.isAllowedDotHeader(k) {
				delete(r.Header, k)

				if c := s.logger.Check(zapcore.DebugLevel, "dropping header containing dot"); c != nil {
					c.Write(zap.String("header", k))
				}
			} else if n := len(r.Header[k]); n > 1 {
				delete(r.Header, k)

				if c := s.logger.Check(zapcore.WarnLevel, "dropping allowlisted dot header with repeated values (possible spoofing)"); c != nil {
					c.Write(zap.String("header", k), zap.Int("count", n))
				}
			}

		case s.isHyphenatedVariant(k):
			delete(r.Header, k)

			if c := s.logger.Check(zapcore.DebugLevel, "dropping hyphenated variant of expected underscore/dot header"); c != nil {
				c.Write(zap.String("header", k))
			}
		}
	}

	// Sanitize headers before validation so user-defined error routes receive
	// the same protection as the primary handler chain.
	if len(r.Method) > 32 {
		if s.shouldLogRequest(r) {
			if c := s.accessLogger.Check(zapcore.DebugLevel, "rejecting request with long method"); c != nil {
				c.Write(
					zap.String("method_trunc", r.Method[:32]),
					zap.String("remote_addr", r.RemoteAddr),
				)
			}
		}
		return HandlerError{
			Err:        fmt.Errorf("%w: method too long", errRejected),
			StatusCode: http.StatusMethodNotAllowed,
		}
	}

	// Methods are case-sensitive, so matchers don't treat "post" as POST, but
	// many apps do. No common method has lowercase letters, so refuse them.
	if strings.ToUpper(r.Method) != r.Method {
		return HandlerError{
			Err:        fmt.Errorf("%w: method %q must be uppercase", errRejected, r.Method),
			StatusCode: http.StatusBadRequest,
		}
	}

	// RFC 9112 section 3.2 requires rejecting HTTP/1.1 requests without Host.
	if r.ProtoMajor == 1 && r.ProtoMinor == 1 && r.Host == "" {
		return HandlerError{
			Err:        fmt.Errorf("%w: rfc9112 forbids empty Host", errRejected),
			StatusCode: http.StatusBadRequest,
		}
	}

	// The host may be used in a file path. HTTP/2 and HTTP/3 don't validate
	// :authority, and Windows trims trailing dots, so "..." can act like "..".
	host, _, err := splitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if !httpguts.ValidHostHeader(r.Host) || (host != "" && strings.Trim(host, ".") == "") {
		return HandlerError{
			Err:        fmt.Errorf("%w: invalid host", errRejected),
			StatusCode: http.StatusBadRequest,
		}
	}

	// execute the primary handler chain
	return s.primaryHandlerChain.ServeHTTP(w, r)
}

// wrapPrimaryRoute wraps stack (a compiled middleware handler chain)
// in s.enforcementHandler which performs crucial security checks, etc.
func (s *Server) wrapPrimaryRoute(stack Handler) Handler {
	return HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return s.enforcementHandler(w, r, stack)
	})
}

// enforcementHandler is an implicit middleware which performs
// standard checks before executing the HTTP middleware chain.
func (s *Server) enforcementHandler(w http.ResponseWriter, r *http.Request, next Handler) error {
	// enforce strict host matching, which ensures that the SNI
	// value (if any), matches the Host header; essential for
	// servers that rely on TLS ClientAuth sharing a listener
	// with servers that do not; if not enforced, client could
	// bypass by sending benign SNI then restricted Host header
	if s.StrictSNIHost != nil && *s.StrictSNIHost && r.TLS != nil {
		hostname, _, err := splitHostPort(r.Host)
		if err != nil {
			hostname = r.Host // OK; probably lacked port
		}
		if !asciiEqualFold(r.TLS.ServerName, hostname) {
			err := fmt.Errorf("strict host matching: TLS ServerName (%s) and HTTP Host (%s) values differ",
				r.TLS.ServerName, hostname)
			r.Close = true
			return Error(http.StatusMisdirectedRequest, err)
		}
	}
	return next.ServeHTTP(w, r)
}

// asciiEqualFold reports whether s and t are equal, ASCII-case-insensitively.
// The server name and the host are compared with it rather than with
// strings.EqualFold, which folds Unicode: U+017F and U+212A are equal to 's'
// and 'k' there, but caddytls matches connection policies on ASCII-lowercased
// names and punycodes a server name that is not ASCII, so an SNI value holding
// either rune selects a policy for a different name than it folds onto here.
func asciiEqualFold(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if asciiLower(s[i]) != asciiLower(t[i]) {
			return false
		}
	}
	return true
}

// asciiLower returns the ASCII lowercase version of b.
func asciiLower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// listenersUseAnyPortOtherThan returns true if there are any
// listeners in s that use a port which is not otherPort.
func (s *Server) listenersUseAnyPortOtherThan(otherPort int) bool {
	for _, lnAddr := range s.Listen {
		laddrs, err := caddy.ParseNetworkAddress(lnAddr)
		if err != nil {
			continue
		}
		if uint(otherPort) > laddrs.EndPort || uint(otherPort) < laddrs.StartPort {
			return true
		}
	}
	return false
}

// hasListenerAddress returns true if s has a listener
// at the given address fullAddr. Currently, fullAddr
// must represent exactly one socket address (port
// ranges are not supported)
func (s *Server) hasListenerAddress(fullAddr string) bool {
	laddrs, err := caddy.ParseNetworkAddress(fullAddr)
	if err != nil {
		return false
	}
	if laddrs.PortRangeSize() != 1 {
		return false // TODO: support port ranges
	}

	for _, lnAddr := range s.Listen {
		thisAddrs, err := caddy.ParseNetworkAddress(lnAddr)
		if err != nil {
			continue
		}
		if thisAddrs.Network != laddrs.Network {
			continue
		}

		// Apparently, Linux requires all bound ports to be distinct
		// *regardless of host interface* even if the addresses are
		// in fact different; binding "192.168.0.1:9000" and then
		// ":9000" will fail for ":9000" because "address is already
		// in use" even though it's not, and the same bindings work
		// fine on macOS. I also found on Linux that listening on
		// "[::]:9000" would fail with a similar error, except with
		// the address "0.0.0.0:9000", as if deliberately ignoring
		// that I specified the IPv6 interface explicitly. This seems
		// to be a major bug in the Linux network stack and I don't
		// know why it hasn't been fixed yet, so for now we have to
		// special-case ourselves around Linux like a doting parent.
		// The second issue seems very similar to a discussion here:
		// https://github.com/nodejs/node/issues/9390
		//
		// However, binding to *different specific* interfaces
		// (e.g. 127.0.0.2:80 and 127.0.0.3:80) IS allowed on Linux.
		// The conflict only happens when mixing specific IPs with
		// wildcards (0.0.0.0 or ::).

		// Hosts match exactly (e.g. 127.0.0.2 == 127.0.0.2) -> Conflict.
		hostMatch := thisAddrs.Host == laddrs.Host

		// On Linux, specific IP vs Wildcard fails to bind.
		// So if we are on Linux AND either host is empty (wildcard), we treat
		// it as a match (conflict). But if both are specific and different
		// (127.0.0.2 vs 127.0.0.3), this remains false (no conflict).
		linuxWildcardConflict := runtime.GOOS == "linux" && (thisAddrs.Host == "" || laddrs.Host == "")

		if (hostMatch || linuxWildcardConflict) &&
			(laddrs.StartPort <= thisAddrs.EndPort) &&
			(laddrs.StartPort >= thisAddrs.StartPort) {
			return true
		}
	}
	return false
}

func (s *Server) hasTLSClientAuth() bool {
	return slices.ContainsFunc(s.TLSConnPolicies, func(cp *caddytls.ConnectionPolicy) bool {
		return cp.ClientAuthentication != nil && cp.ClientAuthentication.Active()
	})
}

// findLastRouteWithHostMatcher returns the index of the last route
// in the server which has a host matcher. Used during Automatic HTTPS
// to determine where to insert the HTTP->HTTPS redirect route, such
// that it is after any other host matcher but before any "catch-all"
// route without a host matcher.
func (s *Server) findLastRouteWithHostMatcher() int {
	foundHostMatcher := false
	lastIndex := len(s.Routes)

	for i, route := range s.Routes {
		// since we want to break out of an inner loop, use a closure
		// to allow us to use 'return' when we found a host matcher
		found := func() bool {
			for _, sets := range route.MatcherSets {
				for _, matcher := range sets {
					switch matcher.(type) {
					case *MatchHost:
						foundHostMatcher = true
						return true
					}
				}
			}
			return false
		}()

		// if we found the host matcher, change the lastIndex to
		// just after the current route
		if found {
			lastIndex = i + 1
		}
	}

	// If we didn't actually find a host matcher, return 0
	// because that means every defined route was a "catch-all".
	// See https://caddy.community/t/how-to-set-priority-in-caddyfile/13002/8
	if !foundHostMatcher {
		return 0
	}

	return lastIndex
}

// serveHTTP3 creates a QUIC listener, configures an HTTP/3 server if
// not already done, and then uses that server to serve HTTP/3 over
// the listener, with Server s as the handler.
func (s *Server) serveHTTP3(addr caddy.NetworkAddress, tlsCfg *tls.Config) error {
	h3net, err := getHTTP3Network(addr.Network)
	if err != nil {
		return fmt.Errorf("starting HTTP/3 QUIC listener: %v", err)
	}
	addr.Network = h3net
	h3ln, err := addr.ListenQUIC(s.ctx, 0, net.ListenConfig{}, caddy.ListenQUICOptions{
		TLSConfig:          tlsCfg,
		PacketConnWrappers: s.packetConnWrappers,
		Allow0RTT:          s.Allow0RTT,
		EnableWebTransport: s.webTransportEnabled(),
	})
	if err != nil {
		return fmt.Errorf("starting HTTP/3 QUIC listener: %v", err)
	}

	// create HTTP/3 server if not done already
	if s.h3server == nil {
		s.h3server = s.buildHTTP3Server(tlsCfg)
		if s.webTransportEnabled() {
			s.wtServer = &webtransport.Server{H3: s.h3server}
		}
	}

	s.quicListeners = append(s.quicListeners, h3ln)

	go s.serveH3AcceptLoop(h3ln)

	return nil
}

// serveH3AcceptLoop accepts incoming QUIC connections from the HTTP/3
// listener. When WebTransport is not enabled, the listener is handed
// directly to http3.Server — the code path is identical to pre-WebTransport
// Caddy. When enabled, each connection is dispatched through
// webtransport.Server.ServeQUICConn, which demultiplexes WebTransport
// streams from normal HTTP/3 streams (forwarding the latter to the
// http3.Server request path at the cost of one varint peek per stream).
//
// If WebTransport is enabled but the underlying QUIC listener was created
// without DATAGRAM support (e.g. a pooled listener reused after a reload that
// turns on webtransport), fall back to plain HTTP/3 with a warning so
// that H3 is not silently broken by webtransport.Server.ServeQUICConn rejecting
// every connection.
func (s *Server) serveH3AcceptLoop(h3ln http3.QUICListener) {
	h3 := s.http3ServerForListener(h3ln)
	if h3 != s.h3server || s.wtServer == nil {
		_ = h3.ServeListener(h3ln)
		return
	}
	for {
		conn, err := h3ln.Accept(s.ctx)
		if err != nil {
			return
		}
		s.wtServeMu.Lock()
		if s.wtStopping {
			s.wtServeMu.Unlock()
			_ = conn.CloseWithError(0, "")
			continue
		}
		if s.rawConns == nil {
			s.rawConns = make(map[*quic.Conn]*rawQUICConn)
		}
		s.rawConns[conn] = &rawQUICConn{}
		s.wtConns.Add(1)
		s.wtServeMu.Unlock()
		go func(conn *quic.Conn) {
			defer s.untrackRawConn(conn)
			defer s.wtConns.Done()
			err := s.wtServer.ServeQUICConn(conn)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				if c := s.logger.Check(zapcore.ErrorLevel, "serving WebTransport QUIC connection"); c != nil {
					c.Write(zap.Error(err))
				}
			}
		}(conn)
	}
}

// http3ServerForListener returns the HTTP/3 server that should serve h3ln.
// When WebTransport is off, or when the listener was created without the
// QUIC capabilities WT needs (pooled listener reused after a reload), this
// is a plain HTTP/3 server that does not advertise WT in SETTINGS. The
// latter case logs a warning: the config asked for WebTransport but this
// socket cannot provide it.
func (s *Server) http3ServerForListener(h3ln http3.QUICListener) *http3.Server {
	if !s.webTransportEnabled() {
		return s.h3server
	}
	if wtLn, ok := h3ln.(interface{ SupportsWebTransport() bool }); ok && !wtLn.SupportsWebTransport() {
		if c := s.logger.Check(zapcore.WarnLevel, "WebTransport unavailable: QUIC listener was created without DATAGRAM support; restart Caddy to apply webtransport"); c != nil {
			c.Write(zap.Stringer("address", h3ln.Addr()))
		}
		var tlsCfg *tls.Config
		if s.h3server != nil {
			tlsCfg = s.h3server.TLSConfig
		}
		plain := s.buildHTTP3ServerWithWebTransport(tlsCfg, false)
		s.wtServeMu.Lock()
		s.h3Fallbacks = append(s.h3Fallbacks, plain)
		s.wtServeMu.Unlock()
		return plain
	}
	return s.h3server
}

// buildHTTP3Server constructs the http3.Server used by this server for
// HTTP/3. When WebTransport is enabled, the server is additionally
// configured for WebTransport: WT enablement is advertised in SETTINGS,
// DATAGRAMs are enabled, QUIC stream-reset partial delivery and explicit
// stream-credit release are enabled, and a ConnContext hook stashes the
// *quic.Conn in each request's context so handlers can call
// webtransport.Server.Upgrade. When disabled, none of those modifications
// are applied and the returned server is bit-for-bit identical to the
// pre-WebTransport implementation.
func (s *Server) buildHTTP3Server(tlsCfg *tls.Config) *http3.Server {
	return s.buildHTTP3ServerWithWebTransport(tlsCfg, s.webTransportEnabled())
}

func (s *Server) buildHTTP3ServerWithWebTransport(tlsCfg *tls.Config, enableWT bool) *http3.Server {
	qc := &quic.Config{
		Versions:          []quic.Version{quic.Version1, quic.Version2},
		InitialPacketSize: 1200,
		Tracer:            qlog.DefaultConnectionTracer,
	}
	h3 := &http3.Server{
		Handler:        s,
		TLSConfig:      tlsCfg,
		MaxHeaderBytes: s.MaxHeaderBytes,
		QUICConfig:     qc,
		IdleTimeout:    time.Duration(s.IdleTimeout),
	}
	if enableWT {
		qc.EnableStreamResetPartialDelivery = true
		qc.RequireStreamCreditRelease = true
		// Stash the conn before ConfigureHTTP3Server wraps ConnContext, so
		// ServeHTTP can attribute the request to this raw connection.
		h3.ConnContext = func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, rawQUICConnCtxKey, c)
		}
		webtransport.ConfigureHTTP3Server(h3)
	}
	return h3
}

// configureServer applies/binds the registered callback functions to the server.
func (s *Server) configureServer(server *http.Server) {
	for _, f := range s.connStateFuncs {
		if server.ConnState != nil {
			baseConnStateFunc := server.ConnState
			server.ConnState = func(conn net.Conn, state http.ConnState) {
				baseConnStateFunc(conn, state)
				f(conn, state)
			}
		} else {
			server.ConnState = f
		}
	}

	for _, f := range s.connContextFuncs {
		if server.ConnContext != nil {
			baseConnContextFunc := server.ConnContext
			server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
				return f(baseConnContextFunc(ctx, c), c)
			}
		} else {
			server.ConnContext = f
		}
	}

	for _, f := range s.onShutdownFuncs {
		server.RegisterOnShutdown(f)
	}
}

// RegisterConnState registers f to be invoked on s.ConnState.
func (s *Server) RegisterConnState(f func(net.Conn, http.ConnState)) {
	s.connStateFuncs = append(s.connStateFuncs, f)
}

// RegisterConnContext registers f to be invoked as part of s.ConnContext.
func (s *Server) RegisterConnContext(f func(ctx context.Context, c net.Conn) context.Context) {
	s.connContextFuncs = append(s.connContextFuncs, f)
}

// RegisterOnShutdown registers f to be invoked when the server begins to shut down.
func (s *Server) RegisterOnShutdown(f func()) {
	s.onShutdownFuncs = append(s.onShutdownFuncs, f)
}

// RegisterOnStop registers f to be invoked after the server has shut down completely.
// Then, no more requests use the config. So handlers can release resources here which
// active requests still need, since Cleanup is called right away when the config changes.
// Unless the process is exiting, f runs in the background, even for [caddy.Stop].
// The server is in the context of Provision, with ServerCtxKey.
//
// EXPERIMENTAL: Subject to change or removal.
func (s *Server) RegisterOnStop(f func(context.Context) error) {
	s.onStopFuncs = append(s.onStopFuncs, f)
}

// newConnCtxKey is the context key for the connection in s.newConns.
type newConnCtxKey struct{}

// goAwayWriter removes the Connection header from informational responses. net/http
// only does so for final ones, but HTTP/2 clients must reject responses that have it.
type goAwayWriter struct{ *ResponseWriterWrapper }

func (w goAwayWriter) WriteHeader(status int) {
	if status < 200 {
		w.Header().Del("Connection")
		defer w.Header().Set("Connection", "close")
	}
	w.ResponseWriterWrapper.WriteHeader(status)
}

// trackNewConns keeps track of connections that are waiting for their first
// request. ServeHTTP removes them as well.
func (s *Server) trackNewConns(conn net.Conn, state http.ConnState) {
	if !reflect.ValueOf(conn).Comparable() {
		return // a plugin's type that can't be a map key
	}
	switch state {
	case http.StateNew:
		s.newConns.Store(conn, time.Now())
	case http.StateHijacked, http.StateClosed:
		s.newConns.Delete(conn)
	case http.StateActive, http.StateIdle:
		// ServeHTTP is more precise
	}
}

// stopAccepting closes the listeners for HTTP/1 and HTTP/2, and
// waits until no more connections are accepted.
func (s *Server) stopAccepting(ctx context.Context) {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	done := make(chan struct{})
	go func() {
		s.acceptLoops.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(time.Second): // some listeners don't stop right away
	}
}

// waitForNewConns waits until all connections have sent their first request, or were
// accepted 5 seconds ago, since clients may open connections without using them.
func (s *Server) waitForNewConns(ctx context.Context) {
	// established connections should use the new config;
	// for HTTP/2, ServeHTTP has to take care of that
	s.stopping.Store(true)
	s.server.SetKeepAlivesEnabled(false)

	for {
		waiting := false
		s.newConns.Range(func(_, accepted any) bool {
			waiting = time.Since(accepted.(time.Time)) < 5*time.Second
			return !waiting
		})
		if !waiting {
			return
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}
}

// HTTPErrorConfig determines how to handle errors
// from the HTTP handlers.
type HTTPErrorConfig struct {
	// The routes to evaluate after the primary handler
	// chain returns an error. In an error route, extra
	// placeholders are available:
	//
	// Placeholder | Description
	// ------------|---------------
	// `{http.error.status_code}` | The recommended HTTP status code
	// `{http.error.status_text}` | The status text associated with the recommended status code
	// `{http.error.message}`     | The error message
	// `{http.error.trace}`       | The origin of the error
	// `{http.error.id}`          | An identifier for this occurrence of the error
	Routes RouteList `json:"routes,omitempty"`
}

// WithError makes a shallow copy of r to add the error to its
// context, and sets placeholders on the request's replacer
// related to err. It returns the modified request which has
// the error information in its context and replacer. It
// overwrites any existing error values that are stored.
func (*HTTPErrorConfig) WithError(r *http.Request, err error) *http.Request {
	// add the raw error value to the request context
	// so it can be accessed by error handlers
	c := context.WithValue(r.Context(), ErrorCtxKey, err)
	r = r.WithContext(c)

	// add error values to the replacer
	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("http.error", err)
	if handlerErr, ok := err.(HandlerError); ok {
		repl.Set("http.error.status_code", handlerErr.StatusCode)
		repl.Set("http.error.status_text", http.StatusText(handlerErr.StatusCode))
		repl.Set("http.error.id", handlerErr.ID)
		repl.Set("http.error.trace", handlerErr.Trace)
		if handlerErr.Err != nil {
			repl.Set("http.error.message", handlerErr.Err.Error())
		} else {
			repl.Set("http.error.message", http.StatusText(handlerErr.StatusCode))
		}
	}

	return r
}

// shouldLogRequest returns true if this request should be logged.
func (s *Server) shouldLogRequest(r *http.Request) bool {
	if s.accessLogger == nil || s.Logs == nil {
		// logging is disabled
		return false
	}

	// strip off the port if any, logger names are host only
	hostWithoutPort, _, err := splitHostPort(r.Host)
	if err != nil {
		hostWithoutPort = r.Host
	}

	// an exact match is more specific than any wildcard
	if _, ok := s.Logs.LoggerNames[strings.ToLower(hostWithoutPort)]; ok {
		return true
	}
	if slices.ContainsFunc(s.Logs.SkipHosts, func(h string) bool { return strings.EqualFold(h, hostWithoutPort) }) {
		return false
	}

	for loggerName := range s.Logs.LoggerNames {
		if certmagic.MatchWildcard(hostWithoutPort, loggerName) {
			// this host is mapped to a particular logger name
			return true
		}
	}
	for _, dh := range s.Logs.SkipHosts {
		// logging for this particular host is disabled
		if certmagic.MatchWildcard(hostWithoutPort, dh) {
			return false
		}
	}
	// if configured, this host is not mapped and thus must not be logged
	return !s.Logs.SkipUnmappedHosts
}

// logTrace will log that this middleware handler is being invoked.
// It emits at DEBUG level.
func (s *Server) logTrace(mh MiddlewareHandler) {
	if s.Logs == nil || !s.Logs.Trace {
		return
	}
	if c := s.traceLogger.Check(zapcore.DebugLevel, caddy.GetModuleName(mh)); c != nil {
		c.Write(zap.Any("module", mh))
	}
}

// logRequest logs the request to access logs, unless skipped.
func (s *Server) logRequest(
	accLog *zap.Logger, r *http.Request, wrec ResponseRecorder, duration *time.Duration, writeErr *error,
	repl *caddy.Replacer, bodyReader *lengthReader, shouldLogCredentials bool,
) {
	ctx := r.Context()

	// this request may be flagged as omitted from the logs
	if skip, ok := GetVar(ctx, LogSkipVar).(bool); ok && skip {
		return
	}

	status := wrec.Status()
	size := wrec.Size()

	repl.Set("http.response.status", status) // will be 0 if no response is written by us (Go will write 200 to client)
	repl.Set("http.response.size", size)
	repl.Set("http.response.duration", duration)
	repl.Set("http.response.duration_ms", duration.Seconds()*1e3) // multiply seconds to preserve decimal (see #4666)

	loggers := []*zap.Logger{accLog}
	if s.Logs != nil {
		loggers = s.Logs.wrapLogger(accLog, r)
	}

	message := "handled request"
	if nop, ok := GetVar(ctx, "unhandled").(bool); ok && nop {
		message = "NOP"
	}

	logLevel := zapcore.InfoLevel
	if status >= 500 {
		logLevel = zapcore.ErrorLevel
	}
	if levelName, ok := GetVar(ctx, LogLevelVar).(string); ok {
		if level, err := zapcore.ParseLevel(levelName); err == nil && level >= zapcore.DebugLevel && level <= zapcore.ErrorLevel {
			logLevel = level
		}
	}

	var fields []zapcore.Field
	for _, logger := range loggers {
		c := logger.Check(logLevel, message)
		if c == nil {
			continue
		}

		if fields == nil {
			userID, _ := repl.GetString("http.auth.user.id")

			reqBodyLength := 0
			if bodyReader != nil {
				reqBodyLength = bodyReader.Length
			}

			extra := ctx.Value(ExtraLogFieldsCtxKey).(*ExtraLogFields)

			hasWriteErr := writeErr != nil && *writeErr != nil

			fieldCount := 6
			if hasWriteErr {
				fieldCount++
			}
			fields = make([]zapcore.Field, 0, fieldCount+len(extra.fields))
			fields = append(
				fields,
				zap.Int("bytes_read", reqBodyLength),
				zap.String("user_id", userID),
				zap.Duration("duration", *duration),
				zap.Int("size", size),
				zap.Int("status", status),
				zap.Object("resp_headers", LoggableHTTPHeader{
					Header:               wrec.Header(),
					ShouldLogCredentials: shouldLogCredentials,
				}),
			)
			if hasWriteErr {
				fields = append(fields, zap.NamedError("write_error", *writeErr))
			}
			fields = append(fields, extra.fields...)
		}

		c.Write(fields...)
	}
}

// protocol returns true if the protocol proto is configured/enabled.
func (s *Server) protocol(proto string) bool {
	if s.ListenProtocols == nil {
		return slices.Contains(s.protocolsWithDefaults(), proto)
	}

	for _, lnProtocols := range s.ListenProtocols {
		if slices.Contains(s.listenerProtocolsWithDefaults(lnProtocols), proto) {
			return true
		}
	}

	return false
}

func (s *Server) protocolsWithDefaults() []string {
	if len(s.Protocols) == 0 {
		return defaultProtocols
	}
	return s.Protocols
}

func (s *Server) listenerProtocolsWithDefaults(lnProtocols []string) []string {
	serverProtocols := s.protocolsWithDefaults()
	if len(lnProtocols) == 0 {
		return serverProtocols
	}

	lnProtocolsDefault := false
	lnProtocolsInclude := make([]string, 0, len(lnProtocols)+len(serverProtocols))
	srvProtocolsInclude := make(map[string]struct{}, len(serverProtocols))
	for _, srvProtocol := range serverProtocols {
		srvProtocolsInclude[srvProtocol] = struct{}{}
	}

	for _, lnProtocol := range lnProtocols {
		if lnProtocol == "" {
			lnProtocolsDefault = true
			continue
		}
		lnProtocolsInclude = append(lnProtocolsInclude, lnProtocol)
		delete(srvProtocolsInclude, lnProtocol)
	}

	if lnProtocolsDefault {
		for _, srvProtocol := range serverProtocols {
			if _, ok := srvProtocolsInclude[srvProtocol]; ok {
				lnProtocolsInclude = append(lnProtocolsInclude, srvProtocol)
			}
		}
	}

	return lnProtocolsInclude
}

// Listeners returns the server's listeners. These are active listeners,
// so calling Accept() or Close() on them will probably break things.
// They are made available here for read-only purposes (e.g. Addr())
// and for type-asserting for purposes where you know what you're doing.
//
// EXPERIMENTAL: Subject to change or removal.
func (s *Server) Listeners() []net.Listener { return s.listeners }

// Name returns the server's name.
func (s *Server) Name() string { return s.name }

// WebTransportConfig configures WebTransport on a server.
// Currently empty; specifying the object enables the feature.
// Reserved for future options.
//
// TODO: This is an EXPERIMENTAL feature. Subject to change or removal.
type WebTransportConfig struct{}

// webTransportEnabled reports whether this server has opted in to
// WebTransport. Presence of the config object is the enablement signal.
func (s *Server) webTransportEnabled() bool {
	return s != nil && s.WebTransport != nil
}

// WebTransportServer returns the server's underlying WebTransport
// serving state as an opaque value. Modules that import
// github.com/quic-go/webtransport-go may type-assert it to
// *webtransport.Server. Returns nil if WebTransport is not enabled
// on this server (WebTransport is nil or HTTP/3 is not in use).
//
// This is exposed as any so caddyhttp's public API does not leak the
// upstream webtransport-go type to packages that don't use it.
//
// EXPERIMENTAL: Subject to change or removal.
func (s *Server) WebTransportServer() any {
	if s.wtServer == nil {
		return nil
	}
	return s.wtServer
}

// RegisterWebTransportSession tracks c so shutdown can close the session
// without closing the shared HTTP/3 server. webtransport.Server.Close also
// calls http3.Server.Close, which aborts ordinary HTTP/3 requests on the
// same server and waits with no grace deadline. The returned function
// removes c from the set and does not close it.
//
// EXPERIMENTAL: Subject to change or removal.
func (s *Server) RegisterWebTransportSession(c io.Closer) (unregister func()) {
	if s == nil || c == nil {
		return func() {}
	}
	s.wtServeMu.Lock()
	if s.wtSessions == nil {
		s.wtSessions = make(map[io.Closer]struct{})
	}
	s.wtSessions[c] = struct{}{}
	s.wtServeMu.Unlock()
	return func() {
		s.wtServeMu.Lock()
		delete(s.wtSessions, c)
		s.wtServeMu.Unlock()
	}
}

// rawQUICConn is the shutdown state of one ServeQUICConn connection.
type rawQUICConn struct {
	reqs    int
	closing bool
}

// rawQUICConnCtxKey is the request-context key for the *quic.Conn serving
// a WebTransport-enabled HTTP/3 connection. The key is set from ConnContext
// before webtransport.ConfigureHTTP3Server wraps it.
type rawQUICConnCtxKeyType struct{}

var rawQUICConnCtxKey = rawQUICConnCtxKeyType{}

// trackRawHTTP3Request counts r against the raw QUIC connection that is
// serving it. The returned function drops the count after the HTTP/3 stack
// finishes the stream and, once shutdown has started, closes the connection
// when nothing is left in flight. Closing from inside ServeHTTP would abort
// the response: quic-go flushes and closes the stream only after the handler
// returns. It returns nil when r is not served by a tracked ServeQUICConn
// connection.
func (s *Server) trackRawHTTP3Request(r *http.Request) func() {
	if s == nil || !s.webTransportEnabled() || r == nil {
		return nil
	}
	c, ok := r.Context().Value(rawQUICConnCtxKey).(*quic.Conn)
	if !ok || c == nil {
		return nil
	}
	s.wtServeMu.Lock()
	st := s.rawConns[c]
	if st == nil || st.closing {
		s.wtServeMu.Unlock()
		return nil
	}
	st.reqs++
	s.wtServeMu.Unlock()
	// The request context is cancelled when the HTTP/3 stream's context
	// ends. That happens after this handler returns, so wait in the
	// background. Waiting here would deadlock the stream close.
	ctx := r.Context()
	return func() { go s.finishRawHTTP3Request(c, ctx) }
}

// finishRawHTTP3Request drops one in-flight request once ctx ends. When
// shutdown is in progress and this was the last request, the connection is
// closed after a short delay so an idle keepalive cannot pin eternal grace.
// Closing immediately aborts a response the client has not read: quic-go
// turns a CONNECTION_CLOSE into a stream read error even if the bytes were
// already buffered.
func (s *Server) finishRawHTTP3Request(c *quic.Conn, ctx context.Context) {
	if ctx != nil {
		<-ctx.Done()
	}
	s.wtServeMu.Lock()
	st := s.rawConns[c]
	if st == nil {
		s.wtServeMu.Unlock()
		return
	}
	if st.reqs > 0 {
		st.reqs--
	}
	closeNow := s.wtStopping && st.reqs == 0 && !st.closing
	if closeNow {
		st.closing = true
	}
	s.wtServeMu.Unlock()
	if !closeNow {
		return
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-c.Context().Done():
	case <-timer.C:
		_ = c.CloseWithError(0, "")
	}
}

// closeIdleRawConns closes tracked connections that have no in-flight
// HTTP/3 request. An idle keepalive would otherwise keep ServeQUICConn
// running for the QUIC idle timeout, and eternal grace would wait that
// whole time.
func (s *Server) closeIdleRawConns() {
	if s == nil {
		return
	}
	s.wtServeMu.Lock()
	var idle []*quic.Conn
	for c, st := range s.rawConns {
		if st.reqs == 0 && !st.closing {
			st.closing = true
			idle = append(idle, c)
		}
	}
	s.wtServeMu.Unlock()
	for _, c := range idle {
		_ = c.CloseWithError(0, "")
	}
}

func (s *Server) untrackRawConn(c *quic.Conn) {
	s.wtServeMu.Lock()
	delete(s.rawConns, c)
	s.wtServeMu.Unlock()
}

// shutdownFallbackHTTP3 drains plain HTTP/3 servers created for listeners
// that cannot offer WebTransport. Each uses ServeListener, so its own
// Shutdown applies the grace period. The shared h3server does not see
// those connections.
func (s *Server) shutdownFallbackHTTP3(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.wtServeMu.Lock()
	fallbacks := s.h3Fallbacks
	s.h3Fallbacks = nil
	s.wtServeMu.Unlock()
	var errs []error
	for _, fb := range fallbacks {
		if fb == nil {
			continue
		}
		if err := fb.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// closeWebTransportSessions closes sessions registered with
// RegisterWebTransportSession. It does not close QUIC connections or the
// HTTP/3 server.
func (s *Server) closeWebTransportSessions() {
	if s == nil {
		return
	}
	s.wtServeMu.Lock()
	closers := make([]io.Closer, 0, len(s.wtSessions))
	for c := range s.wtSessions {
		closers = append(closers, c)
	}
	s.wtSessions = nil
	s.wtServeMu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
}

// waitWebTransportConns waits until ServeQUICConn loops finish, or until
// ctx ends. Those connections are not tracked by http3.Server.Shutdown
// because webtransport.Server serves them through NewRawServerConn.
//
// When ctx ends first, registered sessions are closed while the packet
// conns are still open so the close capsule can reach the peer. The
// loops then get a short window to exit before the caller drops the
// sockets. A nil ctx.Done (eternal grace) waits until the peer leaves
// and does not force-close.
func (s *Server) waitWebTransportConns(ctx context.Context) {
	if s == nil {
		return
	}
	s.wtServeMu.Lock()
	s.wtStopping = true
	s.wtServeMu.Unlock()
	s.closeIdleRawConns()

	done := make(chan struct{})
	go func() {
		s.wtConns.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-ctx.Done():
	}

	s.closeWebTransportSessions()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

// PrepareRequest fills the request r for use in a Caddy HTTP handler chain. w and s can
// be nil, but the handlers will lose response placeholders and access to the server.
func PrepareRequest(r *http.Request, repl *caddy.Replacer, w http.ResponseWriter, s *Server) *http.Request {
	return prepareRequest(r, repl, w, s, idleTimeouts{})
}

// prepareRequest is PrepareRequest, also making the wrappers applying
// the server's idle timeouts, if any, available to handlers.
func prepareRequest(r *http.Request, repl *caddy.Replacer, w http.ResponseWriter, s *Server, idle idleTimeouts) *http.Request {
	// set up the context for the request
	ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
	if w != nil {
		ctx = context.WithValue(ctx, responseWriterBoundaryCtxKey, w)
	}
	if idle.reader != nil || idle.writer != nil {
		ctx = context.WithValue(ctx, idleTimeoutsCtxKey, idle)
	}
	ctx = context.WithValue(ctx, ServerCtxKey, s)

	trusted, clientIP := determineTrustedProxy(r, s)
	ctx = context.WithValue(ctx, VarsCtxKey, map[string]any{
		TrustedProxyVarKey: trusted,
		ClientIPVarKey:     clientIP,
	})

	ctx = context.WithValue(ctx, routeGroupCtxKey, make(map[string]struct{}))

	var url2 url.URL // avoid letting this escape to the heap
	ctx = context.WithValue(ctx, OriginalRequestCtxKey, originalRequest(r, &url2))

	ctx = context.WithValue(ctx, ExtraLogFieldsCtxKey, new(ExtraLogFields))
	r = r.WithContext(ctx)

	// once the pointer to the request won't change
	// anymore, finish setting up the replacer
	addHTTPVarsToReplacer(repl, r, w)

	return r
}

// originalRequest returns a partial, shallow copy of
// req, including: req.Method, deep copy of req.URL
// (into the urlCopy parameter, which should be on the
// stack), req.RequestURI, and req.RemoteAddr. Notably,
// headers are not copied. This function is designed to
// be very fast and efficient, and useful primarily for
// read-only/logging purposes.
func originalRequest(req *http.Request, urlCopy *url.URL) http.Request {
	cloneURL(req.URL, urlCopy)
	return http.Request{
		Method:     req.Method,
		RemoteAddr: req.RemoteAddr,
		RequestURI: req.RequestURI,
		URL:        urlCopy,
	}
}

// determineTrustedProxy parses the remote IP address of
// the request, and determines (if the server configured it)
// if the client is a trusted proxy. If trusted, also returns
// the real client IP if possible.
func determineTrustedProxy(r *http.Request, s *Server) (bool, string) {
	// If there's no server, then we can't check anything
	if s == nil {
		return false, ""
	}

	if s.TrustedProxiesUnix && r.RemoteAddr == "@" {
		if s.TrustedProxiesStrict > 0 {
			ipRanges := []netip.Prefix{}
			if s.trustedProxies != nil {
				ipRanges = s.trustedProxies.GetIPRanges(r)
			}
			return true, strictUntrustedClientIp(r, s.ClientIPHeaders, ipRanges, "@")
		} else {
			return true, trustedRealClientIP(r, s.ClientIPHeaders, "@")
		}
	}
	// Parse the remote IP, ignore the error as non-fatal,
	// but the remote IP is required to continue, so we
	// just return early. This should probably never happen
	// though, unless some other module manipulated the request's
	// remote address and used an invalid value.
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false, ""
	}

	// Client IP may contain a zone if IPv6, so we need
	// to pull that out before parsing the IP
	clientIP, _, _ = strings.Cut(clientIP, "%")
	ipAddr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return false, ""
	}
	ipAddr = ipAddr.Unmap()

	// Check if the client is a trusted proxy
	if s.trustedProxies == nil {
		return false, ipAddr.String()
	}

	if isTrustedClientIP(ipAddr, s.trustedProxies.GetIPRanges(r)) {
		if s.TrustedProxiesStrict > 0 {
			return true, strictUntrustedClientIp(r, s.ClientIPHeaders, s.trustedProxies.GetIPRanges(r), ipAddr.String())
		}
		return true, trustedRealClientIP(r, s.ClientIPHeaders, ipAddr.String())
	}

	return false, ipAddr.String()
}

// isTrustedClientIP returns true if the given IP address is
// in the list of trusted IP ranges.
func isTrustedClientIP(ipAddr netip.Addr, trusted []netip.Prefix) bool {
	return slices.ContainsFunc(trusted, func(prefix netip.Prefix) bool {
		return prefix.Contains(ipAddr)
	})
}

// trustedRealClientIP finds the client IP from the request assuming it is
// from a trusted client. If there is no client IP headers, then the
// direct remote address is returned. If there are client IP headers,
// then the first value from those headers is used.
func trustedRealClientIP(r *http.Request, headers []string, clientIP string) string {
	// Read all the values of the configured client IP headers, in order
	// nolint:prealloc
	var values []string
	for _, field := range headers {
		values = append(values, r.Header.Values(field)...)
	}

	// If we don't have any values, then give up
	if len(values) == 0 {
		return clientIP
	}

	// Since there can be many header values, we need to
	// join them together before splitting to get the full list
	allValues := strings.SplitSeq(strings.Join(values, ","), ",")

	// Get first valid left-most IP address
	for part := range allValues {
		ipAddr, err := parseClientIPHeaderPart(part)
		if err != nil {
			continue
		}
		return ipAddr.Unmap().String()
	}

	// We didn't find a valid IP
	return clientIP
}

// parseClientIPHeaderPart parses one entry of a comma-separated client IP
// header, like "1.2.3.4" or " [2001:db8::1]:443", ignoring any spaces, brackets,
// port and zone. Callers skip entries that don't parse and may then use an
// earlier one, which the client can forge, so this accepts every form that a
// trusted proxy is likely to write.
func parseClientIPHeaderPart(part string) (netip.Addr, error) {
	part = strings.TrimSpace(part)
	host, _, err := net.SplitHostPort(part)
	if err != nil {
		host = strings.Trim(part, "[]") // no port
	}
	host, _, _ = strings.Cut(strings.TrimSpace(host), "%") // strip zone
	return netip.ParseAddr(host)
}

// strictUntrustedClientIp iterates through the list of client IP headers,
// parses them from right-to-left, and returns the first valid IP address
// that is untrusted. If no valid IP address is found, then the direct
// remote address is returned.
func strictUntrustedClientIp(r *http.Request, headers []string, trusted []netip.Prefix, clientIP string) string {
	for _, headerName := range headers {
		parts := strings.Split(strings.Join(r.Header.Values(headerName), ","), ",")

		for _, part := range slices.Backward(parts) {
			ipAddr, err := parseClientIPHeaderPart(part)
			if err != nil {
				continue
			}
			ipAddr = ipAddr.Unmap()
			if !isTrustedClientIP(ipAddr, trusted) {
				return ipAddr.String()
			}
		}
	}

	return clientIP
}

// cloneURL makes a copy of r.URL and returns a
// new value that doesn't reference the original.
func cloneURL(from, to *url.URL) {
	*to = *from
	if from.User != nil {
		userInfo := new(url.Userinfo)
		*userInfo = *from.User
		to.User = userInfo
	}
}

// lengthReader is an io.ReadCloser that keeps track of the
// number of bytes read from the request body.
type lengthReader struct {
	Source io.ReadCloser
	Length int
}

func (r *lengthReader) Read(b []byte) (int, error) {
	n, err := r.Source.Read(b)
	r.Length += n
	return n, err
}

func (r *lengthReader) Close() error {
	return r.Source.Close()
}

// Context keys for HTTP request context values.
const (
	// For referencing the server instance
	ServerCtxKey caddy.CtxKey = "server"

	// For the request's variable table
	VarsCtxKey caddy.CtxKey = "vars"

	// For a partial copy of the unmodified request that
	// originally came into the server's entry handler
	OriginalRequestCtxKey caddy.CtxKey = "original_request"

	// DEPRECATED: not used anymore.
	// To refer to the underlying connection, implement a middleware plugin
	// that RegisterConnContext during provisioning.
	ConnCtxKey caddy.CtxKey = "conn"

	// For tracking whether the client is a trusted proxy
	TrustedProxyVarKey string = "trusted_proxy"

	// For tracking the real client IP (affected by trusted_proxy)
	ClientIPVarKey string = "client_ip"
)

var networkTypesHTTP3 = map[string]string{
	"unixgram": "unixgram",
	"udp":      "udp",
	"udp4":     "udp4",
	"udp6":     "udp6",
	"tcp":      "udp",
	"tcp4":     "udp4",
	"tcp6":     "udp6",
	"fdgram":   "fdgram",
}

// RegisterNetworkHTTP3 registers a mapping from non-HTTP/3 network to HTTP/3
// network. This should be called during init() and will panic if the network
// type is standard, reserved, or already registered.
//
// EXPERIMENTAL: Subject to change.
func RegisterNetworkHTTP3(originalNetwork, h3Network string) {
	if _, ok := networkTypesHTTP3[strings.ToLower(originalNetwork)]; ok {
		panic("network type " + originalNetwork + " is already registered")
	}
	networkTypesHTTP3[originalNetwork] = h3Network
}

func getHTTP3Network(originalNetwork string) (string, error) {
	h3Network, ok := networkTypesHTTP3[strings.ToLower(originalNetwork)]
	if !ok {
		return "", fmt.Errorf("network '%s' cannot handle HTTP/3 connections", originalNetwork)
	}
	return h3Network, nil
}
