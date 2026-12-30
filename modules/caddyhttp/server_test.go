package caddyhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

type writeFunc func(p []byte) (int, error)

type nopSyncer writeFunc

func (s *syncBuffer) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (n nopSyncer) Write(p []byte) (int, error) {
	return n(p)
}

func (n nopSyncer) Sync() error {
	return nil
}

// testLogger returns a logger and a buffer to which the logger writes. The
// buffer can be read for asserting log output.
func testLogger(wf writeFunc) *zap.Logger {
	ws := nopSyncer(wf)
	encoderCfg := zapcore.EncoderConfig{
		MessageKey:     "msg",
		LevelKey:       "level",
		NameKey:        "logger",
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.ISO8601TimeEncoder,
		EncodeDuration: zapcore.StringDurationEncoder,
	}
	core := zapcore.NewCore(zapcore.NewJSONEncoder(encoderCfg), ws, zap.DebugLevel)

	return zap.New(core)
}

func TestServer_LogRequest(t *testing.T) {
	s := &Server{}

	ctx := context.Background()
	ctx = context.WithValue(ctx, ExtraLogFieldsCtxKey, new(ExtraLogFields))
	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	wrec := NewResponseRecorder(rec, nil, nil)

	duration := 50 * time.Millisecond
	repl := NewTestReplacer(req)
	bodyReader := &lengthReader{Source: req.Body}
	shouldLogCredentials := false

	buf := bytes.Buffer{}
	accLog := testLogger(buf.Write)
	s.logRequest(accLog, req, wrec, &duration, nil, repl, bodyReader, shouldLogCredentials)

	assert.JSONEq(t, `{
		"msg":"handled request", "level":"info", "bytes_read":0,
		"duration":"50ms", "resp_headers": {}, "size":0,
		"status":0, "user_id":""
	}`, buf.String())
}

func TestServer_LogRequest_WithTrace(t *testing.T) {
	s := &Server{}

	extra := new(ExtraLogFields)
	ctx := context.WithValue(context.Background(), ExtraLogFieldsCtxKey, extra)
	extra.Add(zap.String("traceID", "1234567890abcdef"))
	extra.Add(zap.String("spanID", "12345678"))

	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	wrec := NewResponseRecorder(rec, nil, nil)

	duration := 50 * time.Millisecond
	repl := NewTestReplacer(req)
	bodyReader := &lengthReader{Source: req.Body}
	shouldLogCredentials := false

	buf := bytes.Buffer{}
	accLog := testLogger(buf.Write)
	s.logRequest(accLog, req, wrec, &duration, nil, repl, bodyReader, shouldLogCredentials)

	assert.JSONEq(t, `{
		"msg":"handled request", "level":"info", "bytes_read":0,
		"duration":"50ms", "resp_headers": {}, "size":0,
		"status":0, "user_id":"",
		"traceID":"1234567890abcdef",
		"spanID":"12345678"
	}`, buf.String())
}

func BenchmarkServer_LogRequest(b *testing.B) {
	s := &Server{}

	extra := new(ExtraLogFields)
	ctx := context.WithValue(context.Background(), ExtraLogFieldsCtxKey, extra)

	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	wrec := NewResponseRecorder(rec, nil, nil)

	duration := 50 * time.Millisecond
	repl := NewTestReplacer(req)
	bodyReader := &lengthReader{Source: req.Body}

	buf := io.Discard
	accLog := testLogger(buf.Write)

	for b.Loop() {
		s.logRequest(accLog, req, wrec, &duration, nil, repl, bodyReader, false)
	}
}

func BenchmarkServer_LogRequest_NopLogger(b *testing.B) {
	s := &Server{}

	extra := new(ExtraLogFields)
	ctx := context.WithValue(context.Background(), ExtraLogFieldsCtxKey, extra)

	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	wrec := NewResponseRecorder(rec, nil, nil)

	duration := 50 * time.Millisecond
	repl := NewTestReplacer(req)
	bodyReader := &lengthReader{Source: req.Body}

	accLog := zap.NewNop()

	for b.Loop() {
		s.logRequest(accLog, req, wrec, &duration, nil, repl, bodyReader, false)
	}
}

func BenchmarkServer_LogRequest_WithTrace(b *testing.B) {
	s := &Server{}

	extra := new(ExtraLogFields)
	ctx := context.WithValue(context.Background(), ExtraLogFieldsCtxKey, extra)
	extra.Add(zap.String("traceID", "1234567890abcdef"))
	extra.Add(zap.String("spanID", "12345678"))

	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	wrec := NewResponseRecorder(rec, nil, nil)

	duration := 50 * time.Millisecond
	repl := NewTestReplacer(req)
	bodyReader := &lengthReader{Source: req.Body}

	buf := io.Discard
	accLog := testLogger(buf.Write)

	for b.Loop() {
		s.logRequest(accLog, req, wrec, &duration, nil, repl, bodyReader, false)
	}
}

func TestServer_TrustedRealClientIP_NoTrustedHeaders(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	ip := trustedRealClientIP(req, []string{}, "192.0.2.1")

	assert.Equal(t, ip, "192.0.2.1")
}

func TestServer_TrustedRealClientIP_OneTrustedHeaderEmpty(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	ip := trustedRealClientIP(req, []string{"X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip, "192.0.2.1")
}

func TestServer_TrustedRealClientIP_OneTrustedHeaderInvalid(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("X-Forwarded-For", "not, an, ip")
	ip := trustedRealClientIP(req, []string{"X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip, "192.0.2.1")
}

func TestServer_TrustedRealClientIP_OneTrustedHeaderValid(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	ip := trustedRealClientIP(req, []string{"X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip, "10.0.0.1")
}

func TestServer_TrustedRealClientIP_OneTrustedHeaderValidArray(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 2.2.2.2, 3.3.3.3")
	ip := trustedRealClientIP(req, []string{"X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip, "1.1.1.1")
}

func TestServer_TrustedRealClientIP_IncludesPort(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("X-Forwarded-For", "1.1.1.1:1234")
	ip := trustedRealClientIP(req, []string{"X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip, "1.1.1.1")
}

func TestServer_TrustedRealClientIP_SkipsInvalidIps(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("X-Forwarded-For", "not an ip, bad bad, 10.0.0.1")
	ip := trustedRealClientIP(req, []string{"X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip, "10.0.0.1")
}

func TestServer_TrustedRealClientIP_MultipleTrustedHeaderValidArray(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("Real-Client-IP", "1.1.1.1, 2.2.2.2, 3.3.3.3")
	req.Header.Set("X-Forwarded-For", "3.3.3.3, 4.4.4.4")
	ip1 := trustedRealClientIP(req, []string{"X-Forwarded-For", "Real-Client-IP"}, "192.0.2.1")
	ip2 := trustedRealClientIP(req, []string{"Real-Client-IP", "X-Forwarded-For"}, "192.0.2.1")
	ip3 := trustedRealClientIP(req, []string{"Missing-Header-IP", "Real-Client-IP", "X-Forwarded-For"}, "192.0.2.1")

	assert.Equal(t, ip1, "3.3.3.3")
	assert.Equal(t, ip2, "1.1.1.1")
	assert.Equal(t, ip3, "1.1.1.1")
}

func TestServer_DetermineTrustedProxy_NoConfig(t *testing.T) {
	server := &Server{}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1:12345"

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.False(t, trusted)
	assert.Equal(t, clientIP, "192.0.2.1")
}

func TestServer_DetermineTrustedProxy_NoConfigIpv6(t *testing.T) {
	server := &Server{}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "[::1]:12345"

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.False(t, trusted)
	assert.Equal(t, clientIP, "::1")
}

func TestServer_DetermineTrustedProxy_NoConfigIpv6Zones(t *testing.T) {
	server := &Server{}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "[::1%eth2]:12345"

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.False(t, trusted)
	assert.Equal(t, clientIP, "::1")
}

func TestServer_DetermineTrustedProxy_TrustedLoopback(t *testing.T) {
	loopbackPrefix, _ := netip.ParsePrefix("127.0.0.1/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{loopbackPrefix},
		},
		ClientIPHeaders: []string{"X-Forwarded-For"},
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "31.40.0.10")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "31.40.0.10")
}

func TestServer_DetermineTrustedProxy_UnixSocket(t *testing.T) {
	server := &Server{
		ClientIPHeaders:    []string{"X-Forwarded-For"},
		TrustedProxiesUnix: true,
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "@"
	req.Header.Set("X-Forwarded-For", "2.2.2.2, 3.3.3.3")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, "2.2.2.2", clientIP)
}

func TestServer_DetermineTrustedProxy_UnixSocketStrict(t *testing.T) {
	server := &Server{
		ClientIPHeaders:      []string{"X-Forwarded-For"},
		TrustedProxiesUnix:   true,
		TrustedProxiesStrict: 1,
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "@"
	req.Header.Set("X-Forwarded-For", "2.2.2.2, 3.3.3.3")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, "3.3.3.3", clientIP)
}

func TestServer_DetermineTrustedProxy_UntrustedPrefix(t *testing.T) {
	loopbackPrefix, _ := netip.ParsePrefix("127.0.0.1/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{loopbackPrefix},
		},
		ClientIPHeaders: []string{"X-Forwarded-For"},
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "31.40.0.10")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.False(t, trusted)
	assert.Equal(t, clientIP, "10.0.0.1")
}

func TestServer_DetermineTrustedProxy_MultipleTrustedPrefixes(t *testing.T) {
	loopbackPrefix, _ := netip.ParsePrefix("127.0.0.1/8")
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{loopbackPrefix, localPrivatePrefix},
		},
		ClientIPHeaders: []string{"X-Forwarded-For"},
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "31.40.0.10")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "31.40.0.10")
}

func TestServer_DetermineTrustedProxy_MultipleTrustedClientHeaders(t *testing.T) {
	loopbackPrefix, _ := netip.ParsePrefix("127.0.0.1/8")
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{loopbackPrefix, localPrivatePrefix},
		},
		ClientIPHeaders: []string{"CF-Connecting-IP", "X-Forwarded-For"},
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("CF-Connecting-IP", "1.1.1.1, 2.2.2.2")
	req.Header.Set("X-Forwarded-For", "3.3.3.3, 4.4.4.4")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "1.1.1.1")
}

func TestServer_DetermineTrustedProxy_MatchLeftMostValidIp(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{localPrivatePrefix},
		},
		ClientIPHeaders: []string{"X-Forwarded-For"},
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "30.30.30.30, 45.54.45.54, 10.0.0.1")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "30.30.30.30")
}

func TestServer_DetermineTrustedProxy_MatchRightMostUntrusted(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{localPrivatePrefix},
		},
		ClientIPHeaders:      []string{"X-Forwarded-For"},
		TrustedProxiesStrict: 1,
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "30.30.30.30, 45.54.45.54, 10.0.0.1")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "45.54.45.54")
}

func TestServer_DetermineTrustedProxy_MatchRightMostUntrustedSkippingEmpty(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{localPrivatePrefix},
		},
		ClientIPHeaders:      []string{"Missing-Header", "CF-Connecting-IP", "X-Forwarded-For"},
		TrustedProxiesStrict: 1,
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("CF-Connecting-IP", "not a real IP")
	req.Header.Set("X-Forwarded-For", "30.30.30.30, bad, 45.54.45.54, not real")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "45.54.45.54")
}

func TestServer_DetermineTrustedProxy_MatchRightMostUntrustedSkippingTrusted(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{localPrivatePrefix},
		},
		ClientIPHeaders:      []string{"CF-Connecting-IP", "X-Forwarded-For"},
		TrustedProxiesStrict: 1,
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("CF-Connecting-IP", "10.0.0.1, 10.0.0.2, 10.0.0.3")
	req.Header.Set("X-Forwarded-For", "30.30.30.30, 45.54.45.54, 10.0.0.4")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "45.54.45.54")
}

func TestServer_serveHTTP_RejectsPathLikeHost(t *testing.T) {
	for _, tc := range []struct {
		host   string
		reject bool
	}{
		{host: ".", reject: true},
		{host: "..", reject: true},
		{host: "..:443", reject: true},
		{host: "[..]:443", reject: true},
		{host: "../../..", reject: true},
		{host: "a/b", reject: true},
		{host: `a\b`, reject: true},
		{host: `..\..`, reject: true},
		{host: "a\x00b", reject: true},
		{host: "...", reject: true},
		{host: "....:443", reject: true},
		{host: ".. ", reject: true},
		{host: "a b", reject: true},
		{host: "example.com", reject: false},
		{host: "example.com:8443", reject: false},
		{host: "example.com.", reject: false},
		{host: "..example.com", reject: false},
		{host: "127.0.0.1:80", reject: false},
		{host: "[::1]:443", reject: false},
		{host: "[::1]", reject: false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			called := false
			s := &Server{
				logger: zap.NewNop(),
				primaryHandlerChain: HandlerFunc(func(http.ResponseWriter, *http.Request) error {
					called = true
					return nil
				}),
			}

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tc.host

			err := s.serveHTTP(httptest.NewRecorder(), req)
			if !tc.reject {
				require.NoError(t, err)
				assert.True(t, called)
				return
			}
			var handlerErr HandlerError
			require.ErrorAs(t, err, &handlerErr)
			assert.Equal(t, http.StatusBadRequest, handlerErr.StatusCode)
			assert.False(t, called)
		})
	}
}

// TestServer_serveHTTP_DropsUnderscoreHeader covers GHSA-f59h-q822-g45g: an
// underscore-named alias (e.g. `Remote_user`) of a hyphenated header must be
// dropped before any handler runs.
func TestServer_serveHTTP_DropsUnderscoreHeader(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger: zap.NewNop(),
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["X-Real-Header"] = []string{"ok"}
	req.Header["Remote_user"] = []string{"attacker"}
	req.Header["Remote_groups"] = []string{"admin"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Remote_user")
	assert.NotContains(t, *got, "Remote_groups")
	assert.Equal(t, "ok", got.Get("X-Real-Header"))
}

// TestServer_serveHTTP_LogsDroppedUnderscoreHeader verifies each dropped
// header is emitted at debug level so operators can diagnose unexpectedly
// missing headers without spamming the log on adversarial traffic.
func TestServer_serveHTTP_LogsDroppedUnderscoreHeader(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{
		logger: testLogger(buf.Write),
		primaryHandlerChain: HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}),
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Remote_user"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Contains(t, buf.String(), `"level":"debug"`)
	assert.Contains(t, buf.String(), `"msg":"dropping header containing underscore"`)
	assert.Contains(t, buf.String(), `"header":"Remote_user"`)
}

// TestServer_serveHTTP_DropsDotHeader guards GHSA-49wc-4hcv-v58q: a
// dot-named alias (e.g. `Remote.user`) of a hyphenated header must be
// dropped too, since PHP's $_SERVER registration folds `.` to `_` just
// like CGI/FastCGI folds `-` to `_`.
func TestServer_serveHTTP_DropsDotHeader(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger: zap.NewNop(),
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["X-Real-Header"] = []string{"ok"}
	req.Header["Remote.user"] = []string{"attacker"}
	req.Header["Remote.groups"] = []string{"admin"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Remote.user")
	assert.NotContains(t, *got, "Remote.groups")
	assert.Equal(t, "ok", got.Get("X-Real-Header"))
}

// TestServer_serveHTTP_LogsDroppedDotHeader verifies each dropped dotted
// header is emitted at debug level, same as the underscore case.
func TestServer_serveHTTP_LogsDroppedDotHeader(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{
		logger: testLogger(buf.Write),
		primaryHandlerChain: HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}),
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Remote.user"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Contains(t, buf.String(), `"level":"debug"`)
	assert.Contains(t, buf.String(), `"msg":"dropping header containing dot"`)
	assert.Contains(t, buf.String(), `"header":"Remote.user"`)
}

// --- Allowlist: exact match ---

func TestServer_serveHTTP_AllowlistKeepsExactMatch(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User_id"))
}

func TestServer_serveHTTP_AllowlistDropsHyphenatedVariant(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus"}
	req.Header.Set("User-Id", "attacker")

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User_id"))
	assert.NotContains(t, *got, "User-Id")
}

func TestServer_serveHTTP_AllowlistDropsUnlisted(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus"}
	req.Header["Remote_user"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User_id"))
	assert.NotContains(t, *got, "Remote_user")
}

func TestServer_serveHTTP_AllowlistPassesThroughNormalHeaders(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("X-Real-Header", "ok")
	req.Header.Set("Content-Type", "text/plain")

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "ok", got.Get("X-Real-Header"))
	assert.Equal(t, "text/plain", got.Get("Content-Type"))
}

// --- Allowlist: mixed underscore/hyphen entry ---

func TestServer_serveHTTP_MixedEntryKeepsOriginal(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"__user-id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["__user-Id"] = []string{"zeus"} // canonical form of __user-id

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("__user-Id"))
}

func TestServer_serveHTTP_MixedEntryDropsFullyHyphenated(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"__user-id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["--User-Id"] = []string{"attacker"} // fully hyphenated variant

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "--User-Id")
}

func TestServer_serveHTTP_MixedEntryDropsPartialVariants(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"__user-id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	// All partial variants still contain underscores and don't match
	// the allowlist, so they are dropped by the normal underscore filter.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["-_user-Id"] = []string{"attacker1"} // canonical of -_user-id
	req.Header["_-User-Id"] = []string{"attacker2"} // canonical of _-user-id
	req.Header["__user_id"] = []string{"attacker3"} // all underscores variant

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "-_user-Id")
	assert.NotContains(t, *got, "_-User-Id")
	assert.NotContains(t, *got, "__user_id")
}

// --- Allowlist: prefix glob ---

func TestServer_serveHTTP_PrefixGlobKeepsMatch(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_event"] = []string{"push"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "push", got.Get("Webhook_event"))
}

func TestServer_serveHTTP_PrefixGlobDropsHyphenatedVariant(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("Webhook-Event", "push")

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Webhook-Event")
}

func TestServer_serveHTTP_PrefixGlobDropsNonMatching(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Other_header"] = []string{"val"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Other_header")
}

func TestServer_serveHTTP_PrefixGlobDropsMixedVariant(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	// "Webhook-Event_type" has underscores but starts with "Webhook-Event_",
	// which does NOT match the allow prefix "Webhook_", so it is dropped.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook-Event_type"] = []string{"push"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Webhook-Event_type")
}

func TestServer_serveHTTP_LiteralAsteriskInHeader(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	// A header literally named "Webhook_*" matches the prefix rule
	// because "Webhook_" is a prefix of "Webhook_*".
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_*"] = []string{"val"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "val", got.Get("Webhook_*"))
}

// --- Allowlist: dot headers (ExpectedDotHeaders), independent of underscore ---

// TestServer_serveHTTP_DotAllowlistKeepsExactMatch verifies a dot-named
// header explicitly allowlisted via ExpectedDotHeaders survives, mirroring
// the underscore allowlist behavior.
func TestServer_serveHTTP_DotAllowlistKeepsExactMatch(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:             zap.NewNop(),
		ExpectedDotHeaders: []string{"user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User.id"] = []string{"zeus"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User.id"))
}

// TestServer_serveHTTP_DotAllowlistDropsHyphenatedVariant verifies the
// hyphenated variant of an allowlisted dot header is dropped, same as for
// the underscore allowlist.
func TestServer_serveHTTP_DotAllowlistDropsHyphenatedVariant(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:             zap.NewNop(),
		ExpectedDotHeaders: []string{"user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User.id"] = []string{"zeus"}
	req.Header.Set("User-Id", "attacker")

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User.id"))
	assert.NotContains(t, *got, "User-Id")
}

// TestServer_serveHTTP_DotAllowlistDropsUnderscoreVariant verifies that when
// only the dot form is allowlisted, an underscore-form header of the same
// logical name is NOT independently kept: ExpectedDotHeaders does not grant
// any allowance to underscore-named headers, so it falls through to the
// default underscore behavior (dropped, since ExpectedUnderscoreHeaders is
// unset).
func TestServer_serveHTTP_DotAllowlistDropsUnderscoreVariant(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:             zap.NewNop(),
		ExpectedDotHeaders: []string{"user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User.id"] = []string{"zeus"}
	req.Header["User_id"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User.id"))
	assert.NotContains(t, *got, "User_id")
}

// TestServer_serveHTTP_DotAllowlistDropsUnlisted verifies an unlisted
// dot-form header is dropped just like its underscore-form counterpart.
func TestServer_serveHTTP_DotAllowlistDropsUnlisted(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:             zap.NewNop(),
		ExpectedDotHeaders: []string{"user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User.id"] = []string{"zeus"}
	req.Header["Remote.user"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User.id"))
	assert.NotContains(t, *got, "Remote.user")
}

// TestServer_serveHTTP_DotPrefixGlobKeepsMatch verifies prefix-glob
// matching works for dot headers the same way it does for underscore
// headers.
func TestServer_serveHTTP_DotPrefixGlobKeepsMatch(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:             zap.NewNop(),
		ExpectedDotHeaders: []string{"webhook.*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook.event"] = []string{"push"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "push", got.Get("Webhook.event"))
}

// --- Both allowlists configured together ---

// TestServer_serveHTTP_BothAllowlistsCoexistForDifferentNames verifies
// unrelated underscore and dot allowlist entries can coexist without
// interfering with each other.
func TestServer_serveHTTP_BothAllowlistsCoexistForDifferentNames(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		ExpectedDotHeaders:        []string{"webhook.event"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus"}
	req.Header["Webhook.event"] = []string{"push"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User_id"))
	assert.Equal(t, "push", got.Get("Webhook.event"))
}

// TestServer_serveHTTP_BothAllowlistsPermitSameLogicalName verifies Caddy
// does not enforce mutual exclusion between the two allowlists: an
// operator whose backend doesn't fold '.' and '_' onto the same variable
// (e.g. a Node.js or Go app behind reverse_proxy, not a CGI/FastCGI/PHP
// backend) may legitimately want both spellings of the same name kept as
// distinct headers. It's their responsibility to know whether that's safe
// for their backend; see the doc comments on ExpectedUnderscoreHeaders and
// ExpectedDotHeaders.
func TestServer_serveHTTP_BothAllowlistsPermitSameLogicalName(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		ExpectedDotHeaders:        []string{"user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())
	require.NoError(t, s.provisionDotHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"alice"}
	req.Header["User.id"] = []string{"bob"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "alice", got.Get("User_id"))
	assert.Equal(t, "bob", got.Get("User.id"))
}

// --- Headers with both underscore and dot in the same name ---

// TestServer_serveHTTP_DropsMixedUnderscoreDotHeaderByDefault verifies a
// header spelled with both an underscore and a dot (e.g. "Webhook_user.id")
// is dropped by default, same as either separator alone.
func TestServer_serveHTTP_DropsMixedUnderscoreDotHeaderByDefault(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger: zap.NewNop(),
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_user.id"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Webhook_user.id")
}

// TestServer_serveHTTP_PrefixGlobDoesNotLeakMixedHeader guards against a
// prefix glob unintentionally admitting a mixed-separator header: an
// underscore prefix rule like "webhook_*" matches "Webhook_user.id" via
// plain string prefix, but the embedded dot still collides at a
// CGI/FastCGI/PHP backend the same way a bare dot-named header would, so
// it must not slip through just because it also happens to start with an
// allowlisted underscore prefix.
func TestServer_serveHTTP_PrefixGlobDoesNotLeakMixedHeader(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_user.id"] = []string{"attacker"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Webhook_user.id")
}

// TestServer_serveHTTP_ExactAllowlistPermitsMixedHeader verifies that an
// operator who explicitly vetted the exact mixed-separator spelling (not a
// glob) can still allowlist it.
func TestServer_serveHTTP_ExactAllowlistPermitsMixedHeader(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_user.id"] = []string{"ok"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "ok", got.Get("Webhook_user.id"))
}

// TestServer_serveHTTP_ExactAllowlistDropsMixedHeaderRepeatedValues verifies
// the repeated-value guard also applies to an exactly-allowlisted mixed
// header.
func TestServer_serveHTTP_ExactAllowlistDropsMixedHeaderRepeatedValues(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_user.id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_user.id"] = []string{"ok", "injected"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Webhook_user.id")
}

// --- Combined allowlist ---

func TestServer_serveHTTP_ExactAndPrefixCoexist(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id", "webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus"}       // exact match → keep
	req.Header["Webhook_event"] = []string{"push"} // prefix match → keep
	req.Header["Other_field"] = []string{"bad"}    // unlisted → drop
	req.Header.Set("User-Id", "attacker")          // hyphenated exact → drop
	req.Header.Set("Webhook-Event", "attacker")    // hyphenated prefix → drop
	req.Header.Set("X-Normal-Header", "ok")        // no underscore, not a variant → pass through

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Equal(t, "zeus", got.Get("User_id"))
	assert.Equal(t, "push", got.Get("Webhook_event"))
	assert.Equal(t, "ok", got.Get("X-Normal-Header"))
	assert.NotContains(t, *got, "Other_field")
	assert.NotContains(t, *got, "User-Id")
	assert.NotContains(t, *got, "Webhook-Event")
}

// --- Allowlist: repeated values ---

// TestServer_serveHTTP_AllowlistDropsRepeatedExact verifies that an
// allowlisted header arriving with multiple values (repeated field)
// is dropped entirely as a safeguard against header injection.
func TestServer_serveHTTP_AllowlistDropsRepeatedExact(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus", "injected"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "User_id")
}

// TestServer_serveHTTP_AllowlistDropsRepeatedPrefixGlob verifies that a
// glob-matched header arriving with multiple values is dropped entirely.
func TestServer_serveHTTP_AllowlistDropsRepeatedPrefixGlob(t *testing.T) {
	got := &http.Header{}
	s := &Server{
		logger:                    zap.NewNop(),
		ExpectedUnderscoreHeaders: []string{"webhook_*"},
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			*got = r.Header.Clone()
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["Webhook_event"] = []string{"push", "injected"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.NotContains(t, *got, "Webhook_event")
}

// TestServer_serveHTTP_LogsRepeatedValueDrop verifies that dropping an
// allowlisted header with repeated values emits a warn-level log with
// the header name and value count.
func TestServer_serveHTTP_LogsRepeatedValueDrop(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{
		logger:                    testLogger(buf.Write),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header["User_id"] = []string{"zeus", "injected"}

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Contains(t, buf.String(), `"level":"warn"`)
	assert.Contains(t, buf.String(), `"msg":"dropping allowlisted underscore header with repeated values (possible spoofing)"`)
	assert.Contains(t, buf.String(), `"header":"User_id"`)
	assert.Contains(t, buf.String(), `"count":2`)
}

// TestServer_serveHTTP_LogsHyphenatedVariantDrop verifies that dropping a
// hyphenated variant of an allowlisted header emits a debug-level log.
func TestServer_serveHTTP_LogsHyphenatedVariantDrop(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{
		logger:                    testLogger(buf.Write),
		ExpectedUnderscoreHeaders: []string{"user_id"},
		primaryHandlerChain: HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			return nil
		}),
	}
	require.NoError(t, s.provisionUnderscoreHeaders())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("User-Id", "attacker")

	require.NoError(t, s.serveHTTP(httptest.NewRecorder(), req))
	assert.Contains(t, buf.String(), `"level":"debug"`)
	assert.Contains(t, buf.String(), `"msg":"dropping hyphenated variant of expected underscore/dot header"`)
	assert.Contains(t, buf.String(), `"header":"User-Id"`)
}

// --- Validation ---

func TestServer_provisionUnderscoreHeaders_EmptyListIsNoOp(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{}}
	// Empty slice is treated as "no allowlist" — provisionUnderscoreHeaders
	// returns nil (no error) because len == 0 is a no-op.
	assert.NoError(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_RejectsNoUnderscore(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"content-type"}}
	assert.Error(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_RejectsBareWildcard(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"*"}}
	assert.Error(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_RejectsMidGlob(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"f*oo_bar"}}
	assert.Error(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_RejectsLeadingGlob(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"*_foo"}}
	assert.Error(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_RejectsNonASCII(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"uşer_id"}}
	assert.Error(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_ValidExact(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"user_id"}}
	assert.NoError(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_ValidGlob(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"webhook_*"}}
	assert.NoError(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_ValidMixed(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"__user-id"}}
	assert.NoError(t, s.provisionUnderscoreHeaders())
}

func TestServer_provisionUnderscoreHeaders_DeduplicatesSilently(t *testing.T) {
	s := &Server{ExpectedUnderscoreHeaders: []string{"user_id", "user_id"}}
	require.NoError(t, s.provisionUnderscoreHeaders())
	assert.Len(t, s.underscoreExactAllow, 1)
}

func TestServer_provisionDotHeaders_EmptyListIsNoOp(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{}}
	assert.NoError(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_RejectsNoDot(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"content-type"}}
	assert.Error(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_RejectsBareWildcard(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"*"}}
	assert.Error(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_RejectsMidGlob(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"f*oo.bar"}}
	assert.Error(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_RejectsLeadingGlob(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"*.foo"}}
	assert.Error(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_RejectsNonASCII(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"uşer.id"}}
	assert.Error(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_ValidExact(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"user.id"}}
	assert.NoError(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_ValidGlob(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"webhook.*"}}
	assert.NoError(t, s.provisionDotHeaders())
}

func TestServer_provisionDotHeaders_DeduplicatesSilently(t *testing.T) {
	s := &Server{ExpectedDotHeaders: []string{"user.id", "user.id"}}
	require.NoError(t, s.provisionDotHeaders())
	assert.Len(t, s.dotExactAllow, 1)
}

// TestServer_SpaceInHeaderNameReturnsBadRequest documents why the underscore
// filter does not also strip space-named headers: Go's HTTP parser rejects a
// space in a field name with 400 before any handler runs, so such a request
// can never reach Caddy's pipeline.
func TestServer_SpaceInHeaderNameReturnsBadRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("handler must not be reached; got headers %v", r.Header)
	}))
	t.Cleanup(srv.Close)

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte("GET / HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Remote User: attacker\r\n" +
		"Connection: close\r\n\r\n"))
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestServer_DetermineTrustedProxy_MatchRightMostUntrustedFirst(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	server := &Server{
		trustedProxies: &StaticIPRange{
			ranges: []netip.Prefix{localPrivatePrefix},
		},
		ClientIPHeaders:      []string{"CF-Connecting-IP", "X-Forwarded-For"},
		TrustedProxiesStrict: 1,
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Set("CF-Connecting-IP", "10.0.0.1, 90.100.110.120, 10.0.0.2, 10.0.0.3")
	req.Header.Set("X-Forwarded-For", "30.30.30.30, 45.54.45.54, 10.0.0.4")

	trusted, clientIP := determineTrustedProxy(req, server)

	assert.True(t, trusted)
	assert.Equal(t, clientIP, "90.100.110.120")
}

func TestServer_DetermineTrustedProxy_MatchRightMostUntrustedCount(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")

	for _, tc := range []struct {
		count int
		xff   string
		want  string
	}{
		// a WAF (20.20.20.20) in front of a trusted load balancer
		{count: 1, xff: "30.30.30.30, 45.54.45.54, 20.20.20.20", want: "20.20.20.20"},
		{count: 2, xff: "30.30.30.30, 45.54.45.54, 20.20.20.20", want: "45.54.45.54"},
		{count: 3, xff: "30.30.30.30, 45.54.45.54, 20.20.20.20", want: "30.30.30.30"},
		// trusted and invalid values are not counted
		{count: 2, xff: "45.54.45.54, 10.0.0.5, bad, 20.20.20.20, 10.0.0.4", want: "45.54.45.54"},
		// fewer untrusted values than the count: the remote address
		{count: 3, xff: "45.54.45.54, 20.20.20.20", want: "10.0.0.1"},
		{count: 2, xff: "10.0.0.5, 10.0.0.4", want: "10.0.0.1"},
		// a client that skipped the WAF and reached the load balancer directly
		{count: 2, xff: "45.54.45.54", want: "10.0.0.1"},
		{count: 2, xff: "45.54.45.54, 10.0.0.5", want: "10.0.0.1"},
	} {
		server := &Server{
			trustedProxies: &StaticIPRange{
				ranges: []netip.Prefix{localPrivatePrefix},
			},
			ClientIPHeaders:      []string{"X-Forwarded-For"},
			TrustedProxiesStrict: tc.count,
		}

		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.0.0.1:12345"
		req.Header.Set("X-Forwarded-For", tc.xff)

		trusted, clientIP := determineTrustedProxy(req, server)

		assert.True(t, trusted)
		assert.Equal(t, tc.want, clientIP, "count %d, X-Forwarded-For %q", tc.count, tc.xff)
	}
}

func TestServer_LogRequest_WithWriteError(t *testing.T) {
	s := &Server{}
	ctx := context.WithValue(context.Background(), ExtraLogFieldsCtxKey, new(ExtraLogFields))
	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	wrec := NewResponseRecorder(rec, nil, nil)
	duration := 50 * time.Millisecond
	repl := NewTestReplacer(req)
	bodyReader := &lengthReader{Source: req.Body}
	buf := bytes.Buffer{}
	accLog := testLogger(buf.Write)

	writeErr := errors.New("write tcp: i/o timeout")
	s.logRequest(accLog, req, wrec, &duration, &writeErr, repl, bodyReader, false)

	assert.JSONEq(t, `{
		"msg":"handled request", "level":"info", "bytes_read":0,
		"duration":"50ms", "resp_headers": {}, "size":0,
		"status":0, "user_id":"",
		"write_error":"write tcp: i/o timeout"
	}`, buf.String())
}

// newAccessLogTestServer starts a server whose access log is written to the
// returned buffer. writeTimeout is the write timeout Caddy is configured with,
// while realWriteTimeout is the deadline net/http actually enforces on the
// connection (zero means no deadline, so writes always succeed).
func newAccessLogTestServer(t *testing.T, writeTimeout, realWriteTimeout time.Duration, h HandlerFunc) (*httptest.Server, *syncBuffer) {
	t.Helper()

	buf := new(syncBuffer)
	s := &Server{
		logger:              zap.NewNop(),
		errorLogger:         zap.NewNop(),
		accessLogger:        testLogger(buf.Write),
		Logs:                &ServerLogConfig{},
		WriteTimeout:        caddy.Duration(writeTimeout),
		primaryHandlerChain: h,
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(s.ServeHTTP))
	ts.Config.WriteTimeout = realWriteTimeout
	ts.Start()
	t.Cleanup(ts.Close)

	return ts, buf
}

// eventuallyLogged waits for the access log entry to be written, since it is
// emitted from a defer that runs after the client has already seen the response.
func eventuallyLogged(t *testing.T, buf *syncBuffer, contains ...string) {
	t.Helper()

	assert.Eventually(t, func() bool {
		logOutput := buf.String()
		for _, want := range contains {
			if !strings.Contains(logOutput, want) {
				return false
			}
		}
		return true
	}, 1*time.Second, 10*time.Millisecond, "expected log entry containing %q, got %q", contains, buf.String())
}

func TestServer_ServeHTTP_WriteTimeoutLogsWriteError(t *testing.T) {
	ts, buf := newAccessLogTestServer(t, 150*time.Millisecond, 150*time.Millisecond,
		func(w http.ResponseWriter, r *http.Request) error {
			time.Sleep(300 * time.Millisecond)
			fmt.Fprint(w, "XX")
			return nil
		})

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(ts.URL)
	if err == nil {
		resp.Body.Close() // close immediately since we don't need body contents
	}

	eventuallyLogged(t, buf, `"write_error"`, "i/o timeout", `"status":200`)
}

// A handler that takes longer than the configured write timeout but whose
// response is still written successfully must not be reported as a write error.
func TestServer_ServeHTTP_DelayedSuccessLogsNoWriteError(t *testing.T) {
	ts, buf := newAccessLogTestServer(t, 10*time.Millisecond, 0,
		func(w http.ResponseWriter, r *http.Request) error {
			time.Sleep(50 * time.Millisecond)
			fmt.Fprint(w, "hello")
			return nil
		})

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(ts.URL)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "hello", string(body))

	eventuallyLogged(t, buf, `"status":200`, `"size":5`)
	assert.NotContains(t, buf.String(), "write_error")
}

// The flush probe must not commit a response before the handler error has been
// turned into a response, otherwise the error status is lost (both on the wire
// and in the access log).
func TestServer_ServeHTTP_DelayedHandlerErrorWritesErrorStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler HandlerFunc
	}{
		{
			name: "error without writing",
			handler: func(w http.ResponseWriter, r *http.Request) error {
				time.Sleep(50 * time.Millisecond)
				return Error(http.StatusTeapot, errors.New("delayed failure"))
			},
		},
		{
			// 1xx responses are informational and pass straight through to the
			// client, which puts the recorder in streaming mode; flushing at that
			// point would commit a 200 before the error status can be written.
			name: "error after informational response",
			handler: func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusEarlyHints)
				time.Sleep(50 * time.Millisecond)
				return Error(http.StatusTeapot, errors.New("delayed failure"))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, buf := newAccessLogTestServer(t, 10*time.Millisecond, 0, tc.handler)

			client := &http.Client{Timeout: 2 * time.Second}
			resp, err := client.Get(ts.URL)
			require.NoError(t, err)
			resp.Body.Close()

			assert.Equal(t, http.StatusTeapot, resp.StatusCode)

			eventuallyLogged(t, buf, `"status":418`)
			assert.NotContains(t, buf.String(), "write_error")
		})
	}
}

func TestServer_ServeHTTP_IdleTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout caddy.Duration
		applied bool
	}{
		{name: "positive", timeout: caddy.Duration(time.Minute), applied: true},
		{name: "negative disables", timeout: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reader *IdleTimeoutReader
			var writer *IdleTimeoutWriter
			s := &Server{
				ReadIdleTimeout:  tc.timeout,
				WriteIdleTimeout: tc.timeout,
				logger:           zap.NewNop(),
				errorLogger:      zap.NewNop(),
				primaryHandlerChain: HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
					reader, writer = IdleTimeoutsFromContext(r.Context())
					return nil
				}),
			}
			ts := httptest.NewServer(http.HandlerFunc(s.ServeHTTP))
			t.Cleanup(ts.Close)

			resp, err := ts.Client().Post(ts.URL, "text/plain", strings.NewReader("x"))
			require.NoError(t, err)
			resp.Body.Close()

			assert.Equal(t, tc.applied, reader != nil)
			assert.Equal(t, tc.applied, writer != nil)
		})
	}
}

// TestServer_ServeHTTP_HandlerReadDeadline checks that a read deadline
// set by a handler through http.ResponseController still applies to a
// stalled request body, instead of being replaced by the idle reader.
func TestServer_ServeHTTP_HandlerReadDeadline(t *testing.T) {
	readErr := make(chan error, 1)
	s := &Server{
		ReadIdleTimeout: caddy.Duration(time.Minute),
		logger:          zap.NewNop(),
		errorLogger:     zap.NewNop(),
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				readErr <- err
				return nil
			}
			_, err := io.ReadAll(r.Body)
			readErr <- err
			return nil
		}),
	}
	ts := httptest.NewServer(http.HandlerFunc(s.ServeHTTP))
	t.Cleanup(ts.Close)

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	// announce a body, send one byte of it and stall
	_, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nx")
	require.NoError(t, err)

	select {
	case err := <-readErr:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("the handler's read deadline was replaced by the idle timeout")
	}
}

// An HTTP/1 request without a body should not retain a synthetic body read
// deadline after the handler clears it, even if the handler never reads Body.
func TestServer_ServeHTTP_NoBodyClearsReadDeadline(t *testing.T) {
	result := make(chan error, 1)
	const timeout = 100 * time.Millisecond
	s := &Server{
		ReadTimeout:     caddy.Duration(timeout),
		ReadIdleTimeout: caddy.Duration(timeout),
		logger:          zap.NewNop(),
		errorLogger:     zap.NewNop(),
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			if r.ContentLength != 0 {
				result <- fmt.Errorf("unexpected content length: %d", r.ContentLength)
				return nil
			}
			if err := http.NewResponseController(w).SetReadDeadline(time.Time{}); err != nil {
				result <- err
				return nil
			}
			select {
			case <-r.Context().Done():
				result <- r.Context().Err()
			case <-time.After(300 * time.Millisecond):
				result <- nil
				w.WriteHeader(http.StatusNoContent)
			}
			return nil
		}),
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(s.ServeHTTP))
	ts.Config.ReadTimeout = timeout
	ts.Start()
	t.Cleanup(ts.Close)

	resp, err := ts.Client().Get(ts.URL)
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.NoError(t, <-result, "the bodyless request context should survive its cleared deadline")
}

// TestServer_BuildHTTP3ServerEnablesWebTransport asserts that with
// WebTransport set the http3.Server advertises WebTransport in
// its SETTINGS and wires the prerequisites webtransport.Server.Upgrade
// relies on: DATAGRAM support, a non-nil ConnContext hook (used to stash
// the underlying *quic.Conn for Upgrade to retrieve), QUIC stream-reset
// partial delivery, and explicit stream-credit release.
func TestServer_BuildHTTP3ServerEnablesWebTransport(t *testing.T) {
	s := &Server{WebTransport: new(WebTransportConfig)}
	h3 := s.buildHTTP3Server(&tls.Config{})

	assert.NotNil(t, h3, "expected non-nil http3.Server")
	assert.True(t, h3.EnableDatagrams, "EnableDatagrams must be true for WebTransport DATAGRAMs")
	assert.NotEmpty(t, h3.AdditionalSettings, "AdditionalSettings must advertise WebTransport enablement")
	assert.NotNil(t, h3.ConnContext, "ConnContext must be set so webtransport.Server.Upgrade can retrieve the *quic.Conn")
	assert.NotNil(t, h3.QUICConfig, "QUICConfig must be set")
	assert.True(t, h3.QUICConfig.EnableStreamResetPartialDelivery, "EnableStreamResetPartialDelivery is required by webtransport-go")
	assert.True(t, h3.QUICConfig.RequireStreamCreditRelease, "RequireStreamCreditRelease is required by webtransport-go")
}

// TestServer_BuildHTTP3ServerWithoutWebTransport asserts that with
// WebTransport unset (the default) the http3.Server does NOT
// advertise WebTransport and does not enable the related QUIC/HTTP/3
// features. This is the load-bearing regression guard: non-WT HTTP/3
// deployments must pay zero cost for the WebTransport feature.
func TestServer_BuildHTTP3ServerWithoutWebTransport(t *testing.T) {
	s := &Server{}
	h3 := s.buildHTTP3Server(&tls.Config{})

	assert.NotNil(t, h3)
	assert.False(t, h3.EnableDatagrams, "EnableDatagrams must be false when WebTransport is disabled")
	assert.Empty(t, h3.AdditionalSettings, "AdditionalSettings must be empty when WebTransport is disabled")
	assert.Nil(t, h3.ConnContext, "ConnContext must be nil when WebTransport is disabled")
	assert.NotNil(t, h3.QUICConfig)
	assert.False(t, h3.QUICConfig.EnableStreamResetPartialDelivery, "EnableStreamResetPartialDelivery must be false when WebTransport is disabled")
	assert.False(t, h3.QUICConfig.RequireStreamCreditRelease, "RequireStreamCreditRelease must be false when WebTransport is disabled")
}

// TestServer_BuildHTTP3ServerAppliesHandlerAndTLS is a smoke test for the
// non-WebTransport fields of the constructed http3.Server, guarding against a
// refactor accidentally dropping them.
func TestServer_BuildHTTP3ServerAppliesHandlerAndTLS(t *testing.T) {
	s := &Server{MaxHeaderBytes: 4096}
	tlsCfg := &tls.Config{}
	h3 := s.buildHTTP3Server(tlsCfg)

	assert.Same(t, s, h3.Handler, "http3.Server.Handler should be the caddyhttp.Server itself")
	assert.Same(t, tlsCfg, h3.TLSConfig, "http3.Server.TLSConfig should be the config passed in")
	assert.Equal(t, 4096, h3.MaxHeaderBytes)
}

// TestServer_WebTransportServerNilUntilH3 asserts the accessor returns nil
// when HTTP/3 has not been configured.
func TestServer_WebTransportServerNilUntilH3(t *testing.T) {
	s := &Server{}
	assert.Nil(t, s.WebTransportServer(), "expected nil before HTTP/3 setup")
}

// stubQUICListenerWithoutWT implements http3.QUICListener and reports that
// WebTransport is not supported. Accept returns immediately with an error so
// that h3server.ServeListener exits promptly when the fallback path is taken.
type stubQUICListenerWithoutWT struct{}

func (stubQUICListenerWithoutWT) Accept(context.Context) (*quic.Conn, error) {
	return nil, errors.New("stub: no connections")
}

func (stubQUICListenerWithoutWT) Addr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9443}
}

func (stubQUICListenerWithoutWT) Close() error { return nil }

func (stubQUICListenerWithoutWT) SupportsWebTransport() bool { return false }

// TestServeH3AcceptLoopFallsBackWhenListenerLacksWebTransport verifies that
// when WebTransport is enabled but the QUIC listener was created without
// DATAGRAM support, serveH3AcceptLoop falls back to plain HTTP/3 with a
// warning instead of calling webtransport.Server.ServeQUICConn. wtServer is
// intentionally nil so the WebTransport branch cannot be silently taken; the
// logged warning proves the fallback path was used.
func TestServeH3AcceptLoopFallsBackWhenListenerLacksWebTransport(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	s := &Server{
		WebTransport: new(WebTransportConfig),
		logger:       zap.New(core),
		h3server:     &http3.Server{},
		// wtServer left nil: WebTransport path would nil-panic
	}
	// Must not panic: fallback uses a plain ServeListener, not wtServer.
	s.serveH3AcceptLoop(stubQUICListenerWithoutWT{})

	if logs.FilterMessageSnippet("WebTransport unavailable").Len() != 1 {
		t.Errorf("expected fallback warning to be logged, got logs: %v", logs.All())
	}
}

// TestHTTP3ServerForListenerOmitsWebTransportSettingsWhenListenerLacksSupport
// is the SETTINGS half of the fallback: the server used for that listener
// must not advertise WebTransport, even though the parent Server opted in.
func TestHTTP3ServerForListenerOmitsWebTransportSettingsWhenListenerLacksSupport(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	tlsCfg := &tls.Config{}
	s := &Server{
		WebTransport: new(WebTransportConfig),
		logger:       zap.New(core),
	}
	s.h3server = s.buildHTTP3Server(tlsCfg)
	assert.True(t, s.h3server.EnableDatagrams)
	assert.NotEmpty(t, s.h3server.AdditionalSettings)

	plain := s.http3ServerForListener(stubQUICListenerWithoutWT{})
	if plain == s.h3server {
		t.Fatal("fallback must not reuse the WebTransport-configured HTTP/3 server")
	}
	assert.False(t, plain.EnableDatagrams, "fallback must not enable DATAGRAMs")
	assert.Empty(t, plain.AdditionalSettings, "fallback must not advertise WebTransport SETTINGS")
	assert.Nil(t, plain.ConnContext)
	assert.False(t, plain.QUICConfig.EnableStreamResetPartialDelivery)
	assert.False(t, plain.QUICConfig.RequireStreamCreditRelease)
	if logs.FilterMessageSnippet("WebTransport unavailable").Len() != 1 {
		t.Errorf("expected fallback warning to be logged, got logs: %v", logs.All())
	}
}

func TestServerLogLevel(t *testing.T) {
	for _, tc := range []struct {
		name    string
		level   any
		status  int
		minimum zapcore.Level
		want    zapcore.Level
		skip    bool
		count   int
	}{
		{"default info", nil, 200, zapcore.DebugLevel, zapcore.InfoLevel, false, 1},
		{"default error", nil, 500, zapcore.DebugLevel, zapcore.ErrorLevel, false, 1},
		{"debug", "debug", 200, zapcore.DebugLevel, zapcore.DebugLevel, false, 1},
		{"warn", "WARN", 200, zapcore.DebugLevel, zapcore.WarnLevel, false, 1},
		{"error", "ERROR", 200, zapcore.DebugLevel, zapcore.ErrorLevel, false, 1},
		{"override error", "INFO", 500, zapcore.DebugLevel, zapcore.InfoLevel, false, 1},
		{"invalid", "invalid", 500, zapcore.DebugLevel, zapcore.ErrorLevel, false, 1},
		{"unsafe level", "FATAL", 200, zapcore.DebugLevel, zapcore.InfoLevel, false, 1},
		{"wrong type", 2, 200, zapcore.DebugLevel, zapcore.InfoLevel, false, 1},
		{"filtered", "INFO", 200, zapcore.WarnLevel, zapcore.InfoLevel, false, 0},
		{"promoted", "WARN", 200, zapcore.WarnLevel, zapcore.WarnLevel, false, 1},
		{"skipped", "ERROR", 200, zapcore.DebugLevel, zapcore.ErrorLevel, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(tc.minimum)
			ctx := context.WithValue(context.Background(), ExtraLogFieldsCtxKey, new(ExtraLogFields))
			ctx = context.WithValue(ctx, VarsCtxKey, map[string]any{LogLevelVar: tc.level, LogSkipVar: tc.skip})
			req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
			rec := NewResponseRecorder(httptest.NewRecorder(), nil, nil)
			rec.WriteHeader(tc.status)
			duration := time.Millisecond
			(&Server{}).logRequest(zap.New(core), req, rec, &duration, nil, NewTestReplacer(req), nil, false)
			require.Equal(t, tc.count, logs.Len())
			if tc.count > 0 {
				assert.Equal(t, tc.want, logs.All()[0].Level)
			}
		})
	}
}

// TestServer_ClosedRequestBodyDoesNotDesyncHTTP1 verifies that an early
// response after a handler closes its request body cannot leave the unread
// body bytes to be parsed as the next request. This models a reverse proxy
// transport which receives an early upstream response and then closes the
// downstream request body.
func TestServer_ClosedRequestBodyDoesNotDesyncHTTP1(t *testing.T) {
	const firstChunkSize = 1024

	for _, tc := range []struct {
		name    string
		chunked bool
		bodyLen int
	}{
		{name: "fixed length above drain limit", bodyLen: 1 << 20},
		{name: "chunked above drain limit", chunked: true, bodyLen: 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secondRequest := make(chan struct{}, 1)
			server := &Server{
				ReadIdleTimeout: caddy.Duration(time.Minute),
				logger:          zap.NewNop(),
				errorLogger:     zap.NewNop(),
				primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
					switch r.URL.Path {
					case "/early":
						buf := make([]byte, firstChunkSize)
						if _, err := io.ReadFull(r.Body, buf); err != nil {
							return fmt.Errorf("read first request chunk: %w", err)
						}
						if err := r.Body.Close(); err != nil {
							return fmt.Errorf("close first request body: %w", err)
						}
						w.Header().Set("Content-Length", "0")
						w.WriteHeader(http.StatusLocked)
					case "/second":
						secondRequest <- struct{}{}
						w.Header().Set("Content-Length", "0")
						w.WriteHeader(http.StatusNoContent)
					default:
						return Error(http.StatusNotFound, nil)
					}
					return nil
				}),
			}
			ts := httptest.NewServer(http.HandlerFunc(server.ServeHTTP))
			t.Cleanup(ts.Close)

			conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

			reader := bufio.NewReader(conn)
			if tc.chunked {
				_, err = fmt.Fprintf(conn, "PUT /early HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", ts.Listener.Addr(), firstChunkSize, bytes.Repeat([]byte{'a'}, firstChunkSize))
			} else {
				_, err = fmt.Fprintf(conn, "PUT /early HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", ts.Listener.Addr(), tc.bodyLen, bytes.Repeat([]byte{'a'}, firstChunkSize))
			}
			require.NoError(t, err)

			writerDone := make(chan struct{})
			if tc.chunked {
				go func() {
					defer close(writerDone)
					for sent := firstChunkSize; sent < tc.bodyLen; {
						n := min(8<<10, tc.bodyLen-sent)
						if _, err := fmt.Fprintf(conn, "%x\r\n%s\r\n", n, bytes.Repeat([]byte{'b'}, n)); err != nil {
							return
						}
						sent += n
						time.Sleep(time.Millisecond)
					}
					_, _ = io.WriteString(conn, "0\r\n\r\n")
				}()
			}

			first, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPut})
			require.NoError(t, err)
			require.Equal(t, http.StatusLocked, first.StatusCode)
			require.NoError(t, first.Body.Close())

			if tc.chunked {
				<-writerDone
			} else {
				_, _ = conn.Write(bytes.Repeat([]byte{'b'}, tc.bodyLen-firstChunkSize))
			}
			_, _ = fmt.Fprintf(conn, "GET /second HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", ts.Listener.Addr())

			second, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
					return // The server safely closed the connection after the early response.
				}
				var netErr net.Error
				if errors.As(err, &netErr) && !netErr.Timeout() {
					return // The peer reset the connection after the early response.
				}
				t.Fatalf("read second response: %v", err)
			}
			defer second.Body.Close()
			if second.StatusCode != http.StatusNoContent {
				t.Fatalf("second response status = %d, want %d or a closed connection", second.StatusCode, http.StatusNoContent)
			}
			select {
			case <-secondRequest:
			case <-time.After(time.Second):
				t.Fatal("second request response was not produced by the handler")
			}
		})
	}
}

func TestServer_FullyReadRequestBodyPreservesHTTP1Connection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		chunked bool
	}{
		{name: "fixed length"},
		{name: "chunked", chunked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remoteAddrs := make(chan string, 2)
			server := &Server{
				ReadIdleTimeout: caddy.Duration(time.Minute),
				logger:          zap.NewNop(),
				errorLogger:     zap.NewNop(),
				primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
					remoteAddrs <- r.RemoteAddr
					if r.URL.Path == "/first" {
						if _, err := io.Copy(io.Discard, r.Body); err != nil {
							return err
						}
					}
					w.Header().Set("Content-Length", "0")
					w.WriteHeader(http.StatusNoContent)
					return nil
				}),
			}
			ts := httptest.NewServer(http.HandlerFunc(server.ServeHTTP))
			t.Cleanup(ts.Close)

			conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

			if tc.chunked {
				_, err = fmt.Fprintf(conn, "POST /first HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n", ts.Listener.Addr())
			} else {
				_, err = fmt.Fprintf(conn, "POST /first HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\nbody", ts.Listener.Addr())
			}
			require.NoError(t, err)
			reader := bufio.NewReader(conn)
			first, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			require.NoError(t, err)
			require.Equal(t, http.StatusNoContent, first.StatusCode)
			require.NoError(t, first.Body.Close())

			_, err = fmt.Fprintf(conn, "GET /second HTTP/1.1\r\nHost: %s\r\n\r\n", ts.Listener.Addr())
			require.NoError(t, err)
			second, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			require.NoError(t, err)
			require.Equal(t, http.StatusNoContent, second.StatusCode)
			require.NoError(t, second.Body.Close())

			assert.Equal(t, <-remoteAddrs, <-remoteAddrs)
		})
	}
}

func TestServer_DetermineTrustedProxy_BracketedIPv6(t *testing.T) {
	localPrivatePrefix, _ := netip.ParsePrefix("10.0.0.0/8")
	localPrivateIPv6Prefix, _ := netip.ParsePrefix("fd00::/8")

	for _, tc := range []struct {
		xff        string
		strict     int
		expectedIP string
	}{
		// a proxy that retains the port appends the client after ", "
		{xff: "1.1.1.1, [2001:db8::1]:5678", strict: 1, expectedIP: "2001:db8::1"},
		{xff: "1.1.1.1, [2001:db8::1]:5678, 10.0.0.2", strict: 1, expectedIP: "2001:db8::1"},
		{xff: "1.1.1.1, [2001:db8::1]", strict: 1, expectedIP: "2001:db8::1"},
		{xff: " [2001:db8::1]:5678, 1.1.1.1", strict: 0, expectedIP: "2001:db8::1"},
		{xff: "[2001:db8::1], 1.1.1.1", strict: 0, expectedIP: "2001:db8::1"},
		{xff: "1.1.1.1, [fe80::1%eth0]:5678", strict: 1, expectedIP: "fe80::1"},
		// trusted proxies are skipped
		{xff: "1.1.1.1, [2001:db8::1]:5678, [fd00::1]:443, [fd00::2]", strict: 1, expectedIP: "2001:db8::1"},
		// invalid entries are too
		{xff: "[2001:db8::1]:5678, [], :, [", strict: 1, expectedIP: "2001:db8::1"},
		{xff: "1.1.1.1, 2.2.2.2 :5678", strict: 1, expectedIP: "2.2.2.2"},
	} {
		server := &Server{
			trustedProxies: &StaticIPRange{
				ranges: []netip.Prefix{localPrivatePrefix, localPrivateIPv6Prefix},
			},
			ClientIPHeaders:      []string{"X-Forwarded-For"},
			TrustedProxiesStrict: tc.strict,
		}

		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.0.0.1:12345"
		req.Header.Set("X-Forwarded-For", tc.xff)

		trusted, clientIP := determineTrustedProxy(req, server)

		assert.True(t, trusted)
		assert.Equal(t, tc.expectedIP, clientIP, "X-Forwarded-For: %q, strict: %d", tc.xff, tc.strict)
	}
}
