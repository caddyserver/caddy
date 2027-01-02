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

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"

	"github.com/caddyserver/caddy/v2/caddytest"
)

const wtProxyListen = "https://127.0.0.1:9443/"

// TestWebTransport_EchoHandlerBidi spins up Caddy with an HTTP/3 listener
// that terminates a WebTransport session via the http.handlers.webtransport
// echo handler, then dials it with a real webtransport.Transport and asserts
// an end-to-end bidirectional-stream round-trip. This exercises the
// serveH3AcceptLoop path (webtransport.Server.ServeQUICConn instead of
// http3.Server.ServeListener) and the UnwrapResponseWriterAs helper.
func TestWebTransport_EchoHandlerBidi(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	newWTTester(t).InitServer(wtJSON(`"srv0": `+wtH3Server(":9443", `{"handler": "webtransport"}`)), "json")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", rsp.StatusCode)
	}
	echoBidi(t, ctx, sess, "hello webtransport")
}

// TestWebTransport_ReverseProxyEndToEnd spins up a single Caddy instance
// running two HTTP/3 servers: one on :9443 acting as the WebTransport
// reverse proxy, and one on :9444 acting as the terminating echo
// upstream. A real webtransport.Transport dials the proxy; the pump should
// bridge to the upstream so bytes written on a bidi stream are echoed.
func TestWebTransport_ReverseProxyEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	newWTTester(t).InitServer(wtJSON(
		`"proxy": `+wtH3Server(":9443", wtReverseProxyHandler(`"upstreams": [{"dial": "127.0.0.1:9444"}]`))+
			`, "upstream": `+wtH3Server(":9444", `{"handler": "webtransport"}`),
	), "json")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", rsp.StatusCode)
	}
	echoBidi(t, ctx, sess, "reverse-proxied via the pump")
}

// TestWebTransport_ReverseProxyForwardsHeaders proves that the WebTransport
// proxy path applies the same request-preparation pipeline as the normal
// reverse_proxy path: `headers.request.set` lands on the upstream CONNECT,
// X-Forwarded-For is added, and a Via header is appended. The upstream here
// is a standalone webtransport.Server (not another Caddy) so we can observe
// the raw headers of the Extended CONNECT that Caddy forwarded.
func TestWebTransport_ReverseProxyForwardsHeaders(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	gotHeaders := make(chan http.Header, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		select {
		case gotHeaders <- r.Header.Clone():
		default:
		}
		_ = sess.CloseWithError(0, "")
	})
	t.Cleanup(stopUpstream)

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"headers": {"request": {"set": {"X-Caddy-Test": ["caddy-wt-hdr"]}}},
		"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")

	select {
	case hdr := <-gotHeaders:
		if got := hdr.Get("X-Caddy-Test"); got != "caddy-wt-hdr" {
			t.Errorf("upstream did not receive `headers.request.set` value; got X-Caddy-Test=%q", got)
		}
		if got := hdr.Get("X-Forwarded-For"); !strings.Contains(got, "127.0.0.1") {
			t.Errorf("upstream did not receive X-Forwarded-For=127.0.0.1; got %q", got)
		}
		if got := hdr.Get("Via"); got == "" {
			t.Errorf("upstream did not receive Via header")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe forwarded CONNECT headers in time")
	}
}

// TestWebTransport_ReverseProxyForwardsPreparedHost proves header_up Host
// is the CONNECT :authority the upstream sees. Transport.Dial would otherwise
// overwrite Host from the dial URL.
func TestWebTransport_ReverseProxyForwardsPreparedHost(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	gotHost := make(chan string, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		select {
		case gotHost <- r.Host:
		default:
		}
		_ = sess.CloseWithError(0, "")
	})
	t.Cleanup(stopUpstream)

	wantHost := fmt.Sprintf("127.0.0.1:%d", upstreamAddr.Port)
	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"headers": {"request": {"set": {"Host": [%q]}}},
		"upstreams": [{"dial": "127.0.0.1:%d"}]`, wantHost, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")

	select {
	case got := <-gotHost:
		if got != wantHost {
			t.Errorf("upstream Host = %q, want %q", got, wantHost)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe Host in time")
	}
}

// TestWebTransport_ReverseProxyHeaderUpAvailableProtocols proves protocol
// negotiation reads the prepared request, so header_up can inject
// WT-Available-Protocols even when the client omitted the offer.
func TestWebTransport_ReverseProxyHeaderUpAvailableProtocols(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	gotHdr := make(chan http.Header, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		select {
		case gotHdr <- r.Header.Clone():
		default:
		}
		_ = sess.CloseWithError(0, "")
	}, "moqt-19")
	t.Cleanup(stopUpstream)

	// Client offers moqt-19 (so it will accept that selection). header_up
	// replaces the prepared offer with moqt-19 plus a marker token. Parsing
	// origReq would hide the marker from the upstream.
	offer := `"moqt-19", "x-caddy-test"`
	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"headers": {"request": {"set": {"WT-Available-Protocols": [%q]}}},
		"upstreams": [{"dial": "127.0.0.1:%d"}]`, offer, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, []string{"moqt-19"})
	defer sess.CloseWithError(0, "")
	if rsp != nil {
		defer rsp.Body.Close()
	}
	if got := sess.SessionState().ApplicationProtocol; got != "moqt-19" {
		t.Errorf("client ApplicationProtocol = %q, want moqt-19", got)
	}
	select {
	case hdr := <-gotHdr:
		if got := hdr.Get("WT-Available-Protocols"); !strings.Contains(got, "x-caddy-test") {
			t.Errorf("upstream WT-Available-Protocols = %q, want header_up marker x-caddy-test", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe CONNECT headers in time")
	}
}

// TestWebTransport_ReverseProxyHeaderDown copies non-hop upstream response
// headers onto the client 200 and applies header_down.
func TestWebTransport_ReverseProxyHeaderDown(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	upstreamAddr, stopUpstream := startStandaloneWebTransportBeforeUpgrade(t,
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Upstream", "from-backend")
		},
		func(sess *webtransport.Session, _ *http.Request) {
			_ = sess.CloseWithError(0, "")
		},
	)
	t.Cleanup(stopUpstream)

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"headers": {"response": {"set": {"X-Down": ["from-caddy"]}}},
		"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")
	if rsp != nil {
		defer rsp.Body.Close()
	}
	if got := rsp.Header.Get("X-Upstream"); got != "from-backend" {
		t.Errorf("X-Upstream = %q, want from-backend", got)
	}
	if got := rsp.Header.Get("X-Down"); got != "from-caddy" {
		t.Errorf("X-Down = %q, want from-caddy", got)
	}
}

// TestWebTransport_ReverseProxyAccessLogStatus records a hijacked 200 on
// the response recorder so access logs do not report status 0.
func TestWebTransport_ReverseProxyAccessLogStatus(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	logFile := t.TempDir() + "/access.log"
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, _ *http.Request) {
		_ = sess.CloseWithError(0, "")
	})
	t.Cleanup(stopUpstream)

	cfg := fmt.Sprintf(`{
  "admin": {"listen": "localhost:2999"},
  "logging": {
    "logs": {
      "default": {
        "exclude": ["http.log.access"]
      },
      "wtaccess": {
        "writer": {"output": "file", "filename": %q},
        "encoder": {"format": "json"},
        "include": ["http.log.access"]
      }
    }
  },
  "apps": {
    "http": {
      "http_port": 9080,
      "https_port": 9443,
      "grace_period": 1,
      "servers": {
        "proxy": {
          "listen": [":9443"],
          "protocols": ["h3"],
          "webtransport": {},
          "logs": {"default_logger_name": "wtaccess"},
          "routes": [{"handle": [%s]}],
          "tls_connection_policies": [{
            "certificate_selection": {"any_tag": ["cert0"]},
            "default_sni": "a.caddy.localhost"
          }]
        }
      }
    },
    "tls": {
      "certificates": {
        "load_files": [{
          "certificate": "/a.caddy.localhost.crt",
          "key": "/a.caddy.localhost.key",
          "tags": ["cert0"]
        }]
      }
    },
    "pki": {"certificate_authorities": {"local": {"install_trust": false}}}
  }
}`, logFile, wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port)))

	newWTTester(t).InitServer(cfg, "json")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, nil)
	if rsp != nil {
		_ = rsp.Body.Close()
	}
	_ = sess.CloseWithError(0, "")

	deadline := time.Now().Add(3 * time.Second)
	for {
		b, err := os.ReadFile(logFile)
		if err == nil && strings.Contains(string(b), `"status":200`) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("access log did not record status 200; file=%q err=%v", b, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestWebTransport_ReverseProxyUpgradeUsesDownstreamRequest proves that
// the client-facing Upgrade uses origReq, not the upstream-directed clone.
// header_up rewrites Host to the upstream address while the client sends
// Origin matching the downstream Host; CheckOrigin would fail if Upgrade
// saw the rewritten Host.
func TestWebTransport_ReverseProxyUpgradeUsesDownstreamRequest(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	upgraded := make(chan struct{}, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, _ *http.Request) {
		select {
		case upgraded <- struct{}{}:
		default:
		}
		_ = sess.CloseWithError(0, "")
	})
	t.Cleanup(stopUpstream)

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"headers": {"request": {"set": {"Host": ["127.0.0.1:%d"]}}},
		"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, http.Header{"Origin": []string{"https://127.0.0.1:9443"}}, nil)
	defer sess.CloseWithError(0, "")

	select {
	case <-upgraded:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe a WebTransport session in time")
	}
}

// TestWebTransport_ReverseProxyNegotiatesApplicationProtocol proves the
// proxy relays WT-Available-Protocols to the upstream and copies the
// upstream's WT-Protocol choice back to the client (draft-ietf-webtrans-http3
// §3.3). Without this, a MOQ client such as MediaMTX closes with WT_ALPN_ERROR.
func TestWebTransport_ReverseProxyNegotiatesApplicationProtocol(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	gotHeaders := make(chan http.Header, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		select {
		case gotHeaders <- r.Header.Clone():
		default:
		}
		_ = sess.CloseWithError(0, "")
	}, "moqt-19")
	t.Cleanup(stopUpstream)

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, []string{"moqt-19"})
	defer sess.CloseWithError(0, "")
	if rsp != nil {
		defer rsp.Body.Close()
	}

	if got := sess.SessionState().ApplicationProtocol; got != "moqt-19" {
		t.Errorf("client ApplicationProtocol = %q, want moqt-19", got)
	}
	if got := rsp.Header.Get("WT-Protocol"); got == "" {
		t.Error("client response missing WT-Protocol")
	}

	select {
	case hdr := <-gotHeaders:
		if got := hdr.Get("WT-Available-Protocols"); !strings.Contains(got, "moqt-19") {
			t.Errorf("upstream WT-Available-Protocols = %q, want to contain moqt-19", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe a WebTransport session in time")
	}
}

// TestWebTransport_RetryPreservesApplicationProtocol fails the first
// upstream dial and retries. Round-robin picks index 1 first. That dial
// fails, and the second upstream must still see WT-Available-Protocols.
// Deleting the offer on the request header removes it for every later
// attempt, because the proxy loop reuses the request and does not
// recopy headers when no header ops are configured.
func TestWebTransport_RetryPreservesApplicationProtocol(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	badPort, stopBad := startClosingQUICServer(t)
	t.Cleanup(stopBad)

	gotHeaders := make(chan http.Header, 1)
	goodAddr, stopGood := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		select {
		case gotHeaders <- r.Header.Clone():
		default:
		}
		_ = sess.CloseWithError(0, "")
	}, "moqt-19")
	t.Cleanup(stopGood)

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"load_balancing": {
			"selection_policy": {"policy": "round_robin"},
			"retries": 1
		},
		"upstreams": [
			{"dial": "127.0.0.1:%d"},
			{"dial": "127.0.0.1:%d"}
		]`, goodAddr.Port, badPort)))

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, nil, []string{"moqt-19"})
	defer sess.CloseWithError(0, "")
	if rsp != nil {
		defer rsp.Body.Close()
	}

	if got := sess.SessionState().ApplicationProtocol; got != "moqt-19" {
		t.Errorf("client ApplicationProtocol = %q, want moqt-19", got)
	}

	select {
	case hdr := <-gotHeaders:
		if got := hdr.Get("WT-Available-Protocols"); !strings.Contains(got, "moqt-19") {
			t.Errorf("second upstream WT-Available-Protocols = %q, want to contain moqt-19", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second upstream did not observe a WebTransport session")
	}
}

// TestWebTransport_ReverseProxyMOQLike is the MediaMTX scenario from #7669:
// the client offers moqt-19 AND header_up rewrites Host. Both of elee's
// bugs fire together — Upgrade must use origReq (CheckOrigin against the
// rewritten Host would 400) and WT-Available-Protocols must be relayed so
// the upstream selects moqt-19 instead of closing with WT_ALPN_ERROR.
func TestWebTransport_ReverseProxyMOQLike(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	gotHeaders := make(chan http.Header, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		select {
		case gotHeaders <- r.Header.Clone():
		default:
		}
		str, err := sess.AcceptStream(sess.Context())
		if err != nil {
			return
		}
		_, _ = io.Copy(str, str)
		_ = str.Close()
	}, "moqt-19")
	t.Cleanup(stopUpstream)

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`
		"headers": {"request": {"set": {"Host": ["127.0.0.1:%d"]}}},
		"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port, upstreamAddr.Port)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess := dialWT(t, ctx, http.Header{"Origin": []string{"https://127.0.0.1:9443"}}, []string{"moqt-19"})
	defer sess.CloseWithError(0, "")
	if rsp != nil {
		defer rsp.Body.Close()
	}

	if got := sess.SessionState().ApplicationProtocol; got != "moqt-19" {
		t.Errorf("client ApplicationProtocol = %q, want moqt-19", got)
	}
	echoBidi(t, ctx, sess, "moq-like through the proxy")

	select {
	case hdr := <-gotHeaders:
		if got := hdr.Get("WT-Available-Protocols"); !strings.Contains(got, "moqt-19") {
			t.Errorf("upstream WT-Available-Protocols = %q, want to contain moqt-19", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe a WebTransport session in time")
	}
}

// TestWebTransport_ReverseProxyExpandsSNIPlaceholder proves that a
// placeholder in the transport's tls_server_name (here driven off a request
// header) is expanded per session before the WebTransport upstream dial, so
// the upstream observes the resolved SNI rather than the literal "{...}"
// string. The normal HTTP/3 path handles this via a custom h3Transport.Dial
// hook (#7737); the WebTransport path dials through its own Transport and so
// must expand the placeholder itself.
func TestWebTransport_ReverseProxyExpandsSNIPlaceholder(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	gotSNI := make(chan string, 1)
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		sni := ""
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		select {
		case gotSNI <- sni:
		default:
		}
		_ = sess.CloseWithError(0, "")
	})
	t.Cleanup(stopUpstream)

	startWTProxy(t, wtReverseProxyHandler(
		fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port),
		`"insecure_skip_verify": true, "server_name": "{http.request.header.X-SNI}"`,
	))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, http.Header{"X-Sni": []string{"sni.example.com"}}, nil)
	defer sess.CloseWithError(0, "")

	select {
	case got := <-gotSNI:
		if got != "sni.example.com" {
			t.Errorf("upstream observed SNI %q; want the expanded placeholder value \"sni.example.com\"", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not observe a WebTransport session in time")
	}
}

// TestWebTransport_UpstreamDialFailureSurfaces5xx proves the WT path dials
// the upstream BEFORE upgrading the client, so an unreachable upstream
// returns a proper 5xx on the client's Dial call (webtransport-go surfaces
// it via RequirementsNotMetError or similar with the response attached) —
// not a successful Dial followed by an opaque session close.
func TestWebTransport_UpstreamDialFailureSurfaces5xx(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := l.LocalAddr().(*net.UDPAddr).Port
	_ = l.Close()

	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, deadPort)))

	outer, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var (
		rsp     *http.Response
		dialErr error
		sess    *webtransport.Session
	)
	deadline := time.Now().Add(3 * time.Second)
	for {
		ctx, c := context.WithTimeout(outer, 2*time.Second)
		rsp, sess, dialErr = newWTDialer(nil).Dial(ctx, wtProxyListen, nil)
		c()
		if dialErr != nil {
			break
		}
		// Happy path dial isn't allowed here — the upstream is dead.
		sess.CloseWithError(0, "")
		if time.Now().After(deadline) {
			t.Fatal("expected Dial to fail against unreachable upstream, got success")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The exact error type varies with webtransport-go versions, but the
	// response (if attached) should carry a 5xx status — proving the
	// proxy returned an error status instead of upgrading + closing.
	t.Logf("observed dial error: %v", dialErr)
	if rsp != nil && rsp.StatusCode < 500 {
		t.Errorf("expected 5xx status from proxy on upstream failure; got %d", rsp.StatusCode)
	}
}

// TestWebTransport_InFlightRequestsTracked proves the WT proxy path
// increments upstream.Host.NumRequests for the session's lifetime and
// decrements after it ends, so MaxRequests gating, LeastConn/FirstAvailable
// LB, and the admin /reverse_proxy/upstreams endpoint reflect WT load.
func TestWebTransport_InFlightRequestsTracked(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	// Upstream blocks on a release channel until the test finishes probing
	// the admin API; this keeps the session alive long enough to observe
	// num_requests > 0.
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		<-release
		_ = sess.CloseWithError(0, "")
	})
	t.Cleanup(stopUpstream)

	upstreamDial := fmt.Sprintf("127.0.0.1:%d", upstreamAddr.Port)
	startWTProxy(t, wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "%s"}]`, upstreamDial)))

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, nil, nil)

	if !waitForUpstreamRequests(t, upstreamDial, 1, 2*time.Second) {
		t.Fatal("upstream num_requests never reached >= 1 while session was active")
	}

	_ = sess.CloseWithError(0, "")
	close(release)

	if !waitForUpstreamRequests(t, upstreamDial, 0, 2*time.Second) {
		t.Fatal("upstream num_requests did not drop to 0 after session closed")
	}
}

// TestWebTransport_EternalGraceKeepsActiveSession holds an in-flight
// WebTransport session and reloads Caddy to a config with no HTTP servers.
// The default grace period is eternal, so the reload returns and the
// session stays up until the client ends it.
func TestWebTransport_EternalGraceKeepsActiveSession(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		<-sess.Context().Done()
	})
	t.Cleanup(stopUpstream)

	tester := newWTTester(t)
	tester.InitServer(wtJSONEternalGrace(`"proxy": `+wtH3Server(":9443",
		wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port)))), "json")

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, nil, nil)

	reloaded := make(chan struct{})
	go func() {
		tester.InitServer(`{"admin": {"listen": "localhost:2999"}}`, "json")
		close(reloaded)
	}()
	select {
	case <-reloaded:
	case <-time.After(3 * time.Second):
		t.Fatal("reload did not return while the WebTransport session was still open")
	}
	select {
	case <-sess.Context().Done():
		t.Fatal("eternal grace closed the active WebTransport session")
	case <-time.After(300 * time.Millisecond):
	}

	_ = sess.CloseWithError(0, "")
	waitForUDPPortFree(t, 9443)
}

// TestWebTransport_GracePeriodClosesSession holds a session across a reload
// with a finite grace period. The session stays open during the window and
// is closed once the deadline passes.
func TestWebTransport_GracePeriodClosesSession(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	upstreamAddr, stopUpstream := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		<-sess.Context().Done()
	})
	t.Cleanup(stopUpstream)

	grace := time.Second
	tester := newWTTester(t)
	tester.InitServer(wtJSONWithHTTPPrefix(
		`"proxy": `+wtH3Server(":9443",
			wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, upstreamAddr.Port))),
		fmt.Sprintf(`"grace_period": %d,`, grace.Nanoseconds()),
	), "json")

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")

	reloadStart := time.Now()
	go tester.InitServer(`{"admin": {"listen": "localhost:2999"}}`, "json")

	select {
	case <-sess.Context().Done():
		t.Fatal("WebTransport session closed before the grace period")
	case <-time.After(200 * time.Millisecond):
	}

	select {
	case <-sess.Context().Done():
		if time.Since(reloadStart) < grace-300*time.Millisecond {
			t.Fatalf("session closed after %s, before grace period %s", time.Since(reloadStart), grace)
		}
	case <-time.After(grace + time.Second):
		t.Fatal("WebTransport session was not closed when the grace period ended")
	}
	waitForUDPPortFree(t, 9443)
}

// TestWebTransport_ShutdownDrainsPlainHTTP3 holds a WebTransport session and
// a plain HTTP/3 request open, then reloads. The HTTP/3 request finishes
// during the grace period while the session is still open. The session is
// closed when the grace period ends.
func TestWebTransport_ShutdownDrainsPlainHTTP3(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "slow-ok")
	}))
	t.Cleanup(upstream.Close)

	wtUpstream, stopWT := startStandaloneWebTransport(t, func(sess *webtransport.Session, r *http.Request) {
		<-sess.Context().Done()
	})
	t.Cleanup(stopWT)

	routes := fmt.Sprintf(`{
		"match": [{"path": ["/slow"]}],
		"handle": [{
			"handler": "reverse_proxy",
			"upstreams": [{"dial": "%s"}]
		}]
	}, {
		"handle": [%s]
	}`, upstream.Listener.Addr().String(),
		wtReverseProxyHandler(fmt.Sprintf(`"upstreams": [{"dial": "127.0.0.1:%d"}]`, wtUpstream.Port)))

	grace := 2 * time.Second
	tester := newWTTester(t)
	tester.InitServer(wtJSONWithHTTPPrefix(
		`"proxy": `+wtH3ServerRoutes(":9443", routes),
		fmt.Sprintf(`"grace_period": %d,`, grace.Nanoseconds()),
	), "json")

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, sess := dialWT(t, ctx, nil, nil)
	defer sess.CloseWithError(0, "")

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // local CA
			ServerName:         "a.caddy.localhost",
			NextProtos:         []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	t.Cleanup(func() { _ = tr.Close() })

	type h3Result struct {
		body string
		err  error
	}
	got := make(chan h3Result, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:9443/slow", nil)
		if err != nil {
			got <- h3Result{err: err}
			return
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			got <- h3Result{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			got <- h3Result{err: err}
			return
		}
		if resp.StatusCode != http.StatusOK {
			got <- h3Result{err: fmt.Errorf("status %d", resp.StatusCode)}
			return
		}
		got <- h3Result{body: string(b)}
	}()

	select {
	case <-started:
	case res := <-got:
		t.Fatalf("plain HTTP/3 request failed before the handler started: %v", res.err)
	case <-time.After(3 * time.Second):
		t.Fatal("plain HTTP/3 request did not reach the upstream")
	}

	reloadStart := time.Now()
	reloadDone := make(chan struct{})
	go func() {
		tester.InitServer(`{"admin": {"listen": "localhost:2999"}}`, "json")
		close(reloadDone)
	}()

	select {
	case <-sess.Context().Done():
		t.Fatal("WebTransport session closed before the plain HTTP/3 request finished")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)

	select {
	case res := <-got:
		if res.err != nil {
			t.Fatalf("plain HTTP/3 request aborted during grace: %v", res.err)
		}
		if res.body != "slow-ok" {
			t.Fatalf("plain HTTP/3 body = %q", res.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("plain HTTP/3 request did not finish during grace")
	}
	select {
	case <-sess.Context().Done():
		t.Fatal("WebTransport session closed while the grace period was still running")
	default:
	}

	select {
	case <-sess.Context().Done():
		if time.Since(reloadStart) < grace-300*time.Millisecond {
			t.Fatalf("session closed after %s, before grace period %s", time.Since(reloadStart), grace)
		}
	case <-time.After(grace + time.Second):
		t.Fatal("WebTransport session was not closed when the grace period ended")
	}

	_ = tr.Close()
	select {
	case <-reloadDone:
	case <-time.After(time.Second):
		t.Fatal("reload did not finish after HTTP/3 drained")
	}
	waitForUDPPortFree(t, 9443)
}

// TestWebTransport_IdleHTTP3DoesNotPinConfig completes one HTTP/3 request
// and leaves the QUIC connection open. Eternal grace must drop that idle
// connection on reload instead of retaining the old listener.
func TestWebTransport_IdleHTTP3DoesNotPinConfig(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	tester := newWTTester(t)
	tester.InitServer(wtJSONEternalGrace(`"proxy": `+wtH3Server(":9443",
		`{"handler":"static_response","body":"ok"}`)), "json")

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // local CA
			ServerName:         "a.caddy.localhost",
			NextProtos:         []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	t.Cleanup(func() { _ = tr.Close() })

	resp, err := tr.RoundTrip(mustNewRequest(t, "https://127.0.0.1:9443/"))
	if err != nil {
		t.Fatalf("http/3 request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	go tester.InitServer(`{"admin": {"listen": "localhost:2999"}}`, "json")

	// The client transport is still open. An idle keepalive must not hold
	// the packet conn for the whole QUIC idle timeout.
	waitForUDPPortFree(t, 9443)
}

// TestWebTransport_FallbackRequestSurvivesReload enables WebTransport on a
// reused QUIC listener that was created without datagrams. The plain HTTP/3
// fallback has to drain an in-flight request across reload.
func TestWebTransport_FallbackRequestSurvivesReload(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}

	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "fallback-ok")
	}))
	t.Cleanup(upstream.Close)

	grace := 3 * time.Second
	graceJSON := fmt.Sprintf(`"grace_period": %d,`, grace.Nanoseconds())
	tester := newWTTester(t)
	tester.InitServer(wtJSONWithHTTPPrefix(
		`"proxy": `+h3ServerNoWebTransport(":9443", `{"handler":"static_response","body":"plain"}`),
		graceJSON,
	), "json")

	routes := fmt.Sprintf(`{
		"match": [{"path": ["/slow"]}],
		"handle": [{
			"handler": "reverse_proxy",
			"upstreams": [{"dial": "%s"}]
		}]
	}`, upstream.Listener.Addr().String())
	tester.InitServer(wtJSONWithHTTPPrefix(
		`"proxy": `+wtH3ServerRoutes(":9443", routes),
		graceJSON,
	), "json")

	if serverAdvertisesDatagrams(t) {
		t.Fatal("reused listener advertises datagrams; fallback path was not taken")
	}

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // local CA
			ServerName:         "a.caddy.localhost",
			NextProtos:         []string{http3.NextProtoH3},
		},
	}
	t.Cleanup(func() { _ = tr.Close() })

	type h3Result struct {
		body string
		err  error
	}
	got := make(chan h3Result, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:9443/slow", nil)
		if err != nil {
			got <- h3Result{err: err}
			return
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			got <- h3Result{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			got <- h3Result{err: err}
			return
		}
		if resp.StatusCode != http.StatusOK {
			got <- h3Result{err: fmt.Errorf("status %d", resp.StatusCode)}
			return
		}
		got <- h3Result{body: string(b)}
	}()

	select {
	case <-started:
	case res := <-got:
		t.Fatalf("fallback request failed before the handler started: %v", res.err)
	case <-time.After(3 * time.Second):
		t.Fatal("fallback request did not reach the upstream")
	}

	go tester.InitServer(`{"admin": {"listen": "localhost:2999"}}`, "json")

	select {
	case res := <-got:
		t.Fatalf("fallback request aborted before release: %v", res.err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)

	select {
	case res := <-got:
		if res.err != nil {
			t.Fatalf("fallback request aborted during grace: %v", res.err)
		}
		if res.body != "fallback-ok" {
			t.Fatalf("fallback body = %q", res.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fallback request did not finish during grace")
	}
	waitForUDPPortFree(t, 9443)
}

func wtH3ServerRoutes(listen, routesJSON string) string {
	return fmt.Sprintf(`{
  "listen": [%q],
  "protocols": ["h3"],
  "webtransport": {},
  "routes": [%s],
  "tls_connection_policies": [
    {
      "certificate_selection": {"any_tag": ["cert0"]},
      "default_sni": "a.caddy.localhost"
    }
  ]
}`, listen, routesJSON)
}

// newWTTester returns a tester for a config that enables WebTransport. It stops
// the servers of the previous test first: a reused QUIC listener keeps the
// options it was created with, so it might not support WebTransport.
func newWTTester(t *testing.T) *caddytest.Tester {
	t.Helper()
	tester := caddytest.NewTester(t)
	tester.InitServer(`{"admin": {"listen": "localhost:2999"}}`, "json")
	waitForUDPPortFree(t, 9443)
	return tester
}

func startWTProxy(t *testing.T, handlerJSON string) {
	t.Helper()
	newWTTester(t).InitServer(wtJSON(`"proxy": `+wtH3Server(":9443", handlerJSON)), "json")
}

func wtJSON(serversJSON string) string {
	return wtJSONWithHTTPPrefix(serversJSON, `"grace_period": 1,`)
}

// wtJSONEternalGrace omits grace_period. Shutdown waits until active
// connections finish, which is the default. A WebTransport session stays
// open until the client ends it.
func wtJSONEternalGrace(serversJSON string) string {
	return wtJSONWithHTTPPrefix(serversJSON, "")
}

func wtJSONWithHTTPPrefix(serversJSON, httpPrefix string) string {
	return fmt.Sprintf(`{
  "admin": {"listen": "localhost:2999"},
  "apps": {
    "http": {
      "http_port": 9080,
      "https_port": 9443,
      %s
      "servers": { %s }
    },
    "tls": {
      "certificates": {
        "load_files": [
          {
            "certificate": "/a.caddy.localhost.crt",
            "key": "/a.caddy.localhost.key",
            "tags": ["cert0"]
          }
        ]
      }
    },
    "pki": {"certificate_authorities": {"local": {"install_trust": false}}}
  }
}`, httpPrefix, serversJSON)
}

func h3ServerNoWebTransport(listen, handlerJSON string) string {
	return fmt.Sprintf(`{
  "listen": [%q],
  "protocols": ["h3"],
  "routes": [{"handle": [%s]}],
  "tls_connection_policies": [
    {
      "certificate_selection": {"any_tag": ["cert0"]},
      "default_sni": "a.caddy.localhost"
    }
  ]
}`, listen, handlerJSON)
}

func serverAdvertisesDatagrams(t *testing.T) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, "127.0.0.1:9443", &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // local CA
		ServerName:         "a.caddy.localhost",
		NextProtos:         []string{http3.NextProtoH3},
	}, nil)
	if err != nil {
		t.Fatalf("datagram probe: %v", err)
	}
	defer conn.CloseWithError(0, "")
	return conn.ConnectionState().SupportsDatagrams.Remote
}

func mustNewRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return req
}

func wtH3Server(listen, handlerJSON string) string {
	return fmt.Sprintf(`{
  "listen": [%q],
  "protocols": ["h3"],
  "webtransport": {},
  "routes": [{"handle": [%s]}],
  "tls_connection_policies": [
    {
      "certificate_selection": {"any_tag": ["cert0"]},
      "default_sni": "a.caddy.localhost"
    }
  ]
}`, listen, handlerJSON)
}

func wtReverseProxyHandler(extraJSON string, tlsExtra ...string) string {
	tls := `"insecure_skip_verify": true`
	if len(tlsExtra) > 0 && tlsExtra[0] != "" {
		tls = tlsExtra[0]
	}
	body := fmt.Sprintf(`"handler": "reverse_proxy",
  "transport": {
    "protocol": "http",
    "versions": ["3"],
    "tls": {%s}
  }`, tls)
	if extraJSON != "" {
		body += ",\n  " + extraJSON
	}
	return "{" + body + "}"
}

func newWTDialer(protocols []string) *webtransport.Transport {
	return &webtransport.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // local CA
			ServerName:         "a.caddy.localhost",
			NextProtos:         []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
			RequireStreamCreditRelease:       true,
		},
		ApplicationProtocols: protocols,
	}
}

func dialWT(t *testing.T, ctx context.Context, hdr http.Header, protocols []string) (*http.Response, *webtransport.Session) {
	t.Helper()
	dialer := newWTDialer(protocols)
	deadline := time.Now().Add(3 * time.Second)
	for {
		rsp, sess, err := dialer.Dial(ctx, wtProxyListen, hdr)
		if err == nil {
			return rsp, sess
		}
		if time.Now().After(deadline) {
			t.Fatalf("webtransport dial failed after retries: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func echoBidi(t *testing.T, ctx context.Context, sess *webtransport.Session, payload string) {
	t.Helper()
	str, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := io.WriteString(str, payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := str.Close(); err != nil {
		t.Fatalf("close send: %v", err)
	}
	got, err := io.ReadAll(str)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch:\n  got:  %q\n  want: %q", strings.TrimSpace(string(got)), payload)
	}
}

// waitForUpstreamRequests polls the admin /reverse_proxy/upstreams endpoint
// until the entry for dial has exactly wantRequests in-flight, or timeout.
// Returns true on match.
func waitForUpstreamRequests(t *testing.T, dial string, wantRequests int, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rsp, err := http.Get("http://localhost:2999/reverse_proxy/upstreams")
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		var entries []struct {
			Address     string `json:"address"`
			NumRequests int    `json:"num_requests"`
		}
		err = json.NewDecoder(rsp.Body).Decode(&entries)
		_ = rsp.Body.Close()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		for _, e := range entries {
			if e.Address == dial && e.NumRequests == wantRequests {
				return true
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// waitForUDPPortFree returns once addr can be bound. Shutdown keeps the
// packet conn open until WebTransport accept loops finish, and the next
// test listens on the same port.
func waitForUDPPortFree(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("UDP port %d still in use", port)
}

// startClosingQUICServer accepts QUIC handshakes and closes them. The
// WebTransport dial fails quickly, so a retry can run without waiting
// out a handshake timeout.
func startClosingQUICServer(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", newSelfSignedTLSConfig(t, "localhost"), &quic.Config{
		EnableDatagrams:                  true,
		EnableStreamResetPartialDelivery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			_ = conn.CloseWithError(0, "unavailable")
		}
	}()
	return ln.Addr().(*net.UDPAddr).Port, func() {
		cancel()
		_ = ln.Close()
	}
}

// startStandaloneWebTransport starts a webtransport.Server on a random UDP
// port with a self-signed cert. handler runs after a successful Upgrade.
// Returns the listener addr and a shutdown func.
func startStandaloneWebTransport(t *testing.T, handler func(s *webtransport.Session, r *http.Request), protocols ...string) (*net.UDPAddr, func()) {
	return startStandaloneWebTransportBeforeUpgrade(t, nil, handler, protocols...)
}

func startStandaloneWebTransportBeforeUpgrade(t *testing.T, beforeUpgrade func(http.ResponseWriter, *http.Request), handler func(s *webtransport.Session, r *http.Request), protocols ...string) (*net.UDPAddr, func()) {
	t.Helper()
	tlsCfg := newSelfSignedTLSConfig(t, "localhost")

	mux := http.NewServeMux()
	h3 := &http3.Server{
		TLSConfig: tlsCfg,
		Handler:   mux,
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	webtransport.ConfigureHTTP3Server(h3)
	wtServer := &webtransport.Server{
		H3:                   h3,
		ApplicationProtocols: protocols,
		// Test backends are not browsers; skip same-origin checks so
		// header_up Host rewrites used by proxy tests do not 400 the
		// upstream Upgrade.
		CheckOrigin: func(*http.Request) bool { return true },
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if beforeUpgrade != nil {
			beforeUpgrade(w, r)
		}
		sess, err := wtServer.Upgrade(w, r)
		if err != nil {
			t.Logf("standalone WebTransport upgrade failed: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		handler(sess, r)
	})

	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	servErr := make(chan error, 1)
	go func() { servErr <- wtServer.Serve(conn) }()
	shutdown := func() {
		_ = wtServer.Close()
		<-servErr
		_ = conn.Close()
	}
	return conn.LocalAddr().(*net.UDPAddr), shutdown
}

// newSelfSignedTLSConfig produces a self-signed TLS config suitable for
// 127.0.0.1 and the given common name, with the H3 ALPN advertised.
func newSelfSignedTLSConfig(t *testing.T, cn string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}},
		NextProtos:   []string{http3.NextProtoH3},
	}
}
