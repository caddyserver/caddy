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
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/net/http2"

	"github.com/caddyserver/caddy/v2"
)

func init() {
	caddy.RegisterModule(reloadBarrierHandler{})
}

type reloadBarrierState struct {
	stateNew    chan net.Conn
	stateIdle   chan net.Conn
	stateClosed chan net.Conn
	served      chan string
	stopped     chan struct{}
	stopOnce    sync.Once
}

var (
	reloadBarrierStatesMu sync.Mutex
	reloadBarrierStates   = map[string]*reloadBarrierState{}
	reloadBarrierIDSeq    atomic.Uint64
)

func registerReloadBarrierState(t *testing.T) (string, *reloadBarrierState) {
	t.Helper()
	id := fmt.Sprintf("barrier-%d", reloadBarrierIDSeq.Add(1))
	st := &reloadBarrierState{
		stateNew:    make(chan net.Conn, 64),
		stateIdle:   make(chan net.Conn, 64),
		stateClosed: make(chan net.Conn, 64),
		served:      make(chan string, 64),
		stopped:     make(chan struct{}),
	}
	reloadBarrierStatesMu.Lock()
	reloadBarrierStates[id] = st
	reloadBarrierStatesMu.Unlock()
	t.Cleanup(func() {
		reloadBarrierStatesMu.Lock()
		delete(reloadBarrierStates, id)
		reloadBarrierStatesMu.Unlock()
	})
	return id, st
}

func getReloadBarrierState(id string) *reloadBarrierState {
	reloadBarrierStatesMu.Lock()
	defer reloadBarrierStatesMu.Unlock()
	return reloadBarrierStates[id]
}

// reloadBarrierHandler signals ConnState and OnStop barriers during tests so
// reload tests synchronize on actual server state transitions instead of sleeps.
type reloadBarrierHandler struct {
	ID   string `json:"id,omitempty"`
	Body string `json:"body,omitempty"`
}

func (reloadBarrierHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.reload_test_barrier",
		New: func() caddy.Module { return new(reloadBarrierHandler) },
	}
}

func (h *reloadBarrierHandler) Provision(ctx caddy.Context) error {
	st := getReloadBarrierState(h.ID)
	if st == nil {
		return nil
	}
	if srv, ok := ctx.Value(ServerCtxKey).(*Server); ok && srv != nil {
		srv.RegisterConnState(func(conn net.Conn, cs http.ConnState) {
			switch cs {
			case http.StateNew:
				select {
				case st.stateNew <- conn:
				default:
				}
			case http.StateIdle:
				select {
				case st.stateIdle <- conn:
				default:
				}
			case http.StateClosed:
				select {
				case st.stateClosed <- conn:
				default:
				}
			}
		})
		srv.RegisterOnStop(func(context.Context) error {
			st.stopOnce.Do(func() { close(st.stopped) })
			return nil
		})
	}
	return nil
}

func (h reloadBarrierHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request, _ Handler) error {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(h.Body)))
	w.WriteHeader(http.StatusOK)
	_, err := io.WriteString(w, h.Body)
	if st := getReloadBarrierState(h.ID); st != nil {
		select {
		case st.served <- h.Body:
		default:
		}
	}
	return err
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func useIsolatedStorage(t *testing.T) {
	t.Helper()
	orig := caddy.DefaultStorage
	caddy.DefaultStorage = &certmagic.FileStorage{Path: t.TempDir()}
	t.Cleanup(func() {
		_ = caddy.Stop()
		caddy.DefaultStorage = orig
	})
}

func generateSelfSignedPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBytes), string(keyBytes)
}

func reloadDrainConfig(addr, barrierID, body, gracePeriod string, useTLS bool, certPEM, keyPEM string) []byte {
	srv := map[string]any{
		"listen":          []string{addr},
		"automatic_https": map[string]any{"disable": true},
		"routes": []any{
			map[string]any{
				"handle": []any{
					map[string]any{
						"handler": "reload_test_barrier",
						"id":      barrierID,
						"body":    body,
					},
				},
			},
		},
	}
	if useTLS {
		srv["protocols"] = []string{"h1", "h2"}
		srv["tls_connection_policies"] = []any{map[string]any{}}
	} else {
		srv["protocols"] = []string{"h1"}
	}

	httpApp := map[string]any{
		"servers": map[string]any{
			"srv": srv,
		},
	}
	if gracePeriod != "" {
		httpApp["grace_period"] = gracePeriod
	}

	apps := map[string]any{
		"http": httpApp,
	}
	if useTLS {
		apps["tls"] = map[string]any{
			"disable_ocsp_stapling": true,
			"disable_storage_check": true,
			"disable_storage_clean": true,
			"certificates": map[string]any{
				"load_pem": []any{
					map[string]any{
						"certificate": certPEM,
						"key":         keyPEM,
					},
				},
			},
		}
	}

	cfg := map[string]any{
		"admin": map[string]any{"disabled": true},
		"logging": map[string]any{
			"logs": map[string]any{
				"default": map[string]any{"level": "ERROR"},
			},
		},
		"apps": apps,
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		panic(err)
	}
	return b
}

func waitForBarrier[T any](t *testing.T, ch <-chan T, desc string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		var zero T
		t.Fatalf("timed out waiting for %s", desc)
		return zero
	}
}

func sendHTTP1Get(conn net.Conn) (int, string, error) {
	req, err := http.NewRequest(http.MethodGet, "http://localhost/", nil)
	if err != nil {
		return 0, "", err
	}
	if err := req.Write(conn); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func sendHTTP2GetOverConn(t *testing.T, rawConn net.Conn) (int, string, error) {
	t.Helper()
	tlsConn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
		ServerName:         "localhost",
	})
	if err := tlsConn.HandshakeContext(t.Context()); err != nil {
		return 0, "", err
	}
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "h2" {
		return 0, "", fmt.Errorf("expected ALPN h2, got %q", got)
	}
	tr := &http2.Transport{
		DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			return tlsConn, nil
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://localhost/")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		return resp.StatusCode, "", fmt.Errorf("expected HTTP/2 response, got %s", resp.Proto)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func TestReloadStateNewReusedListenerHTTP1(t *testing.T) {
	useIsolatedStorage(t)
	addr := reserveLoopbackAddr(t)

	id1, st1 := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr, id1, "v1", "", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	c1, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForBarrier(t, st1.stateNew, "v1 StateNew accept barrier")

	id2, _ := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr, id2, "v2", "", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	code, body, err := sendHTTP1Get(c1)
	if err != nil {
		t.Fatalf("pre-reload StateNew HTTP/1.1 connection failed after reload: %v", err)
	}
	if code != http.StatusOK || body != "v1" {
		t.Fatalf("unexpected pre-reload response: status=%d body=%q", code, body)
	}

	c2, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	code2, body2, err := sendHTTP1Get(c2)
	if err != nil {
		t.Fatalf("post-reload HTTP/1.1 connection failed: %v", err)
	}
	if code2 != http.StatusOK || body2 != "v2" {
		t.Fatalf("unexpected post-reload response: status=%d body=%q", code2, body2)
	}

	_ = c1.Close()
	waitForBarrier(t, st1.stopped, "v1 server stop")
	waitForPendingShutdowns(t, 5*time.Second)
}

func TestReloadStateNewRemovedListenerHTTP1(t *testing.T) {
	useIsolatedStorage(t)
	addr1 := reserveLoopbackAddr(t)
	addr2 := reserveLoopbackAddr(t)

	id1, st1 := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr1, id1, "v1", "", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	c1, err := net.DialTimeout("tcp", addr1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForBarrier(t, st1.stateNew, "v1 StateNew accept barrier")

	id2, _ := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr2, id2, "v2", "", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	// Removed listener should no longer accept new connections once Load returns.
	if newConn, dialErr := net.DialTimeout("tcp", addr1, 500*time.Millisecond); dialErr == nil {
		_ = newConn.Close()
		t.Fatalf("removed listener %s still accepted new connection after reload", addr1)
	}

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	code, body, err := sendHTTP1Get(c1)
	if err != nil {
		t.Fatalf("pre-reload StateNew HTTP/1.1 connection failed after listener removal: %v", err)
	}
	if code != http.StatusOK || body != "v1" {
		t.Fatalf("unexpected pre-reload response: status=%d body=%q", code, body)
	}

	c2, err := net.DialTimeout("tcp", addr2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	code2, body2, err := sendHTTP1Get(c2)
	if err != nil {
		t.Fatalf("replacement listener HTTP/1.1 connection failed: %v", err)
	}
	if code2 != http.StatusOK || body2 != "v2" {
		t.Fatalf("unexpected replacement response: status=%d body=%q", code2, body2)
	}

	_ = c1.Close()
	waitForBarrier(t, st1.stopped, "v1 server stop")
	waitForPendingShutdowns(t, 5*time.Second)
}

func waitForPendingShutdowns(t *testing.T, timeout time.Duration) time.Duration {
	t.Helper()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- (&App{logger: zap.NewNop()}).stop(true)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	case <-time.After(timeout):
		t.Fatal("timed out waiting for previous server shutdowns")
		return 0
	}
}

func TestReloadStateNewReusedListenerHTTP2(t *testing.T) {
	useIsolatedStorage(t)
	certPEM, keyPEM := generateSelfSignedPEM(t)
	addr := reserveLoopbackAddr(t)

	id1, st1 := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr, id1, "v1-h2", "", true, certPEM, keyPEM), true); err != nil {
		t.Fatal(err)
	}

	c1, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForBarrier(t, st1.stateNew, "v1 HTTP/2 StateNew accept barrier")

	id2, _ := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr, id2, "v2-h2", "", true, certPEM, keyPEM), true); err != nil {
		t.Fatal(err)
	}

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	code, body, err := sendHTTP2GetOverConn(t, c1)
	if err != nil {
		t.Fatalf("pre-reload StateNew HTTP/2 connection failed after reload: %v", err)
	}
	if code != http.StatusOK || body != "v1-h2" {
		t.Fatalf("unexpected pre-reload HTTP/2 response: status=%d body=%q", code, body)
	}

	c2, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	code2, body2, err := sendHTTP2GetOverConn(t, c2)
	if err != nil {
		t.Fatalf("post-reload HTTP/2 connection failed: %v", err)
	}
	if code2 != http.StatusOK || body2 != "v2-h2" {
		t.Fatalf("unexpected post-reload HTTP/2 response: status=%d body=%q", code2, body2)
	}

	_ = c1.Close()
	waitForPendingShutdowns(t, 5*time.Second)
}

func TestReloadStateNewPrefaceHTTP2(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reuse bool
	}{
		{name: "reused_listener", reuse: true},
		{name: "removed_listener", reuse: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useIsolatedStorage(t)
			certPEM, keyPEM := generateSelfSignedPEM(t)
			addr1 := reserveLoopbackAddr(t)
			addr2 := addr1
			if !tc.reuse {
				addr2 = reserveLoopbackAddr(t)
			}

			id1, st1 := registerReloadBarrierState(t)
			if err := caddy.Load(reloadDrainConfig(addr1, id1, "v1-h2-preface", "", true, certPEM, keyPEM), true); err != nil {
				t.Fatal(err)
			}

			rawConn, err := net.DialTimeout("tcp", addr1, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer rawConn.Close()
			tlsConn := tls.Client(rawConn, &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2"},
				ServerName:         "localhost",
			})
			if err := tlsConn.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			tr := &http2.Transport{}
			cc, err := tr.NewClientConn(tlsConn)
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			// Wait until the HTTP/2 server read the preface and transitioned past StateNew.
			waitForBarrier(t, st1.stateIdle, "v1 HTTP/2 preface StateIdle barrier")

			id2, _ := registerReloadBarrierState(t)
			if err := caddy.Load(reloadDrainConfig(addr2, id2, "v2-h2", "", true, certPEM, keyPEM), true); err != nil {
				t.Fatal(err)
			}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := cc.RoundTrip(req)
			if err != nil {
				t.Fatalf("pre-reload HTTP/2 preface connection failed first request after reload: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || string(body) != "v1-h2-preface" {
				t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
			}

			_ = cc.Close()
			waitForPendingShutdowns(t, 5*time.Second)
		})
	}
}

func TestReloadStateNewRemovedListenerHTTP2(t *testing.T) {
	useIsolatedStorage(t)
	certPEM, keyPEM := generateSelfSignedPEM(t)
	addr1 := reserveLoopbackAddr(t)
	addr2 := reserveLoopbackAddr(t)

	id1, st1 := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr1, id1, "v1-h2", "", true, certPEM, keyPEM), true); err != nil {
		t.Fatal(err)
	}

	c1, err := net.DialTimeout("tcp", addr1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForBarrier(t, st1.stateNew, "v1 HTTP/2 StateNew accept barrier")

	id2, _ := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr2, id2, "v2-h2", "", true, certPEM, keyPEM), true); err != nil {
		t.Fatal(err)
	}

	if newConn, dialErr := net.DialTimeout("tcp", addr1, 500*time.Millisecond); dialErr == nil {
		_ = newConn.Close()
		t.Fatalf("removed HTTP/2 listener %s still accepted new connection after reload", addr1)
	}

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	code, body, err := sendHTTP2GetOverConn(t, c1)
	if err != nil {
		t.Fatalf("pre-reload StateNew HTTP/2 connection failed after listener removal: %v", err)
	}
	if code != http.StatusOK || body != "v1-h2" {
		t.Fatalf("unexpected pre-reload HTTP/2 response: status=%d body=%q", code, body)
	}

	c2, err := net.DialTimeout("tcp", addr2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	code2, body2, err := sendHTTP2GetOverConn(t, c2)
	if err != nil {
		t.Fatalf("replacement HTTP/2 listener failed: %v", err)
	}
	if code2 != http.StatusOK || body2 != "v2-h2" {
		t.Fatalf("unexpected replacement HTTP/2 response: status=%d body=%q", code2, body2)
	}

	_ = c1.Close()
	waitForPendingShutdowns(t, 5*time.Second)
}

func TestReloadStateNewGracePeriodBound(t *testing.T) {
	useIsolatedStorage(t)
	addr1 := reserveLoopbackAddr(t)
	addr2 := reserveLoopbackAddr(t)

	id1, st1 := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr1, id1, "v1", "150ms", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	c1, err := net.DialTimeout("tcp", addr1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForBarrier(t, st1.stateNew, "stalled StateNew connection")

	id2, _ := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr2, id2, "v2", "", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	elapsed := waitForPendingShutdowns(t, 1500*time.Millisecond)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("shutdown completed in %s before 150ms grace_period elapsed", elapsed)
	}
}

func shortTempUnixSocket(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "c-*.sock")
	if err != nil {
		t.Fatalf("failed to create temp socket path: %v", err)
	}
	path := f.Name()
	_ = f.Close()
	_ = os.Remove(path)
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

func TestReloadUnixListener(t *testing.T) {
	useIsolatedStorage(t)
	sockPath := shortTempUnixSocket(t)
	addr := "unix/" + sockPath

	id1, st1 := registerReloadBarrierState(t)
	if err := caddy.Load(reloadDrainConfig(addr, id1, "v1", "", false, "", ""), true); err != nil {
		t.Fatal(err)
	}

	c1, err := net.DialTimeout("unix", sockPath, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForBarrier(t, st1.stateNew, "v1 unix StateNew accept barrier")

	id2, _ := registerReloadBarrierState(t)
	reloadErr := make(chan error, 1)
	go func() {
		reloadErr <- caddy.Load(reloadDrainConfig(addr, id2, "v2", "", false, "", ""), true)
	}()
	select {
	case err := <-reloadErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reloading unix listener")
	}

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	code, body, err := sendHTTP1Get(c1)
	if err != nil {
		t.Fatalf("pre-reload unix connection failed after reload: %v", err)
	}
	if code != http.StatusOK || body != "v1" {
		t.Fatalf("unexpected pre-reload unix response: status=%d body=%q", code, body)
	}

	c2, err := net.DialTimeout("unix", sockPath, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	code2, body2, err := sendHTTP1Get(c2)
	if err != nil {
		t.Fatalf("post-reload unix connection failed: %v", err)
	}
	if code2 != http.StatusOK || body2 != "v2" {
		t.Fatalf("unexpected post-reload unix response: status=%d body=%q", code2, body2)
	}

	_ = c1.Close()
	waitForBarrier(t, st1.stopped, "v1 unix server stop")
	waitForPendingShutdowns(t, 5*time.Second)
}

type stuckListener struct {
	addr    net.Addr
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (l *stuckListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.entered) })
	<-l.release
	return nil, net.ErrClosed
}

func (l *stuckListener) Close() error   { return nil }
func (l *stuckListener) Addr() net.Addr { return l.addr }

func TestStopServerBoundedWaitOnStuckListener(t *testing.T) {
	t.Run("eternal_grace_period", func(t *testing.T) {
		origTimeout := serveStopTimeout
		serveStopTimeout = 100 * time.Millisecond
		t.Cleanup(func() { serveStopTimeout = origTimeout })

		ln := &stuckListener{
			addr:    &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80},
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		core, logs := observer.New(zapcore.WarnLevel)
		srv := &Server{
			Listen:    []string{"127.0.0.1:80"},
			server:    &http.Server{},
			listeners: []net.Listener{ln},
		}
		t.Cleanup(func() {
			close(ln.release)
			srv.serveWG.Wait()
			waitForPendingShutdowns(t, 5*time.Second)
		})

		srv.serveWG.Add(1)
		go func() {
			defer srv.serveWG.Done()
			_ = srv.server.Serve(ln)
		}()
		waitForBarrier(t, ln.entered, "stuck listener Accept entry")

		app := &App{
			Servers: map[string]*Server{"stuck": srv},
			logger:  zap.New(core),
		}
		stopErr := make(chan error, 1)
		go func() {
			stopErr <- app.stop(false)
		}()
		select {
		case err := <-stopErr:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("app.stop(false) hung on stuck listener")
		}

		var foundWarn bool
		for _, entry := range logs.All() {
			if entry.Level == zapcore.WarnLevel && strings.Contains(entry.Message, "timed out waiting for server accept loops to exit") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("expected warning log for stuck accept loop timeout, got %v", logs.All())
		}
	})

	t.Run("short_grace_period", func(t *testing.T) {
		ln := &stuckListener{
			addr:    &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80},
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		srv := &Server{
			Listen:    []string{"127.0.0.1:80"},
			server:    &http.Server{},
			listeners: []net.Listener{ln},
		}
		t.Cleanup(func() {
			close(ln.release)
			srv.serveWG.Wait()
			waitForPendingShutdowns(t, 5*time.Second)
		})

		srv.serveWG.Add(1)
		go func() {
			defer srv.serveWG.Done()
			_ = srv.server.Serve(ln)
		}()
		waitForBarrier(t, ln.entered, "stuck listener Accept entry")

		app := &App{
			GracePeriod: caddy.Duration(75 * time.Millisecond),
			Servers:     map[string]*Server{"stuck": srv},
			logger:      zap.NewNop(),
		}
		stopErr := make(chan error, 1)
		start := time.Now()
		go func() {
			stopErr <- app.stop(false)
		}()
		select {
		case err := <-stopErr:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("app.stop(false) did not respect short grace_period on stuck listener")
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("app.stop(false) took %s; expected < 1s", elapsed)
		}
	})
}

type countCloseListener struct {
	net.Listener
	closes atomic.Int32
	err    error
}

func (l *countCloseListener) Close() error {
	l.closes.Add(1)
	return l.err
}

func TestOnceCloseListenerClosesUnderlyingOnce(t *testing.T) {
	wantErr := errors.New("close boom")
	base := &countCloseListener{err: wantErr}
	oc := &onceCloseListener{Listener: base}

	var wg sync.WaitGroup
	errs := make([]error, 16)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = oc.Close()
		}(i)
	}
	wg.Wait()

	if got := base.closes.Load(); got != 1 {
		t.Fatalf("underlying Close called %d times, want 1", got)
	}
	for i, err := range errs {
		if !errors.Is(err, wantErr) {
			t.Fatalf("Close call %d returned %v, want %v", i, err, wantErr)
		}
	}
}
