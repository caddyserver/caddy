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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
)

func TestStopWaitsForPreviousConfiguration(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		for _, grace := range []time.Duration{0, 5 * time.Second} {
			t.Run(fmt.Sprintf("http2=%t/grace=%s", http2, grace), func(t *testing.T) {
				previous, response, release := appWithPendingResponse(t, http2)
				previous.GracePeriod = caddy.Duration(grace)
				if err := previous.stop(false); err != nil {
					t.Fatal(err)
				}

				current := &App{logger: zap.NewNop()}
				stopped := make(chan error, 1)
				go func() { stopped <- current.stop(true) }()
				select {
				case err := <-stopped:
					t.Fatalf("termination returned while the previous response was active: %v", err)
				case <-time.After(50 * time.Millisecond):
				}

				release()
				body, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				if string(body) != "before\nafter\n" {
					t.Fatalf("unexpected response body: %q", body)
				}
				select {
				case err := <-stopped:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("termination did not finish after the previous response completed")
				}
			})
		}
	}
}

func TestStopPreviousConfigurationGracePeriod(t *testing.T) {
	previous, response, release := appWithPendingResponse(t, false)
	if err := previous.stop(false); err != nil {
		t.Fatal(err)
	}

	current := &App{GracePeriod: caddy.Duration(50 * time.Millisecond), logger: zap.NewNop()}
	stopped := make(chan error, 1)
	start := time.Now()
	go func() { stopped <- current.stop(true) }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("termination ignored its grace period while waiting for the previous configuration")
	}
	if elapsed := time.Since(start); elapsed < time.Duration(current.GracePeriod) {
		t.Errorf("termination returned after %s, before its grace period expired", elapsed)
	}

	release()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}
}

func TestStopForceClosesConnectionsAfterGracePeriod(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", http2), func(t *testing.T) {
			app, response, release := appWithPendingResponse(t, http2)
			defer release()
			app.GracePeriod = caddy.Duration(50 * time.Millisecond)

			if err := app.stop(false); err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() {
				_, err := io.ReadAll(response.Body)
				done <- err
			}()

			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected connection to be forcefully closed after grace period, but read succeeded")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("connection remained open after grace period expired")
			}
		})
	}
}

// Stop hooks release what handlers use, so they must not run while any handler
// does, even if its connection was closed at the end of the grace period.
func TestStopHooksRunAfterHandlers(t *testing.T) {
	for _, grace := range []time.Duration{0, 10 * time.Millisecond} {
		t.Run(fmt.Sprintf("grace=%s", grace), func(t *testing.T) {
			release := make(chan struct{})
			srv := new(Server)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				srv.activeRequests.Add(1)
				defer srv.activeRequests.Add(-1)
				_ = http.NewResponseController(w).Flush()
				<-release
			}))
			defer ts.Close()
			srv.server = ts.Config
			hook := make(chan error, 1)
			srv.RegisterOnStop(func(ctx context.Context) error {
				hook <- ctx.Err()
				return nil
			})

			resp, err := http.Get(ts.URL)
			require.NoError(t, err)
			defer resp.Body.Close()
			app := &App{Servers: map[string]*Server{"srv": srv}, GracePeriod: caddy.Duration(grace), logger: zap.NewNop()}
			require.NoError(t, app.stop(false))
			if grace > 0 {
				_, err = io.ReadAll(resp.Body)
				require.Error(t, err, "the connection was not closed")
			}

			select {
			case <-hook:
				t.Error("stop hook ran before the handler was done")
			case <-time.After(100 * time.Millisecond):
			}
			close(release)
			select {
			case err := <-hook:
				require.NoError(t, err, "stop hook got an expired context")
			case <-time.After(10 * time.Second):
				t.Error("stop hook did not run")
			}
		})
	}
}

func appWithPendingResponse(t *testing.T, http2 bool) (*App, *http.Response, func()) {
	t.Helper()

	released := make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "before")
		http.NewResponseController(w).Flush()
		select {
		case <-released:
			fmt.Fprintln(w, "after")
		case <-r.Context().Done():
		}
	}))
	server.EnableHTTP2 = http2
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(release)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	if http2 && response.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", response.Proto)
	}
	app := &App{
		Servers: map[string]*Server{"test": {server: server.Config}},
		logger:  zap.NewNop(),
	}
	t.Cleanup(func() {
		release()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		server.Config.Shutdown(ctx)
	})
	return app, response, release
}

// TestServerErrorLoggerLevels verifies that recovered net/http handler panics
// written to http.Server.ErrorLog surface at ERROR level (so they're visible
// at the default log level), while other standard library server messages stay
// at DEBUG. Regression test for #7923.
func TestServerErrorLoggerLevels(t *testing.T) {
	for _, tc := range []struct {
		name      string
		message   string
		wantLevel zapcore.Level
	}{
		{
			name:      "recovered handler panic logs at error",
			message:   "http: panic serving 127.0.0.1:12345: boom\ngoroutine 1 [running]:\nmain.handler()",
			wantLevel: zapcore.ErrorLevel,
		},
		{
			name:      "other server message logs at debug",
			message:   "http: TLS handshake error from 127.0.0.1:12345: EOF",
			wantLevel: zapcore.DebugLevel,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.DebugLevel)
			serverLogger := serverErrorLogger(zap.New(core))

			serverLogger.Print(tc.message)

			entries := logs.All()
			if len(entries) != 1 {
				t.Fatalf("expected exactly 1 log entry, got %d", len(entries))
			}
			got := entries[0]
			if got.Level != tc.wantLevel {
				t.Errorf("expected level %s, got %s", tc.wantLevel, got.Level)
			}
			if got.Message != tc.message {
				t.Errorf("expected message %q, got %q", tc.message, got.Message)
			}
		})
	}
}

// Connections that were accepted before a reload must get an answer, even if
// they send their first request afterwards.
func TestStoppingServerReplacesHTTP2Connections(t *testing.T) {
	srv := &Server{
		logger:      zap.NewNop(),
		errorLogger: zap.NewNop(),
		primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(http.StatusEarlyHints)
			_, _ = io.WriteString(w, r.RemoteAddr)
			if r.URL.Path == "/stream" {
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
			}
			return nil
		}),
	}
	ts := httptest.NewUnstartedServer(srv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	srv.server = ts.Config

	ctx, cancel := context.WithCancel(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
			if header.Get("Connection") != "" {
				return errors.New("informational response has a Connection header")
			}
			return nil
		},
	}))
	defer cancel()
	get := func(path string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+path, nil)
		require.NoError(t, err)
		resp, err := ts.Client().Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	get("/stream") // net/http only replaces connections on its own if they're unused
	addr := func() string {
		body, err := io.ReadAll(get("/").Body)
		require.NoError(t, err)
		return string(body)
	}
	old := addr()

	srv.newConns.Store("silent", time.Now())
	go srv.waitForNewConns(ctx)
	require.Eventually(t, func() bool { return addr() != old }, 2*time.Second, 10*time.Millisecond)
}

func TestTrackNewConnsSkipsUnhashableTypes(t *testing.T) {
	srv := new(Server)
	srv.trackNewConns(struct {
		net.Conn
		peeked []byte
	}{}, http.StateNew)
	srv.newConns.Range(func(conn, _ any) bool {
		t.Errorf("unexpected entry: %T", conn)
		return true
	})
}

func TestReloadAnswersNewConnections(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	probe.Close()

	load := func(body string) {
		t.Helper()
		require.NoError(t, caddy.Load([]byte(`{
			"admin": {"disabled": true},
			"apps": {"http": {"servers": {"srv": {
				"listen": ["`+addr+`"],
				"automatic_https": {"disable": true},
				"routes": [{"handle": [{"handler": "static_response", "body": "`+body+`"}]}]
			}}}}
		}`), true))
	}
	get := func(conn net.Conn) (string, error) {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return "", err
		}
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return conn
	}

	load("old")
	t.Cleanup(func() { _ = caddy.Stop() })
	fresh, established := dial(), dial()
	body, err := get(established) // by now, both have been accepted
	require.NoError(t, err)
	require.Equal(t, "old", body)

	load("new")
	_, err = get(established)
	require.Error(t, err, "an established connection still uses the old config")
	body, err = get(fresh)
	require.NoError(t, err)
	require.Equal(t, "old", body)
}
