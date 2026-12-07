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

//go:build !unix || solaris

package caddy

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func shortTempSocket(t *testing.T) string {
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

func waitForAcceptor(t *testing.T, sl *sharedListener, fcl *fakeCloseListener) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sl.deadlineMu.Lock()
		active := sl.acceptors[fcl] > 0
		sl.deadlineMu.Unlock()
		if active {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for fakeCloseListener to enter Accept")
}

// TestFakeCloseListenerSiblingSurvivesClose pins that closing one fakeCloseListener
// does not wedge another sharing the same socket, as happens during a config reload.
func TestFakeCloseListenerSiblingSurvivesClose(t *testing.T) {
	const network, address = "tcp", "127.0.0.1:0"
	lnKey := "test|" + network + "/" + address

	ctx := context.Background()

	first, err := listenReusable(ctx, lnKey, network, address, net.ListenConfig{})
	if err != nil {
		t.Fatalf("first listen: %v", err)
	}
	oldServer := first.(*fakeCloseListener)

	second, err := listenReusable(ctx, lnKey, network, address, net.ListenConfig{})
	if err != nil {
		t.Fatalf("second listen: %v", err)
	}
	newServer := second.(*fakeCloseListener)
	defer newServer.Close()

	if err := oldServer.Close(); err != nil {
		t.Fatalf("close old server: %v", err)
	}

	addr := newServer.Addr().String()

	// Emulate the net/http accept loop, which retries timeouts as temporary.
	accepted := make(chan net.Conn, 1)
	fatal := make(chan error, 1)
	go func() {
		for {
			conn, err := newServer.Accept()
			if err == nil {
				accepted <- conn
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			fatal <- err
			return
		}
	}()

	dialed, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial surviving listener: %v", err)
	}
	defer dialed.Close()

	select {
	case conn := <-accepted:
		conn.Close()
	case err := <-fatal:
		t.Fatalf("surviving listener returned a fatal accept error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("surviving listener never accepted a connection after its sibling was closed")
	}
}

func TestFakeCloseListenerUnixSiblingSurvivesClose(t *testing.T) {
	sockPath := shortTempSocket(t)
	const network = "unix"
	lnKey := "test|" + network + "/" + sockPath

	ctx := context.Background()

	first, err := listenReusable(ctx, lnKey, network, sockPath, net.ListenConfig{})
	if err != nil {
		t.Fatalf("first unix listen: %v", err)
	}
	oldServer := first.(*fakeCloseListener)

	second, err := listenReusable(ctx, lnKey, network, sockPath, net.ListenConfig{})
	if err != nil {
		_ = oldServer.Close()
		t.Fatalf("second unix listen: %v", err)
	}
	newServer := second.(*fakeCloseListener)

	oldErrCh := make(chan error, 1)
	go func() {
		conn, err := oldServer.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		oldErrCh <- err
	}()
	waitForAcceptor(t, oldServer.sharedListener, oldServer)

	if err := oldServer.Close(); err != nil {
		_ = newServer.Close()
		t.Fatalf("close old unix server: %v", err)
	}

	select {
	case err := <-oldErrCh:
		if !errors.Is(err, errFakeClosed) {
			_ = newServer.Close()
			t.Fatalf("old unix Accept error = %v, want %v", err, errFakeClosed)
		}
	case <-time.After(2 * time.Second):
		_ = newServer.Close()
		t.Fatal("old unix listener remained blocked in Accept after Close")
	}

	accepted := make(chan net.Conn, 1)
	fatal := make(chan error, 1)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			conn, err := newServer.Accept()
			if err == nil {
				accepted <- conn
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			fatal <- err
			return
		}
	}()

	dialed, err := net.DialTimeout(network, sockPath, 2*time.Second)
	if err != nil {
		_ = newServer.Close()
		<-loopDone
		t.Fatalf("dial surviving unix listener: %v", err)
	}
	defer dialed.Close()

	select {
	case conn := <-accepted:
		_ = conn.Close()
	case err := <-fatal:
		_ = newServer.Close()
		<-loopDone
		t.Fatalf("surviving unix listener returned a fatal accept error: %v", err)
	case <-time.After(5 * time.Second):
		_ = newServer.Close()
		<-loopDone
		t.Fatal("surviving unix listener never accepted a connection after its sibling was closed")
	}

	_ = newServer.Close()
	<-loopDone
}

func TestFakeCloseListenerCloseWhileSiblingAccepting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		address func(t *testing.T) string
	}{
		{
			name:    "tcp",
			network: "tcp",
			address: func(*testing.T) string { return "127.0.0.1:0" },
		},
		{
			name:    "unix",
			network: "unix",
			address: shortTempSocket,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.address(t)
			lnKey := "test|" + tc.network + "/" + addr
			ctx := context.Background()

			first, err := listenReusable(ctx, lnKey, tc.network, addr, net.ListenConfig{})
			if err != nil {
				t.Fatalf("first listen: %v", err)
			}
			oldServer := first.(*fakeCloseListener)

			second, err := listenReusable(ctx, lnKey, tc.network, addr, net.ListenConfig{})
			if err != nil {
				_ = oldServer.Close()
				t.Fatalf("second listen: %v", err)
			}
			newServer := second.(*fakeCloseListener)

			oldErrCh := make(chan error, 1)
			go func() {
				conn, err := oldServer.Accept()
				if conn != nil {
					_ = conn.Close()
				}
				oldErrCh <- err
			}()

			accepted := make(chan net.Conn, 1)
			fatal := make(chan error, 1)
			loopDone := make(chan struct{})
			go func() {
				defer close(loopDone)
				for {
					conn, err := newServer.Accept()
					if err == nil {
						accepted <- conn
						return
					}
					var netErr net.Error
					if errors.As(err, &netErr) && netErr.Timeout() {
						continue
					}
					fatal <- err
					return
				}
			}()

			waitForAcceptor(t, oldServer.sharedListener, oldServer)
			waitForAcceptor(t, newServer.sharedListener, newServer)

			if err := oldServer.Close(); err != nil {
				_ = newServer.Close()
				<-loopDone
				t.Fatalf("close old server: %v", err)
			}

			select {
			case err := <-oldErrCh:
				if !errors.Is(err, errFakeClosed) {
					_ = newServer.Close()
					<-loopDone
					t.Fatalf("old Accept error = %v, want %v", err, errFakeClosed)
				}
			case <-time.After(2 * time.Second):
				_ = newServer.Close()
				<-loopDone
				t.Fatal("old listener remained blocked in Accept while sibling was accepting")
			}

			dialAddr := newServer.Addr().String()
			if tc.network == "unix" {
				dialAddr = addr
			}
			dialed, err := net.DialTimeout(tc.network, dialAddr, 2*time.Second)
			if err != nil {
				_ = newServer.Close()
				<-loopDone
				t.Fatalf("dial surviving listener: %v", err)
			}
			defer dialed.Close()

			select {
			case conn := <-accepted:
				_ = conn.Close()
			case err := <-fatal:
				_ = newServer.Close()
				<-loopDone
				t.Fatalf("surviving listener returned a fatal accept error: %v", err)
			case <-time.After(5 * time.Second):
				_ = newServer.Close()
				<-loopDone
				t.Fatal("surviving listener never accepted a connection after concurrent sibling close")
			}

			_ = newServer.Close()
			<-loopDone
		})
	}
}
