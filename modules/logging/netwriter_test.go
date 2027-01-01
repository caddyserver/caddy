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

package logging

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

type fakeNetWriterConn struct {
	net.Conn
	mu          sync.Mutex
	written     bytes.Buffer
	closeCalls  int
	writeErr    error
	closeErr    error
	beforeWrite func()
}

func (c *fakeNetWriterConn) Write(b []byte) (int, error) {
	if c.beforeWrite != nil {
		c.beforeWrite()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeCalls > 0 {
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.written.Write(b)
}

func (c *fakeNetWriterConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeCalls++
	return c.closeErr
}

func TestRedialerConnCloseSoftStart(t *testing.T) {
	var stderr bytes.Buffer
	dials := 0
	// Model the state returned by OpenWriter after a soft-start dial failure.
	reconn := &redialerConn{
		nw:     NetWriter{SoftStart: true},
		stderr: &stderr,
		dialFn: func() (net.Conn, error) {
			dials++
			return nil, io.ErrUnexpectedEOF
		},
	}

	for range 2 {
		if err := reconn.Close(); err != nil {
			t.Fatalf("Close() = %v, want nil", err)
		}
	}
	if n, err := reconn.Write([]byte("log entry\n")); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write() after Close() = (%d, %v), want (0, net.ErrClosed)", n, err)
	}
	if dials != 0 || stderr.Len() != 0 {
		t.Errorf("write after close: %d dials, stderr = %q", dials, stderr.String())
	}
}

func TestRedialerConnCloseError(t *testing.T) {
	conn := &fakeNetWriterConn{closeErr: io.ErrUnexpectedEOF}
	reconn := &redialerConn{conn: conn}

	if err := reconn.Close(); !errors.Is(err, conn.closeErr) {
		t.Errorf("Close() = %v, want %v", err, conn.closeErr)
	}
	if err := reconn.Close(); err != nil {
		t.Errorf("second Close() = %v, want nil", err)
	}
	if reconn.conn != nil || !reconn.closed || conn.closeCalls != 1 {
		t.Errorf("close state: conn = %v, closed = %v, close calls = %d", reconn.conn, reconn.closed, conn.closeCalls)
	}
}

func TestRedialerConnWrite(t *testing.T) {
	entry := []byte("log entry\n")
	for _, tt := range []struct {
		name        string
		initialConn bool
		redialConn  bool
		redialErr   error
		writeErr    error
		cooldown    bool
		wantDials   int
		wantStderr  bool
	}{
		{
			name:        "redial write fails",
			initialConn: true,
			redialConn:  true,
			writeErr:    io.ErrClosedPipe,
			wantDials:   1,
			wantStderr:  true,
		},
		{
			name:        "redial succeeds",
			initialConn: true,
			redialConn:  true,
			wantDials:   1,
		},
		{
			name:        "cooldown",
			initialConn: true,
			redialErr:   io.ErrUnexpectedEOF,
			cooldown:    true,
			wantStderr:  true,
		},
		{
			name:       "soft start dial fails",
			redialErr:  io.ErrUnexpectedEOF,
			wantDials:  1,
			wantStderr: true,
		},
		{
			name:        "redial fails",
			initialConn: true,
			redialErr:   io.ErrUnexpectedEOF,
			wantDials:   1,
			wantStderr:  true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			old := &fakeNetWriterConn{writeErr: io.ErrClosedPipe}
			next := &fakeNetWriterConn{writeErr: tt.writeErr}
			dials := 0
			reconn := &redialerConn{
				nw:     NetWriter{SoftStart: !tt.initialConn},
				stderr: &stderr,
				dialFn: func() (net.Conn, error) {
					dials++
					if tt.redialConn {
						return next, nil
					}
					return nil, tt.redialErr
				},
			}
			if tt.initialConn {
				reconn.conn = old
			}
			if tt.cooldown {
				reconn.lastRedial = time.Now()
			}
			t.Cleanup(func() { _ = reconn.Close() })

			if n, err := reconn.Write(entry); n != len(entry) || err != nil {
				t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(entry))
			}
			if tt.initialConn && old.closeCalls != 1 {
				t.Errorf("old connection closed %d times, want 1", old.closeCalls)
			}
			if tt.wantStderr {
				if reconn.conn != nil {
					t.Error("failed connection retained")
				}
				if tt.redialConn && next.closeCalls != 1 {
					t.Errorf("failed redial connection closed %d times, want 1", next.closeCalls)
				}
				if !bytes.Equal(stderr.Bytes(), entry) {
					t.Errorf("stderr = %q, want %q", stderr.Bytes(), entry)
				}
			} else {
				if reconn.conn != next || next.closeCalls != 0 {
					t.Fatal("successful redial connection not retained")
				}
				if n, err := reconn.Write(entry); n != len(entry) || err != nil {
					t.Fatalf("second Write() = (%d, %v), want (%d, nil)", n, err, len(entry))
				}
				if got, want := next.written.String(), string(entry)+string(entry); got != want {
					t.Errorf("connection received %q, want %q", got, want)
				}
				if stderr.Len() != 0 {
					t.Errorf("unexpected stderr: %q", stderr.String())
				}
			}
			if dials != tt.wantDials {
				t.Errorf("dial calls = %d, want %d", dials, tt.wantDials)
			}
		})
	}
}

func TestRedialerConnCloseDuringWrite(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	conn := &fakeNetWriterConn{
		beforeWrite: func() {
			close(started)
			<-resume
		},
	}
	var stderr bytes.Buffer
	dials := 0
	reconn := &redialerConn{
		conn:   conn,
		stderr: &stderr,
		dialFn: func() (net.Conn, error) {
			dials++
			return nil, io.ErrUnexpectedEOF
		},
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		if n, err := reconn.Write([]byte("log entry\n")); n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Errorf("Write() = (%d, %v), want (0, net.ErrClosed)", n, err)
		}
	})
	<-started
	if err := reconn.Close(); err != nil {
		t.Errorf("Close() = %v", err)
	}
	close(resume)
	wg.Wait()

	if dials != 0 || stderr.Len() != 0 {
		t.Errorf("in-flight write after close: %d dials, stderr = %q", dials, stderr.String())
	}
	if conn.closeCalls != 1 || reconn.conn != nil {
		t.Errorf("close calls = %d, remaining connection = %v", conn.closeCalls, reconn.conn)
	}
}

func TestRedialerConnConcurrentWriteClose(t *testing.T) {
	for _, tt := range []struct {
		name     string
		writeErr error
	}{
		{name: "successful redial"},
		{name: "failed redial write", writeErr: io.ErrClosedPipe},
	} {
		t.Run(tt.name, func(t *testing.T) {
			initial := &fakeNetWriterConn{writeErr: io.ErrClosedPipe}
			var stderr bytes.Buffer
			var dialed []*fakeNetWriterConn
			dialStarted, resumeDial := make(chan struct{}), make(chan struct{})
			reconn := &redialerConn{
				conn:   initial,
				stderr: &stderr,
				dialFn: func() (net.Conn, error) {
					conn := &fakeNetWriterConn{writeErr: tt.writeErr}
					dialed = append(dialed, conn)
					if len(dialed) == 1 {
						close(dialStarted)
						<-resumeDial
					}
					return conn, nil
				},
			}

			entry := []byte("log entry\n")
			var wg sync.WaitGroup
			for range 32 {
				wg.Go(func() {
					for range 32 {
						n, err := reconn.Write(entry)
						if (n != len(entry) || err != nil) && (n != 0 || !errors.Is(err, net.ErrClosed)) {
							t.Errorf("unexpected Write() result: (%d, %v)", n, err)
						}
					}
				})
			}

			// Ensure a reconnect is in progress while the closers start.
			<-dialStarted
			var closeStarted sync.WaitGroup
			for range 8 {
				closeStarted.Add(1)
				wg.Go(func() {
					closeStarted.Done()
					if err := reconn.Close(); err != nil {
						t.Errorf("Close() = %v", err)
					}
				})
			}
			closeStarted.Wait()
			close(resumeDial)
			wg.Wait()

			if n, err := reconn.Write(entry); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Errorf("Write() after concurrent Close() = (%d, %v)", n, err)
			}
			if !reconn.closed || reconn.conn != nil || initial.closeCalls != 1 {
				t.Errorf("close state: closed = %v, conn = %v, initial close calls = %d", reconn.closed, reconn.conn, initial.closeCalls)
			}
			if len(dialed) != 1 {
				t.Errorf("dial calls = %d, want 1", len(dialed))
			}
			for i, conn := range dialed {
				if conn.closeCalls != 1 {
					t.Errorf("dialed connection %d closed %d times, want 1", i, conn.closeCalls)
				}
			}
		})
	}
}

func TestNetWriterUnmarshalCaddyfile(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   string
		want    NetWriter
		wantErr bool
	}{
		{
			name:  "address only",
			input: "net localhost:9000",
			want:  NetWriter{Address: "localhost:9000"},
		},
		{
			name: "options",
			input: `net udp/localhost:9000 {
				dial_timeout 2s
				soft_start
			}`,
			want: NetWriter{
				Address:     "udp/localhost:9000",
				DialTimeout: caddy.Duration(2 * time.Second),
				SoftStart:   true,
			},
		},
		{name: "missing address", input: "net", wantErr: true},
		{name: "extra address", input: "net localhost:9000 localhost:9001", wantErr: true},
		{name: "missing timeout", input: "net localhost:9000 {\n dial_timeout\n}", wantErr: true},
		{name: "invalid timeout", input: "net localhost:9000 {\n dial_timeout invalid\n}", wantErr: true},
		{name: "extra timeout argument", input: "net localhost:9000 {\n dial_timeout 2s 3s\n}", wantErr: true},
		{name: "extra soft start argument", input: "net localhost:9000 {\n soft_start true\n}", wantErr: true},
		{name: "unknown option", input: "net localhost:9000 {\n unknown\n}", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var nw NetWriter
			err := nw.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("UnmarshalCaddyfile() = %v, want error = %v", err, tt.wantErr)
			}
			if !tt.wantErr && nw != tt.want {
				t.Errorf("NetWriter = %+v, want %+v", nw, tt.want)
			}
		})
	}
}

func TestNetWriterProvision(t *testing.T) {
	for _, tt := range []struct {
		name    string
		nw      NetWriter
		want    caddy.NetworkAddress
		wantErr bool
	}{
		{
			name: "tcp",
			nw:   NetWriter{Address: "localhost:9000"},
			want: caddy.NetworkAddress{Network: "tcp", Host: "localhost", StartPort: 9000, EndPort: 9000},
		},
		{
			name: "udp with timeout",
			nw:   NetWriter{Address: "udp/localhost:9000", DialTimeout: caddy.Duration(time.Second)},
			want: caddy.NetworkAddress{Network: "udp", Host: "localhost", StartPort: 9000, EndPort: 9000},
		},
		{name: "invalid port", nw: NetWriter{Address: "localhost:invalid"}, wantErr: true},
		{name: "multiple ports", nw: NetWriter{Address: "localhost:9000-9001"}, wantErr: true},
		{name: "negative timeout", nw: NetWriter{Address: "localhost:9000", DialTimeout: -1}, wantErr: true},
		{name: "unknown placeholder", nw: NetWriter{Address: "{unknown_netwriter_host}:9000"}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.nw.Provision(caddy.Context{})
			if (err != nil) != tt.wantErr {
				t.Fatalf("Provision() = %v, want error = %v", err, tt.wantErr)
			}
			if !tt.wantErr && tt.nw.addr != tt.want {
				t.Errorf("address = %+v, want %+v", tt.nw.addr, tt.want)
			}
		})
	}
}
