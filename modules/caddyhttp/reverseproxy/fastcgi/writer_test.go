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

package fastcgi

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// writesConn answers with an empty page and counts the writes, each a syscall on a real connection.
type writesConn struct {
	net.Conn
	resp   strings.Reader
	writes int
}

func (c *writesConn) Read(p []byte) (int, error)  { return c.resp.Read(p) }
func (c *writesConn) Write(p []byte) (int, error) { c.writes++; return len(p), nil }
func (c *writesConn) Close() error                { return nil }

// onRead calls f before the first read.
type onRead struct {
	io.Reader
	f func()
}

func (r *onRead) Read(p []byte) (int, error) {
	if r.f != nil {
		r.f()
		r.f = nil
	}
	return r.Reader.Read(p)
}

const emptyPage = "\x01\x06\x00\x01\x00\x02\x00\x00\r\n" + "\x01\x03\x00\x01\x00\x08\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00"

func TestRequestWrites(t *testing.T) {
	conn := new(writesConn)
	c := &client{rwc: conn, reqID: 1}

	conn.resp.Reset(emptyPage)
	if _, err := c.Get(map[string]string{}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if conn.writes != 1 {
		t.Errorf("request without a body took %d writes, want 1", conn.writes)
	}

	conn.resp.Reset(emptyPage)
	conn.writes = 0
	body := &onRead{Reader: strings.NewReader("hello"), f: func() {
		if conn.writes != 1 {
			t.Errorf("%d writes before reading the body, want 1", conn.writes)
		}
	}}
	if _, err := c.Post(map[string]string{}, http.MethodPost, "", body, 5); err != nil {
		t.Fatal(err)
	}
	if conn.writes != 2 {
		t.Errorf("request with a body took %d writes, want 2", conn.writes)
	}
}

func BenchmarkRequestWrites(b *testing.B) {
	env := map[string]string{"SCRIPT_FILENAME": "/var/www/html/index.php", "HTTP_USER_AGENT": strings.Repeat("a", 1000)}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		b.Run(method, func(b *testing.B) {
			conn := new(writesConn)
			c := &client{rwc: conn, reqID: 1}
			b.ReportAllocs()
			for b.Loop() {
				conn.resp.Reset(emptyPage)
				var err error
				if method == http.MethodGet {
					_, err = c.Get(env, nil, 0)
				} else {
					body := struct{ io.Reader }{strings.NewReader("hello")} // like the proxy's bodies, not an io.WriterTo
					_, err = c.Post(env, method, "", body, 5)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(conn.writes)/float64(b.N), "writes/op")
		})
	}
}
