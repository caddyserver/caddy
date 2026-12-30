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
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// TestStderrLogShowsOriginalEnv checks that the env is logged as it was built,
// although it's only encoded once something is logged, and the client changes
// some variables before that.
func TestStderrLogShowsOriginalEnv(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Read(make([]byte, 64<<10))
		_, _ = conn.Write([]byte("\x01\x07\x00\x01\x00\x08\x00\x00PHP oops" +
			"\x01\x06\x00\x01\x00\x0f\x00\x00Status: 200\r\n\r\n" + "\x01\x03\x00\x01\x00\x08\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00"))
		_, _ = io.Copy(io.Discard, conn)
	}()

	var logs bytes.Buffer
	tr := Transport{
		CaptureStderr: true,
		SplitPath:     []string{".php"},
		logger: zap.New(zapcore.NewCore(
			zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&logs), zapcore.InfoLevel)),
	}
	r := httptest.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/index.php", strings.NewReader("hello"))
	resp, err := tr.RoundTrip(caddyhttp.PrepareRequest(r, caddy.NewReplacer(), nil, &caddyhttp.Server{}))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if out := logs.String(); !strings.Contains(out, "PHP oops") || !strings.Contains(out, `"CONTENT_LENGTH":""`) {
		t.Errorf("expected the stderr output and the original env, got: %s", out)
	}
}

// BenchmarkRoundTrip requests a page over the loopback interface with info level JSON logging.
func BenchmarkRoundTrip(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// the request ends with an empty stdin record
			for n := 0; err == nil && !bytes.HasSuffix(buf[:n], []byte{1, Stdin, 0, 1, 0, 0, 0, 0}); {
				n, err = conn.Read(buf)
			}
			_, _ = conn.Write([]byte("\x01\x06\x00\x01\x00\x20\x00\x00Content-Type: text/html\r\n\r\nhello" + "\x01\x03\x00\x01\x00\x08\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00"))
			_, _ = conn.Read(buf)
			conn.Close()
		}
	}()

	r := httptest.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/index.php?page=2", nil)
	r.Header = http.Header{
		"Accept":            {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"Accept-Encoding":   {"gzip, deflate, br, zstd"},
		"Accept-Language":   {"en-US,en;q=0.5"},
		"Cookie":            {"PHPSESSID=0123456789abcdef0123456789abcdef; theme=dark"},
		"Referer":           {"https://example.com/index.php"},
		"Sec-Fetch-Dest":    {"document"},
		"Sec-Fetch-Mode":    {"navigate"},
		"Sec-Fetch-Site":    {"same-origin"},
		"User-Agent":        {"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
		"X-Forwarded-For":   {"192.0.2.1"},
		"X-Forwarded-Host":  {"example.com"},
		"X-Forwarded-Proto": {"https"},
	}
	r = caddyhttp.PrepareRequest(r, caddy.NewReplacer(), nil, &caddyhttp.Server{})
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	tr := Transport{
		Root:      "/var/www/html",
		SplitPath: []string{".php"},
		logger:    zap.New(zapcore.NewCore(encoder, zapcore.AddSync(io.Discard), zapcore.InfoLevel)),
	}

	b.ReportAllocs()
	for b.Loop() {
		resp, err := tr.RoundTrip(r)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}
