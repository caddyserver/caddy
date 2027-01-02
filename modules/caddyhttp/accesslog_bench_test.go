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

package caddyhttp_test

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/logging"
)

func init() {
	caddy.RegisterModule(benchLogWriter{})
}

// benchLogWriter discards logs. Unlike the discard writer module, the
// log's core is not replaced with a no-op, so entries are encoded.
type benchLogWriter struct{}

func (benchLogWriter) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.logging.writers.bench_discard",
		New: func() caddy.Module { return new(benchLogWriter) },
	}
}
func (benchLogWriter) String() string                      { return "bench_discard" }
func (benchLogWriter) WriterKey() string                   { return "bench_discard" }
func (benchLogWriter) OpenWriter() (io.WriteCloser, error) { return nopWriteCloser{}, nil }

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }

type benchResponseWriter struct{ header http.Header }

func (w *benchResponseWriter) Header() http.Header              { return w.header }
func (w *benchResponseWriter) Write(p []byte) (int, error)      { return len(p), nil }
func (w *benchResponseWriter) WriteHeader(int)                  {}
func (w *benchResponseWriter) SetReadDeadline(time.Time) error  { return nil }
func (w *benchResponseWriter) SetWriteDeadline(time.Time) error { return nil }

// BenchmarkServerAccessLog serves whole requests with the logging configs
// that the Caddyfile adapter produces.
func BenchmarkServerAccessLog(b *testing.B) {
	const (
		plain = `"default": {"writer": {"output": "bench_discard"}}`
		// a site with its own log is excluded from the default log
		perSite = `"default": {"writer": {"output": "bench_discard"}, "exclude": ["http.log.access.log0"]},
			"log0": {"writer": {"output": "bench_discard"}, "include": ["http.log.access.log0"]%s}`
		names = `{"logger_names": {"www.example.com": ["log0"]}}`
	)
	const notFound = `{"handler": "error", "status_code": 404}`
	const hello = `{"handler": "static_response", "body": "Hello, world!"}`
	for _, bc := range []struct{ name, logging, server, handle string }{
		{"off", plain, `null`, hello},
		{"off_404", plain, `null`, notFound},
		{"default", plain, `{}`, hello},
		{"persite", fmt.Sprintf(perSite, ""), names, hello},
		{"persite_404", fmt.Sprintf(perSite, ""), names, notFound},
		{"sampled", fmt.Sprintf(perSite, `, "sampling": {"interval": 1000000000, "first": 1, "thereafter": 100000}`), names, hello},
		{"filtered", fmt.Sprintf(perSite, `, "encoder": {"format": "filter", "fields": {
			"request>remote_ip": {"filter": "ip_mask", "ipv4_cidr": 24}, "request>headers>Referer": {"filter": "delete"}}}`), names, hello},
		{"append_encoder", fmt.Sprintf(perSite, `, "encoder": {"format": "append", "fields": {"node": "web-1"}}`), names, hello},
	} {
		b.Run(bc.name, func(b *testing.B) {
			var cfg caddy.Config
			err := json.Unmarshal([]byte(`{
				"logging": {"logs": {`+bc.logging+`}},
				"apps": {"http": {"servers": {"srv0": {
					"listen": [":9080"], "automatic_https": {"disable": true},
					"routes": [{"handle": [`+bc.handle+`]}],
					"logs": `+bc.server+`
				}}}}
			}`), &cfg)
			if err != nil {
				b.Fatal(err)
			}
			ctx, err := caddy.ProvisionContext(&cfg)
			if err != nil {
				b.Fatal(err)
			}
			app, err := ctx.App("http")
			if err != nil {
				b.Fatal(err)
			}
			srv := app.(*caddyhttp.App).Servers["srv0"]

			req := httptest.NewRequest(http.MethodGet, "https://www.example.com:9443/index.html?a=b", nil)
			req.RemoteAddr = "203.0.113.7:51234"
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: "www.example.com"}
			req.Header = http.Header{
				"Accept":             {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
				"Accept-Encoding":    {"gzip, deflate, br, zstd"},
				"Accept-Language":    {"en-US,en;q=0.5"},
				"Cookie":             {"session=0123456789abcdef"},
				"Priority":           {"u=0, i"},
				"Referer":            {"https://www.example.com/"},
				"Sec-Ch-Ua-Platform": {`"Linux"`},
				"Sec-Fetch-Dest":     {"document"},
				"Sec-Fetch-Mode":     {"navigate"},
				"Sec-Fetch-Site":     {"same-origin"},
				"User-Agent":         {"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
			}
			w := &benchResponseWriter{header: make(http.Header)}

			b.ReportAllocs()
			for b.Loop() {
				clear(w.header)
				r := *req
				srv.ServeHTTP(w, &r)
			}
		})
	}
}
