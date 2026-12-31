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

package reverseproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// BenchmarkHTTPTransportRequestBody sends requests
// with bodies of different sizes to a local backend.
func BenchmarkHTTPTransportRequestBody(b *testing.B) {
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer backend.Close()

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for _, bc := range []struct {
		name string
		size int
	}{
		{"none", 0},
		{"4KiB", 4 << 10},
		{"16KiB", 16 << 10},
		{"64KiB", 64 << 10},
		{"1MiB", 1 << 20},
	} {
		b.Run(bc.name, func(b *testing.B) {
			rt, err := new(HTTPTransport).NewTransport(ctx)
			if err != nil {
				b.Fatal(err)
			}
			defer rt.CloseIdleConnections()
			content := make([]byte, bc.size)

			b.ReportAllocs()
			for b.Loop() {
				var body io.Reader
				if bc.size > 0 {
					// hide the type, because the transport treats in-memory
					// bodies differently from those that come from a client
					body = struct{ io.Reader }{bytes.NewReader(content)}
				}
				req, err := http.NewRequest(http.MethodPost, backend.URL, body)
				if err != nil {
					b.Fatal(err)
				}
				req.ContentLength = int64(bc.size)
				resp, err := rt.RoundTrip(req)
				if err != nil {
					b.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	}
}
