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
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// bodyHandler is a test caddyhttp.Handler that writes a fixed payload and
// returns OK.
type bodyHandler struct{ body []byte }

func (h bodyHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) error {
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(h.body)
	return err
}

// TestLogAppendResponseBodyConcurrent drives many concurrent log_append calls
// with the {http.response.body} placeholder. The handler shares one
// sync.Pool of response body buffers, and a buffer returned without being
// reset would carry one request's response into another that picked it up
// from the pool. Each goroutine writes a distinct payload and checks that
// the client response holds exactly that request's bytes, with no foreign
// bytes appended or prepended.
func TestLogAppendResponseBodyConcurrent(t *testing.T) {
	h := LogAppend{Key: "body", Value: placeholderResponseBody}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			payload := bytes.Repeat([]byte{byte('A' + g)}, 4096)
			for i := range 20 {
				rr := httptest.NewRecorder()
				req := caddyhttp.PrepareRequest(
					httptest.NewRequest(http.MethodGet, "/", nil),
					caddy.NewReplacer(), rr, &caddyhttp.Server{},
				)
				if err := h.ServeHTTP(rr, req, bodyHandler{body: payload}); err != nil {
					t.Errorf("g=%d i=%d ServeHTTP() err = %v", g, i, err)
					return
				}
				if got := rr.Body.Bytes(); !bytes.Equal(got, payload) {
					t.Errorf("g=%d i=%d response body (len=%d) did not match payload (len=%d)",
						g, i, len(got), len(payload))
					return
				}
			}
		})
	}
	wg.Wait()
}

// BenchmarkLogAppendResponseBody exercises the response-body placeholder path
// and reports allocations so a regression that stops using the pool shows up.
func BenchmarkLogAppendResponseBody(b *testing.B) {
	h := LogAppend{Key: "body", Value: placeholderResponseBody}
	payload := bytes.Repeat([]byte{'x'}, 4096)
	handler := bodyHandler{body: payload}

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		rr := httptest.NewRecorder()
		req := caddyhttp.PrepareRequest(
			httptest.NewRequest(http.MethodGet, "/", nil),
			caddy.NewReplacer(), rr, &caddyhttp.Server{},
		)
		if err := h.ServeHTTP(rr, req, handler); err != nil {
			b.Fatal(err)
		}
	}
}
