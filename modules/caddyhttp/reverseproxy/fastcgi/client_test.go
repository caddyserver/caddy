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
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestLargeRequests checks that params and bodies arrive
// unchanged, also if they don't fit in one record or buffer.
func TestLargeRequests(t *testing.T) {
	addr := fcgiBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hash := sha256.New()
		n, err := io.Copy(hash, r.Body)
		fmt.Fprintf(w, "%d bytes, %x, %v, %d", n, hash.Sum(nil), err, len(r.Header.Get("X-Long")))
	}))

	for _, tc := range []struct{ headerSize, bodySize int }{
		{0, 0},
		{0, 1},
		{0, maxWrite - 1},
		{0, maxWrite},
		{0, maxWrite + 1},
		{0, 5_000_000},
		{10_000, 1}, // more than connWriterPool's buffers hold
	} {
		body := make([]byte, tc.bodySize)
		_, _ = rand.NewChaCha8([32]byte{}).Read(body)
		req := httptest.NewRequest(http.MethodPost, "http://example.com/index.php", bytes.NewReader(body))
		req.Header.Set("X-Long", strings.Repeat("a", tc.headerSize))

		res, err := fcgiRoundTrip(t, addr, req)
		if err != nil {
			t.Fatalf("header %d, body %d: %v", tc.headerSize, tc.bodySize, err)
		}
		got, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("header %d, body %d: %v", tc.headerSize, tc.bodySize, err)
		}
		if want := fmt.Sprintf("%d bytes, %x, <nil>, %d", tc.bodySize, sha256.Sum256(body), tc.headerSize); string(got) != want {
			t.Errorf("header %d, body %d: got %s, want %s", tc.headerSize, tc.bodySize, got, want)
		}
	}
}
