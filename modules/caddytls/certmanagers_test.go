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

package caddytls

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPCertGetterTimeout(t *testing.T) {
	defer func(original time.Duration) { httpCertGetterClient.Timeout = original }(httpCertGetterClient.Timeout)
	httpCertGetterClient.Timeout = 50 * time.Millisecond

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer server.Close()
	conn, _ := net.Pipe()
	defer conn.Close()

	getter := HTTPCertGetter{URL: server.URL, ctx: t.Context()}
	_, err := getter.GetCertificate(t.Context(), &tls.ClientHelloInfo{ServerName: "example.com", Conn: conn})
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("expected a timeout, got: %v", err)
	}
}
