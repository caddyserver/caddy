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
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIPv4MappedIPv6TrustedProxies(t *testing.T) {
	privatePrefix := netip.MustParsePrefix("10.0.0.0/8")

	t.Run("remote addr is IPv4-mapped IPv6", func(t *testing.T) {
		server := &Server{
			trustedProxies:  &StaticIPRange{ranges: []netip.Prefix{privatePrefix}},
			ClientIPHeaders: []string{"X-Forwarded-For"},
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "[::ffff:10.0.0.1]:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.5")

		trusted, clientIP := determineTrustedProxy(req, server)
		assert.True(t, trusted)
		assert.Equal(t, "203.0.113.5", clientIP)
	})

	t.Run("left-most X-Forwarded-For IPv4-mapped IPv6 is unmapped", func(t *testing.T) {
		server := &Server{
			trustedProxies:  &StaticIPRange{ranges: []netip.Prefix{privatePrefix}},
			ClientIPHeaders: []string{"X-Forwarded-For"},
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:12345"
		req.Header.Set("X-Forwarded-For", "::ffff:203.0.113.5")

		trusted, clientIP := determineTrustedProxy(req, server)
		assert.True(t, trusted)
		assert.Equal(t, "203.0.113.5", clientIP)
	})

	t.Run("strict right-to-left strips IPv4-mapped trusted proxy", func(t *testing.T) {
		server := &Server{
			trustedProxies:       &StaticIPRange{ranges: []netip.Prefix{privatePrefix}},
			ClientIPHeaders:      []string{"X-Forwarded-For"},
			TrustedProxiesStrict: 1,
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:12345"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, ::ffff:203.0.113.5, ::ffff:10.0.0.2")

		trusted, clientIP := determineTrustedProxy(req, server)
		assert.True(t, trusted)
		assert.Equal(t, "203.0.113.5", clientIP)
	})

	t.Run("CIDRExpressionToPrefix unmaps IPv4-mapped IPv6", func(t *testing.T) {
		p1, err := CIDRExpressionToPrefix("::ffff:10.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("10.0.0.1/32"), p1)

		p2, err := CIDRExpressionToPrefix("::ffff:10.0.0.0/104")
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("10.0.0.0/8"), p2)

		// must not become 0.0.0.0/0
		p3, err := CIDRExpressionToPrefix("::ffff:0:0/96")
		require.NoError(t, err)
		assert.False(t, p3.Contains(netip.MustParseAddr("203.0.113.5")))
	})
}

func TestIPv4MappedIPv6Matchers(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	t.Run("remote_ip matches IPv4-mapped IPv6 against IPv4 range", func(t *testing.T) {
		m := MatchRemoteIP{Ranges: []string{"203.0.113.0/24"}}
		require.NoError(t, m.Provision(ctx))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "[::ffff:203.0.113.5]:44321"
		matched, err := m.MatchWithError(req)
		require.NoError(t, err)
		assert.True(t, matched)
	})

	t.Run("client_ip matches IPv4-mapped IPv6 against IPv4 range", func(t *testing.T) {
		m := MatchClientIP{Ranges: []string{"203.0.113.5"}}
		require.NoError(t, m.Provision(ctx))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		vars := map[string]any{ClientIPVarKey: "::ffff:203.0.113.5"}
		req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, vars))

		matched, err := m.MatchWithError(req)
		require.NoError(t, err)
		assert.True(t, matched)
	})

	t.Run("client_ip with IPv4-mapped prefix matches plain IPv4", func(t *testing.T) {
		m := MatchClientIP{Ranges: []string{"::ffff:10.0.0.0/104"}}
		require.NoError(t, m.Provision(ctx))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		vars := map[string]any{ClientIPVarKey: "10.1.2.3"}
		req = req.WithContext(context.WithValue(req.Context(), VarsCtxKey, vars))

		matched, err := m.MatchWithError(req)
		require.NoError(t, err)
		assert.True(t, matched)
	})
}
