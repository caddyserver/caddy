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

package proxyprotocol

import (
	"testing"

	goproxy "github.com/pires/go-proxyproto"

	"github.com/caddyserver/caddy/v2"
)

func TestListenerWrapperIPv4MappedIPv6(t *testing.T) {
	pp := &ListenerWrapper{
		Allow:          []string{"10.0.0.0/8"},
		Deny:           []string{"203.0.113.0/24"},
		FallbackPolicy: PolicyIGNORE,
	}
	if err := pp.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	policy, err := pp.policy(goproxy.ConnPolicyOptions{
		Upstream: literalAddr("[::ffff:203.0.113.5]:12345"),
	})
	if err != nil {
		t.Fatalf("policy returned error: %v", err)
	}
	if policy != goproxy.REJECT {
		t.Errorf("expected REJECT for denied IPv4-mapped IPv6, got %v", policy)
	}

	policy, err = pp.policy(goproxy.ConnPolicyOptions{
		Upstream: literalAddr("[::ffff:10.0.0.5]:12345"),
	})
	if err != nil {
		t.Fatalf("policy returned error: %v", err)
	}
	if policy != goproxy.USE {
		t.Errorf("expected USE for allowed IPv4-mapped IPv6, got %v", policy)
	}
}

type literalAddr string

func (literalAddr) Network() string  { return "tcp" }
func (a literalAddr) String() string { return string(a) }
