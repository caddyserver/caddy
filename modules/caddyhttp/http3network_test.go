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
	"errors"

	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestGetHTTP3NetworkSkipsUnmappedNetwork(t *testing.T) {
	mapped, ok := getHTTP3Network("tcp")
	if !ok || mapped != "udp" {
		t.Fatalf("tcp mapping = %q, %v; want udp, true", mapped, ok)
	}

	mapped, ok = getHTTP3Network("netbird")
	if ok || mapped != "" {
		t.Fatalf("unmapped network = %q, %v; want empty, false", mapped, ok)
	}

	srv := &Server{}
	err := srv.serveHTTP3(caddy.NetworkAddress{Network: "netbird", Host: "127.0.0.1", StartPort: 1, EndPort: 1}, nil)
	if !errors.Is(err, errSkipHTTP3) {
		t.Fatalf("serveHTTP3 error = %v; want errSkipHTTP3", err)
	}
}

func TestGetHTTP3NetworkRegisteredMapping(t *testing.T) {
	const original = "caddytestplugin"
	const h3 = "caddytestplugin3"
	RegisterNetworkHTTP3(original, h3)
	t.Cleanup(func() {
		delete(networkTypesHTTP3, original)
	})

	mapped, ok := getHTTP3Network(original)
	if !ok || mapped != h3 {
		t.Fatalf("registered mapping = %q, %v; want %q, true", mapped, ok, h3)
	}
}
