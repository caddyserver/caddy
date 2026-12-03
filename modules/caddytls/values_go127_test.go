//go:build go1.27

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
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMLKEM1024(t *testing.T) {
	group, ok := SupportedCurves["mlkem1024"]
	if !ok || group != tls.MLKEM1024 {
		t.Fatalf("unexpected MLKEM1024 mapping: %v, present: %v", group, ok)
	}
	for _, g := range defaultCurves {
		if g == group {
			t.Fatal("MLKEM1024 must remain opt-in")
		}
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{group},
	}
	server.StartTLS()
	defer server.Close()

	client := server.Client()
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.MinVersion = tls.VersionTLS13
	transport.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.TLS == nil || response.TLS.CurveID != tls.MLKEM1024 {
		t.Fatalf("unexpected TLS state: %+v", response.TLS)
	}
}
