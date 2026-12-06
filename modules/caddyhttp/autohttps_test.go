package caddyhttp

import (
	"reflect"
	"testing"
)

func TestHTTPSRRALPNsDefaultProtocols(t *testing.T) {
	srv := &Server{}

	got := httpsRRALPNs(srv)
	want := []string{"h3", "h2", "http/1.1"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected ALPN values: got %v want %v", got, want)
	}
}

func TestHTTPSRRALPNsListenProtocolOverrides(t *testing.T) {
	srv := &Server{
		Protocols: []string{"h1", "h2"},
		ListenProtocols: [][]string{
			{"h1"},
			nil,
			{},
			{"h3", ""},
		},
	}

	got := httpsRRALPNs(srv)
	want := []string{"h3", "h2", "http/1.1"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected ALPN values: got %v want %v", got, want)
	}
}

func TestHTTPSRRALPNsIgnoresH2COnly(t *testing.T) {
	srv := &Server{
		Protocols: []string{"h2c"},
	}

	got := httpsRRALPNs(srv)
	if len(got) != 0 {
		t.Fatalf("unexpected ALPN values: got %v want none", got)
	}
}

func TestMakeRedirRoute(t *testing.T) {
	app := &App{}

	tests := []struct {
		name         string
		redirToPort  uint
		wantLocation string
	}{
		{
			name:         "port zero (e.g. fd/unix socket) omits port",
			redirToPort:  0,
			wantLocation: "https://{http.request.host}{http.request.uri}",
		},
		{
			name:         "default HTTPS port omits port",
			redirToPort:  DefaultHTTPSPort,
			wantLocation: "https://{http.request.host}{http.request.uri}",
		},
		{
			name:         "custom HTTPS port appends port",
			redirToPort:  8443,
			wantLocation: "https://{http.request.host}:8443{http.request.uri}",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			route := app.makeRedirRoute(tc.redirToPort, MatcherSet{})
			if len(route.Handlers) != 1 {
				t.Fatalf("expected 1 handler, got %d", len(route.Handlers))
			}
			sr, ok := route.Handlers[0].(StaticResponse)
			if !ok {
				t.Fatalf("expected StaticResponse handler, got %T", route.Handlers[0])
			}
			got := sr.Headers.Get("Location")
			if got != tc.wantLocation {
				t.Fatalf("Location = %q, want %q", got, tc.wantLocation)
			}
		})
	}
}
