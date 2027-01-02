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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

type benchHandler struct{ respond bool }

func (h *benchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next Handler) error {
	if h.respond {
		return nil
	}
	return next.ServeHTTP(w, r)
}

// BenchmarkSubroute serves a request through a site block as adapted from a
// Caddyfile: a host route with a subroute of directives, some with matchers.
func BenchmarkSubroute(b *testing.B) {
	route := func(respond bool, paths ...string) Route {
		route := Route{middleware: []Middleware{wrapMiddleware(caddy.Context{}, &benchHandler{respond})}}
		if len(paths) > 0 {
			m := MatchPath(paths)
			if err := m.Provision(caddy.Context{}); err != nil {
				b.Fatal(err)
			}
			route.MatcherSets = MatcherSets{{&m}}
		}
		return route
	}
	small := RouteList{route(false), route(false), route(true)}
	large := RouteList{route(false)}
	for _, p := range []string{"/a/*", "/b/*", "/c/*", "/d/*", "/e/*", "/f/*", "/g/*", "/h/*", "/i/*", "/j/*"} {
		large = append(large, route(true, p))
	}
	large = append(large, route(true))

	for _, bc := range []struct {
		name   string
		routes RouteList
	}{
		{"3routes", small},
		{"12routes", large},
	} {
		b.Run(bc.name, func(b *testing.B) {
			site := Route{
				MatcherSets: MatcherSets{{&MatchHost{"example.com"}}},
				middleware:  []Middleware{wrapMiddleware(caddy.Context{}, &Subroute{Routes: bc.routes})},
				Terminal:    true,
			}
			handler := RouteList{site}.Compile(emptyHandler)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "https://example.com/blog/post", nil)
			req = PrepareRequest(req, caddy.NewReplacer(), w, &Server{})
			b.ReportAllocs()
			for b.Loop() {
				if err := handler.ServeHTTP(w, req); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkManySites serves a request for the last of many sites.
func BenchmarkManySites(b *testing.B) {
	var routes RouteList
	for i := range 50 {
		routes = append(routes, Route{
			MatcherSets: MatcherSets{{&MatchHost{fmt.Sprintf("site%d.example.com", i)}}},
			Terminal:    true,
		})
	}
	handler := routes.Compile(emptyHandler)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://site49.example.com/", nil)
	req = PrepareRequest(req, caddy.NewReplacer(), w, &Server{})
	b.ReportAllocs()
	for b.Loop() {
		if err := handler.ServeHTTP(w, req); err != nil {
			b.Fatal(err)
		}
	}
}
