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
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// writeName is a handler that appends its name to
// the response, which shows the handlers that ran.
type writeName string

func (name writeName) ServeHTTP(w http.ResponseWriter, r *http.Request, next Handler) error {
	_, _ = io.WriteString(w, string(name))
	return next.ServeHTTP(w, r)
}

// TestCompiledRoutesAreShared ensures that requests served by the same
// compiled chain at the same time don't affect which handlers each other
// run. It is most useful with the race detector.
func TestCompiledRoutesAreShared(t *testing.T) {
	handler := func(name string) []Middleware {
		return []Middleware{wrapMiddleware(caddy.Context{}, writeName(name))}
	}
	match := func(path string) MatcherSets { return MatcherSets{{&MatchPath{path}}} }

	inner := RouteList{
		{middleware: handler("1")},
		{MatcherSets: match("/a"), middleware: handler("2"), Group: "g"},
		{MatcherSets: match("/a*"), middleware: handler("3"), Group: "g"},
		{MatcherSets: match("/b"), middleware: handler("4"), Terminal: true},
		{middleware: handler("5")},
	}
	chain := RouteList{
		{middleware: []Middleware{wrapMiddleware(caddy.Context{}, &Subroute{Routes: inner})}},
		{middleware: handler("6")},
	}.Compile(emptyHandler)

	var wg sync.WaitGroup
	for path, expected := range map[string]string{
		"/a":  "1256",
		"/a2": "1356",
		"/b":  "14",
		"/c":  "156",
	} {
		for range 4 {
			wg.Go(func() {
				for range 50 {
					w := httptest.NewRecorder()
					r := httptest.NewRequest(http.MethodGet, path, nil)
					r = PrepareRequest(r, caddy.NewReplacer(), w, &Server{})
					if err := chain.ServeHTTP(w, r); err != nil {
						t.Errorf("%s: %v", path, err)
					}
					if actual := w.Body.String(); actual != expected {
						t.Errorf("%s: expected handlers %s to run, got %s", path, expected, actual)
						return
					}
				}
			})
		}
	}
	wg.Wait()
}
