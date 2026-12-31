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
	"maps"
	"net/http"

	"github.com/caddyserver/caddy/v2"
)

func init() {
	caddy.RegisterModule(Invoke{})
}

// Invoke implements a handler that compiles and executes a
// named route that was defined on the server.
//
// EXPERIMENTAL: Subject to change or removal.
type Invoke struct {
	// Name is the key of the named route to execute
	Name string `json:"name,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (Invoke) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.invoke",
		New: func() caddy.Module { return new(Invoke) },
	}
}

func (invoke *Invoke) ServeHTTP(w http.ResponseWriter, r *http.Request, next Handler) error {
	server := r.Context().Value(ServerCtxKey).(*Server)
	route, ok := server.NamedRoutes[invoke.Name]
	if !ok {
		return fmt.Errorf("invoke: route '%s' not found", invoke.Name)
	}

	// a route that keeps invoking itself would overflow the
	// stack, which can't be recovered from and ends the process
	count, _ := GetVar(r.Context(), invokeCountVar).(int)
	if count >= maxInvokes {
		return Error(http.StatusInternalServerError,
			fmt.Errorf("invoke: route '%s' not run after %d invocations in one request; check whether it invokes itself", invoke.Name, count))
	}
	SetVar(r.Context(), invokeCountVar, count+1)

	// a named route can be invoked more than once per request, so the
	// groups satisfied by an earlier invocation must not affect this one
	groups, _ := r.Context().Value(routeGroupCtxKey).(map[string]struct{})
	outer := maps.Clone(groups)
	clear(groups)

	return route.Compile(HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		clear(groups)
		maps.Copy(groups, outer)
		return next.ServeHTTP(w, r)
	})).ServeHTTP(w, r)
}

const (
	invokeCountVar = "http.handlers.invoke.count" // unlikely to collide with a var set in the config
	maxInvokes     = 1000
)

// Interface guards
var (
	_ MiddlewareHandler = (*Invoke)(nil)
)
