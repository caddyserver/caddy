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
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestInvokeLoop(t *testing.T) {
	invokeLoop := &Invoke{Name: "loop"}
	server := &Server{NamedRoutes: map[string]*Route{
		"loop": {middleware: []Middleware{wrapMiddleware(caddy.Context{}, invokeLoop)}},
	}}
	ctx := context.WithValue(context.Background(), ServerCtxKey, server)
	ctx = context.WithValue(ctx, VarsCtxKey, map[string]any{})
	r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)

	err := invokeLoop.ServeHTTP(httptest.NewRecorder(), r, emptyHandler)
	if err == nil || !strings.Contains(err.Error(), "invokes itself") {
		t.Errorf("expected an error about the loop, got: %v", err)
	}
}
