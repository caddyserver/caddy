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

// Package handleresponse has what reverse_proxy and intercept share
// to run handle_response routes.
package handleresponse

import (
	"context"
	"net/http"

	"github.com/caddyserver/caddy/v2"
)

// Response is the original response in a handle_response route.
type Response struct {
	StatusCode int

	// Header returns a copy of the headers that may be copied
	// to the response of the route.
	Header func() http.Header

	// Write sends the original response with the given status code.
	Write func(w http.ResponseWriter, r *http.Request, status int) error
}

const responseCtxKey caddy.CtxKey = "handle_response_original"

// WithResponse returns r with the original response for copy_response and
// copy_response_headers. If resp is nil, they can't be used.
func WithResponse(r *http.Request, resp *Response) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), responseCtxKey, resp))
}

// FromRequest returns the original response if r is
// in a handle_response route, or nil.
func FromRequest(r *http.Request) *Response {
	resp, _ := r.Context().Value(responseCtxKey).(*Response)
	return resp
}
