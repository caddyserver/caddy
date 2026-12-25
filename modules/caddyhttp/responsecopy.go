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
	"net/http"

	"github.com/caddyserver/caddy/v2"
)

// ResponseCopyCtxKey is the request context key for the active handle_response route.
const ResponseCopyCtxKey caddy.CtxKey = "http_response_copy_context"

// ResponseCopyContext provides the original response to copy_response handlers.
type ResponseCopyContext struct {
	Header       http.Header
	StatusCode   int
	CopyResponse func(http.ResponseWriter, *http.Request, int) error

	// HeadersInherited indicates that the route begins with the original headers.
	HeadersInherited bool
	// CopiedHeaders records the canonical names of explicitly copied headers.
	CopiedHeaders map[string]struct{}
}
