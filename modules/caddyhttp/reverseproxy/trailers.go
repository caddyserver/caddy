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

package reverseproxy

import (
	"net/http"
	"net/textproto"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
)

// dropTrailer returns true if a trailer field must not be forwarded in
// either direction. A sender must not generate trailers with fields for
// message framing, routing, authentication, request modifiers, response
// control or content format (RFC 9110 section 6.5.1), since a recipient
// may merge them into the header section after it was checked. The same
// goes for hop-by-hop fields, and for those which tell who the client is.
// The signature is that of the predicate for [maps.DeleteFunc].
func dropTrailer(name string, _ []string) bool {
	name = textproto.CanonicalMIMEHeaderKey(name)
	switch name {
	case "Cookie", "Set-Cookie", "Forwarded":
		return true
	}
	return !httpguts.ValidTrailerHeader(name) ||
		strings.HasPrefix(name, "X-Forwarded-") ||
		slices.Contains(hopHeaders, name)
}

// trailerFilter decides which trailers of a request are forwarded. Trailers
// arrive after the header section was sanitized, so without it, a client
// could use them to send the upstream what it can't send as headers.
type trailerFilter struct {
	// folded names (see foldFieldName) which are in the header section,
	// or which its Connection header declares to be hop-by-hop, or
	// which are set by our own header operations
	headers map[string]struct{}

	// removes the fields that are configured to not reach the upstream
	deleteOps *headers.HeaderOps
	repl      *caddy.Replacer
}

// newRequestTrailerFilter returns the filter for the trailers of req, which
// must still have its original hop-by-hop headers.
func (h *Handler) newRequestTrailerFilter(req *http.Request, repl *caddy.Replacer) trailerFilter {
	// Avoid the work for most requests, which can't have trailers: HTTP/1
	// needs chunked framing for them, and HTTP/2 needs them to be announced.
	if req.ContentLength >= 0 && len(req.Trailer) == 0 && req.ProtoMajor < 3 {
		return trailerFilter{}
	}
	f := trailerFilter{headers: make(map[string]struct{}, len(req.Header)), repl: repl}
	for name := range req.Header {
		f.headers[foldFieldName(name)] = struct{}{}
	}
	for _, field := range req.Header["Connection"] {
		for name := range strings.SplitSeq(field, ",") {
			f.headers[foldFieldName(textproto.TrimString(name))] = struct{}{}
		}
	}
	deletes, _ := caddyhttp.GetVar(req.Context(), headers.DeletedFieldsVarKey).([]string)
	if h.Headers != nil && h.Headers.Request != nil {
		ops := h.Headers.Request
		for _, fields := range []http.Header{ops.Add, ops.Set} {
			for name := range fields {
				f.headers[foldFieldName(repl.ReplaceKnown(name, ""))] = struct{}{}
			}
		}
		deletes = slices.Concat(deletes, ops.Delete)
	}
	if len(deletes) > 0 {
		f.deleteOps = &headers.HeaderOps{Delete: deletes}
	}
	return f
}

// drop returns true if the trailer must not be forwarded to the upstream.
func (f trailerFilter) drop(name string, values []string) bool {
	if dropTrailer(name, values) {
		return true
	}
	// the server drops such headers (unless they are expected), because
	// CGI-like upstreams can't tell them from the name with hyphens
	if strings.ContainsAny(name, "_.") {
		return true
	}
	// a trailer must not add to or replace what is in the header section,
	// which may have been set by us (e.g. by forward_auth)
	if _, ok := f.headers[foldFieldName(name)]; ok {
		return true
	}
	if f.deleteOps == nil {
		return false
	}
	field := http.Header{textproto.CanonicalMIMEHeaderKey(name): nil}
	f.deleteOps.ApplyTo(field, f.repl)
	return len(field) == 0
}

// foldFieldName returns the same value for all the field names
// that a CGI-like upstream can't tell apart.
func foldFieldName(name string) string {
	return fieldNameFolder.Replace(strings.ToLower(name))
}

var fieldNameFolder = strings.NewReplacer("_", "-", ".", "-")
