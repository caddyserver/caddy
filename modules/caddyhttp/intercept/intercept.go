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

package intercept

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/internal/handleresponse"
)

func init() {
	caddy.RegisterModule(Intercept{})
	httpcaddyfile.RegisterHandlerDirective("intercept", parseCaddyfile)
}

// Intercept is a middleware that intercepts then replaces or modifies the original response.
// It can, for instance, be used to implement X-Sendfile/X-Accel-Redirect-like features
// when using modules like FrankenPHP or Caddy Snake.
//
// EXPERIMENTAL: Subject to change or removal.
type Intercept struct {
	// List of handlers and their associated matchers to evaluate
	// after successful response generation.
	// The first handler that matches the original response will
	// be invoked. If the route writes no response, the original status
	// and body are forwarded with the modified headers. Otherwise, the
	// route owns the response, and representation headers (such as ETag and
	// Content-Encoding) that it did not set are discarded, except
	// Content-Type. Use copy_response_headers to retain those headers, or
	// copy_response to forward the original body.
	//
	// Three new placeholders are available in this handler chain:
	// - `{http.intercept.status_code}` The status code from the response
	// - `{http.intercept.header.*}` The headers from the response
	HandleResponse []caddyhttp.ResponseHandler `json:"handle_response,omitempty"`

	// Parses handle_response and replace_status while adapting a Caddyfile
	responseParser handleresponse.Parser

	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
//
// EXPERIMENTAL: Subject to change or removal.
func (Intercept) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.intercept",
		New: func() caddy.Module { return new(Intercept) },
	}
}

// Provision ensures that i is set up properly before use.
//
// EXPERIMENTAL: Subject to change or removal.
func (irh *Intercept) Provision(ctx caddy.Context) error {
	// set up any response routes
	for i, rh := range irh.HandleResponse {
		err := rh.Provision(ctx)
		if err != nil {
			return fmt.Errorf("provisioning response handler %d: %w", i, err)
		}
	}

	irh.logger = ctx.Logger()

	return nil
}

var bufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// EXPERIMENTAL: Subject to change or removal.
type interceptedResponseHandler struct {
	caddyhttp.ResponseRecorder
	replacer     *caddy.Replacer
	handler      caddyhttp.ResponseHandler
	handlerIndex int
	statusCode   int
}

// EXPERIMENTAL: Subject to change or removal.
func (irh interceptedResponseHandler) Unwrap() http.ResponseWriter {
	return irh.ResponseRecorder
}

// EXPERIMENTAL: Subject to change or removal.
func (ir Intercept) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer bufPool.Put(buf)

	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	rec := interceptedResponseHandler{replacer: repl}
	rec.ResponseRecorder = caddyhttp.NewResponseRecorder(w, buf, func(status int, header http.Header) bool {
		// see if any response handler is configured for this original response
		for i, rh := range ir.HandleResponse {
			if rh.Match != nil && !rh.Match.Match(status, header) {
				continue
			}
			rec.handler = rh
			rec.handlerIndex = i

			// if configured to only change the status code,
			// buffer the response so we can substitute the status
			if statusCodeStr := rh.StatusCode.String(); statusCodeStr != "" {
				sc, err := strconv.Atoi(repl.ReplaceAll(statusCodeStr, ""))
				if err != nil {
					rec.statusCode = http.StatusInternalServerError
				} else {
					rec.statusCode = sc
				}

				return true
			}

			return rec.statusCode == 0
		}

		return false
	})

	preInterceptHeaders := w.Header().Clone()
	if err := next.ServeHTTP(rec, r); err != nil {
		return err
	}

	// a handler that writes nothing results in an empty 200 response,
	// so match it like any other response
	if rec.Status() == 0 {
		rec.WriteHeader(http.StatusOK)
	}
	if !rec.Buffered() {
		return nil
	}

	// set up the replacer so that parts of the original response can be
	// used for routing decisions
	for field, value := range rec.Header() {
		repl.Set("http.intercept.header."+field, strings.Join(value, ","))
	}
	repl.Set("http.intercept.status_code", rec.Status())

	if c := ir.logger.Check(zapcore.DebugLevel, "handling response"); c != nil {
		c.Write(zap.Int("handler", rec.handlerIndex))
	}

	// replace_status only: no routes to execute, just substitute status and write body
	if rec.handler.Routes == nil {
		status := rec.statusCode
		if status == 0 {
			status = rec.Status()
		}
		if status == http.StatusNoContent {
			w.Header().Del("Content-Length")
		}
		return writeBuffered(w, status, buf)
	}

	interceptedHeaders := w.Header().Clone()
	writer := &responseWriter{
		ResponseWriterWrapper: &caddyhttp.ResponseWriterWrapper{ResponseWriter: w},
		header:                maps.Clone(w.Header()),
		before:                preInterceptHeaders,
		intercepted:           interceptedHeaders,
		inherited:             maps.Clone(w.Header()),
	}
	// A route's response middleware may buffer until its next handler returns.
	// Restore trailers after the entire route has finished writing the body.
	defer func() {
		if len(writer.trailers) > 0 {
			maps.Copy(w.Header(), writer.trailers)
		}
	}()
	original := &handleresponse.Response{
		StatusCode: rec.Status(),
		Header: func() http.Header {
			// the trailers only belong to the original body
			h := interceptedHeaders.Clone()
			detachTrailers(h)
			h.Del("Trailer")
			return h
		},
		Write: func(rw http.ResponseWriter, _ *http.Request, status int) error {
			return writer.writeResponse(rw, status, buf)
		},
	}
	fallback := caddyhttp.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) error {
		if writer.committed {
			return nil
		}
		return writer.writeResponse(rw, rec.Status(), buf)
	})
	r = handleresponse.WithResponse(r, original)
	if err := rec.handler.Routes.Compile(fallback).ServeHTTP(writer, r); err != nil {
		if !writer.committed {
			// keep the route's headers, such as WWW-Authenticate,
			// but the error response has its own body
			writer.removeOriginalHeaders()
			writer.removeInheritedHeader("Content-Type")
			replaceHeaders(w.Header(), writer.header)
		}
		return err
	}

	// A handler may return without producing output or calling next.
	return fallback.ServeHTTP(writer, r)
}

// UnmarshalCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	intercept [<matcher>] {
//	    # intercept original responses
//	    @name {
//	        status <code...>
//	        header <field> [<value>]
//	    }
//	    replace_status [<matcher>] <status_code>
//	    handle_response [<matcher>] {
//	        <directives...>
//	    }
//	}
//
// The FinalizeUnmarshalCaddyfile method should be called after this
// to finalize parsing of "handle_response" blocks, if possible.
//
// EXPERIMENTAL: Subject to change or removal.
func (i *Intercept) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume the directive name
	if d.NextArg() {
		return d.Errf("unexpected argument '%s'; options must be in a block", d.Val())
	}
	for d.NextBlock(0) {
		// named response matchers, handle_response and replace_status
		if ok, err := i.responseParser.ParseOption(d, &i.HandleResponse); err != nil {
			return err
		} else if ok {
			continue
		}

		switch d.Val() {
		default:
			return d.Errf("unrecognized subdirective %s", d.Val())
		}
	}

	return nil
}

// FinalizeUnmarshalCaddyfile finalizes the Caddyfile parsing which
// requires having an httpcaddyfile.Helper to function, to parse subroutes.
//
// EXPERIMENTAL: Subject to change or removal.
func (i *Intercept) FinalizeUnmarshalCaddyfile(helper httpcaddyfile.Helper) error {
	return i.responseParser.Finalize(helper, &i.HandleResponse)
}

func parseCaddyfile(helper httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var ir Intercept
	if err := ir.UnmarshalCaddyfile(helper.Dispenser); err != nil {
		return nil, err
	}

	if err := ir.FinalizeUnmarshalCaddyfile(helper); err != nil {
		return nil, err
	}

	return ir, nil
}

// Interface guards
var (
	_ caddy.Provisioner           = (*Intercept)(nil)
	_ caddyfile.Unmarshaler       = (*Intercept)(nil)
	_ caddyhttp.MiddlewareHandler = (*Intercept)(nil)
)
