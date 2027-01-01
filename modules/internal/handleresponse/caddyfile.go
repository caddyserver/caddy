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

package handleresponse

import (
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const matcherPrefix = "@"

// Parser parses the Caddyfile options for response handlers:
//
//	@name {
//	    status <code...>
//	    header <field> [<value>]
//	}
//	replace_status [<matcher>] <status_code>
//	handle_response [<matcher>] {
//	    <directives...>
//	}
type Parser struct {
	matchers map[string]caddyhttp.ResponseMatcher
	segments []*caddyfile.Dispenser
}

// ParseOption parses the current option and appends to handlers.
// It returns false if the option isn't one for response handlers.
func (p *Parser) ParseOption(d *caddyfile.Dispenser, handlers *[]caddyhttp.ResponseHandler) (bool, error) {
	if strings.HasPrefix(d.Val(), matcherPrefix) {
		if p.matchers == nil {
			p.matchers = make(map[string]caddyhttp.ResponseMatcher)
		}
		return true, caddyhttp.ParseNamedResponseMatcher(d.NewFromNextSegment(), p.matchers)
	}

	switch d.Val() {
	case "handle_response":
		// parsing the routes needs a httpcaddyfile.Helper, see Finalize
		p.segments = append(p.segments, d.NewFromNextSegment())

	case "replace_status":
		args := d.RemainingArgs()
		if len(args) != 1 && len(args) != 2 {
			return false, d.Errf("must have one or two arguments: an optional response matcher, and a status code")
		}

		responseHandler := caddyhttp.ResponseHandler{}

		if len(args) == 2 {
			if !strings.HasPrefix(args[0], matcherPrefix) {
				return false, d.Errf("must use a named response matcher, starting with '@'")
			}
			foundMatcher, ok := p.matchers[args[0]]
			if !ok {
				return false, d.Errf("no named response matcher defined with name '%s'", args[0][1:])
			}
			responseHandler.Match = &foundMatcher
			responseHandler.StatusCode = caddyhttp.WeakString(args[1])
		} else if len(args) == 1 {
			responseHandler.StatusCode = caddyhttp.WeakString(args[0])
		}

		// make sure there's no block, cause it doesn't make sense
		if nesting := d.Nesting(); d.NextBlock(nesting) {
			return false, d.Errf("cannot define routes for 'replace_status', use 'handle_response' instead.")
		}

		*handlers = append(
			*handlers,
			responseHandler,
		)

	default:
		return false, nil
	}
	return true, nil
}

// Finalize parses the routes of the handle_response
// options and appends them to handlers.
func (p *Parser) Finalize(helper httpcaddyfile.Helper, handlers *[]caddyhttp.ResponseHandler) error {
	for _, d := range p.segments {
		// consume the "handle_response" token
		d.Next()
		args := d.RemainingArgs()

		if len(args) > 1 {
			return d.Errf("too many arguments for 'handle_response': only a single response matcher name is allowed, but got: %s", args)
		}

		var matcher *caddyhttp.ResponseMatcher
		if len(args) == 1 {
			// the first arg should always be a matcher.
			if !strings.HasPrefix(args[0], matcherPrefix) {
				return d.Errf("must use a named response matcher, starting with '@'")
			}

			foundMatcher, ok := p.matchers[args[0]]
			if !ok {
				return d.Errf("no named response matcher defined with name '%s'", args[0][1:])
			}
			matcher = &foundMatcher
		}

		// parse the block as routes
		handler, err := httpcaddyfile.ParseSegmentAsSubroute(helper.WithDispenser(d.NewFromNextSegment()))
		if err != nil {
			return err
		}
		subroute, ok := handler.(*caddyhttp.Subroute)
		if !ok {
			return helper.Errf("segment was not parsed as a subroute")
		}
		*handlers = append(
			*handlers,
			caddyhttp.ResponseHandler{
				Match:  matcher,
				Routes: subroute.Routes,
			},
		)
	}

	// move the handle_response entries without a matcher to the end.
	// we can't use sort.SliceStable because it will reorder the rest of the
	// entries which may be undesirable because we don't have a good
	// heuristic to use for sorting.
	withoutMatchers := []caddyhttp.ResponseHandler{}
	withMatchers := []caddyhttp.ResponseHandler{}
	for _, hr := range *handlers {
		if hr.Match == nil {
			withoutMatchers = append(withoutMatchers, hr)
		} else {
			withMatchers = append(withMatchers, hr)
		}
	}
	*handlers = append(withMatchers, withoutMatchers...)

	// clean up the bits we only needed for adapting
	*p = Parser{}

	return nil
}
