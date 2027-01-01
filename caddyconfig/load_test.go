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

package caddyconfig

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// failingAdapter is a config adapter that always fails to adapt.
type failingAdapter struct{}

func (failingAdapter) Adapt([]byte, map[string]any) ([]byte, []Warning, error) {
	return nil, nil, errors.New("bad config")
}

// withTestAdapters replaces the registered config adapters for
// the duration of the test.
func withTestAdapters(t *testing.T, adapters map[string]Adapter) {
	t.Helper()
	saved := configAdapters
	configAdapters = adapters
	t.Cleanup(func() { configAdapters = saved })
}

func TestAcceptedConfigTypes(t *testing.T) {
	for i, tc := range []struct {
		adapters map[string]Adapter
		expected string
	}{
		{
			adapters: map[string]Adapter{},
			expected: "application/json",
		},
		{
			adapters: map[string]Adapter{"zeta": failingAdapter{}, "caddyfile": failingAdapter{}},
			expected: "application/json, text/caddyfile, text/zeta",
		},
	} {
		withTestAdapters(t, tc.adapters)
		if actual := acceptedConfigTypes(); actual != tc.expected {
			t.Errorf("Test %d: expected %q, got %q", i, tc.expected, actual)
		}
	}
}

func TestLoadAndAdaptAcceptHeader(t *testing.T) {
	withTestAdapters(t, map[string]Adapter{"failing": failingAdapter{}})
	const accept = "application/json, text/failing"

	al := adminLoad{}
	for i, tc := range []struct {
		handler     func(http.ResponseWriter, *http.Request) error
		method      string
		contentType string
		wantStatus  int // 0 means the handler must not return an error
		wantAccept  string
	}{
		// HEAD /load reports the accepted types and loads nothing
		{handler: al.handleLoad, method: http.MethodHead, wantAccept: accept},
		// an unknown adapter name is advertised against
		{handler: al.handleLoad, method: http.MethodPost, contentType: "text/nope", wantStatus: http.StatusUnsupportedMediaType, wantAccept: accept},
		{handler: al.handleAdapt, method: http.MethodPost, contentType: "text/nope", wantStatus: http.StatusUnsupportedMediaType, wantAccept: accept},
		// so is a Content-Type with no subtype
		{handler: al.handleLoad, method: http.MethodPost, contentType: "nope", wantStatus: http.StatusUnsupportedMediaType, wantAccept: accept},
		// a known adapter that fails on the config is not a Content-Type problem
		{handler: al.handleLoad, method: http.MethodPost, contentType: "text/failing", wantStatus: http.StatusBadRequest},
		{handler: al.handleAdapt, method: http.MethodPost, contentType: "text/failing", wantStatus: http.StatusBadRequest},
		// other methods are still rejected
		{handler: al.handleLoad, method: http.MethodGet, wantStatus: http.StatusMethodNotAllowed},
		{handler: al.handleAdapt, method: http.MethodHead, wantStatus: http.StatusMethodNotAllowed},
	} {
		req := httptest.NewRequest(tc.method, "/load", strings.NewReader("config"))
		if tc.contentType != "" {
			req.Header.Set("Content-Type", tc.contentType)
		}
		rec := httptest.NewRecorder()

		err := tc.handler(rec, req)

		if tc.wantStatus == 0 {
			if err != nil {
				t.Errorf("Test %d: unexpected error: %v", i, err)
			}
		} else {
			var apiErr caddy.APIError
			if !errors.As(err, &apiErr) {
				t.Errorf("Test %d: expected caddy.APIError, got %T: %v", i, err, err)
			} else if apiErr.HTTPStatus != tc.wantStatus {
				t.Errorf("Test %d: expected status %d, got %d", i, tc.wantStatus, apiErr.HTTPStatus)
			}
		}
		if actual := rec.Header().Get("Accept"); actual != tc.wantAccept {
			t.Errorf("Test %d: expected Accept %q, got %q", i, tc.wantAccept, actual)
		}
	}
}
