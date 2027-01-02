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

package fileserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestNaturalLess(t *testing.T) {
	// every element must sort before all the ones after it
	sorted := []string{
		"", "0", "00", "1", "1.2", "1.10", "01", "2", "10", "99999999999999999998", "99999999999999999999",
		"report.txt", "report1.txt", "report1a.txt", "report01.txt", "report2.txt", "report10.txt", "reports.txt", "é",
	}
	for i, a := range sorted {
		for j, b := range sorted {
			if actual := naturalLess(a, b); actual != (i < j) {
				t.Errorf("naturalLess(%q, %q): expected %t, got %t", a, b, i < j, actual)
			}
		}
	}
}

func TestBrowseSortMethod(t *testing.T) {
	const natural, lexical = "d3 d10 a2 b", "d10 d3 a2 b"
	for i, tc := range []struct {
		config, query string
		expected      string
		wantErr       bool
	}{
		{expected: natural},
		{config: "lexical", expected: lexical},
		{config: "natural", expected: natural},
		{config: "bogus", wantErr: true},
		{query: "?sort_method=lexical", expected: lexical},
		{config: "lexical", query: "?sort_method=natural", expected: natural},
		{config: "lexical", query: "?sort_method=bogus", expected: lexical},
		{query: "?sort=name", expected: "a2 b d3 d10"},
		{query: "?sort=name&order=desc", expected: "d10 d3 b a2"},
		{query: "?sort=name&sort_method=lexical", expected: "a2 b d10 d3"},
	} {
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		defer cancel()
		fsrv := &FileServer{Browse: &Browse{SortMethod: tc.config}}
		if err := fsrv.Provision(ctx); (err != nil) != tc.wantErr {
			t.Errorf("Test %d: expected error: %t, got: %v", i, tc.wantErr, err)
		}
		if tc.wantErr {
			continue
		}

		listing := &browseTemplateContext{Items: []fileInfo{
			{Name: "b"}, {Name: "d10", IsDir: true}, {Name: "a2"}, {Name: "d3", IsDir: true},
		}}
		fsrv.browseApplyQueryParams(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+tc.query, nil), listing)
		var names []string
		for _, item := range listing.Items {
			names = append(names, item.Name)
		}
		if actual := strings.Join(names, " "); actual != tc.expected {
			t.Errorf("Test %d: expected %s, got %s", i, tc.expected, actual)
		}
	}
}
