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
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestBrowsePlainTimeFormat(t *testing.T) {
	root := t.TempDir()
	filename := filepath.Join(root, "example.txt")
	if err := os.WriteFile(filename, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	modTime := time.Date(2024, time.January, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filename, modTime, modTime); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		layout      string
		wantModTime string
	}{
		{
			name:        "default",
			wantModTime: "January 2, 2024 at 03:04:05",
		},
		{
			name:        "custom",
			layout:      "2006-01-02T15:04:05Z07:00",
			wantModTime: "2024-01-02T03:04:05Z",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsrv := FileServer{
				Root: root,
				Browse: &Browse{
					PlainTimeFormat: tc.layout,
				},
			}
			ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
			if err := fsrv.Provision(ctx); err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			req.Header.Set("Accept", "text/plain")
			originalReq := *req
			reqCtx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
			reqCtx = context.WithValue(reqCtx, caddyhttp.OriginalRequestCtxKey, originalReq)
			req = req.WithContext(reqCtx)

			w := httptest.NewRecorder()
			if err := fsrv.ServeHTTP(w, req, nil); err != nil {
				t.Fatal(err)
			}
			if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Fatalf("Content-Type = %q, want %q", got, "text/plain; charset=utf-8")
			}
			if !strings.Contains(w.Body.String(), tc.wantModTime) {
				t.Fatalf("response body does not contain modification time %q:\n%s", tc.wantModTime, w.Body.String())
			}
		})
	}
}

// TestBrowseLayoutPersistence verifies that the layout chosen in the query
// string is kept when navigating through the links of a directory listing.
func TestBrowseLayoutPersistence(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "parent", "current")
	// '#' and '&' check that the query is appended to an escaped link
	if err := os.MkdirAll(filepath.Join(current, "a&b #1"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file.txt", "skipped.txt"} {
		if err := os.WriteFile(filepath.Join(current, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	fsrv := &FileServer{Root: root, Browse: &Browse{}}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := fsrv.Provision(ctx); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		query     string
		wantQuery string // expected on links to other directories
		wantGrid  bool
	}{
		{
			name: "no layout",
		},
		{
			name:      "grid",
			query:     "layout=grid",
			wantQuery: "?layout=grid",
			wantGrid:  true,
		},
		{
			name:      "list",
			query:     "layout=list",
			wantQuery: "?layout=list",
		},
		{
			name:  "sorting and paging without layout",
			query: "sort=name&order=desc&offset=1&limit=2",
		},
		{
			name:      "grid with sorting and paging",
			query:     "sort=name&order=desc&offset=1&limit=2&layout=grid",
			wantQuery: "?layout=grid",
			wantGrid:  true,
		},
		{
			name:      "list with sorting and paging",
			query:     "layout=list&sort=name&order=desc&offset=1&limit=2",
			wantQuery: "?layout=list",
		},
		{
			name:      "unknown layout is not reflected",
			query:     "layout=%22%3E%3Cscript%3E",
			wantQuery: "?layout=list",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageURL := &url.URL{Scheme: "http", Host: "example.com", Path: "/parent/current/", RawQuery: tc.query}
			hrefs, isGrid := browsePage(t, fsrv, pageURL)
			if isGrid != tc.wantGrid {
				t.Fatalf("grid layout = %t, want %t", isGrid, tc.wantGrid)
			}

			var dirLinks, fileLinks []string
			for _, href := range hrefs {
				ref, err := url.Parse(href)
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case ref.IsAbs(): // footer
					continue
				case strings.HasSuffix(ref.Path, ".txt"): // files
					if ref.RawQuery != "" {
						t.Errorf("file link %q unexpectedly carries a query string", href)
					}
					fileLinks = append(fileLinks, href)
					continue
				case ref.Path != "" || ref.RawQuery == "": // all but the sort links
					dirLinks = append(dirLinks, href)
				}

				if _, isGrid := browsePage(t, fsrv, pageURL.ResolveReference(ref)); isGrid != tc.wantGrid {
					t.Errorf("following %q: grid layout = %t, want %t", href, isGrid, tc.wantGrid)
				}
			}

			// links to files never carry the layout
			if !slices.Contains(fileLinks, "./file.txt") {
				t.Errorf("file links = %q, want them to include %q", fileLinks, "./file.txt")
			}

			// breadcrumbs, the "Up" row of the list layout, and directory entries;
			// the empty breadcrumb of the current directory keeps the whole query
			wantLinks := []string{"../../" + tc.wantQuery, "../" + tc.wantQuery, ""}
			if !tc.wantGrid {
				wantLinks = append(wantLinks, ".."+tc.wantQuery)
			}
			wantLinks = append(wantLinks, "./a&b%20%231/"+tc.wantQuery)
			slices.Sort(dirLinks)
			slices.Sort(wantLinks)
			if !slices.Equal(dirLinks, wantLinks) {
				t.Errorf("directory links = %q, want %q", dirLinks, wantLinks)
			}
		})
	}
}

// browsePage renders the HTML listing at pageURL and returns the targets
// of its links and whether it uses the grid layout.
func browsePage(t *testing.T, fsrv *FileServer, pageURL *url.URL) (hrefs []string, isGrid bool) {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, pageURL.String(), nil)
	reqCtx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
	reqCtx = context.WithValue(reqCtx, caddyhttp.OriginalRequestCtxKey, *req)

	w := httptest.NewRecorder()
	if err := fsrv.ServeHTTP(w, req.WithContext(reqCtx), nil); err != nil {
		t.Fatalf("serving %s: %v", pageURL, err)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("serving %s: status %d", pageURL, w.Code)
	}

	doc, err := html.Parse(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	var foundListing bool
	for node := range doc.Descendants() {
		for _, attr := range node.Attr {
			switch {
			case node.Data == "a" && attr.Key == "href":
				hrefs = append(hrefs, attr.Val)
			case node.Data == "div" && attr.Key == "class":
				if classes := strings.Fields(attr.Val); slices.Contains(classes, "listing") {
					foundListing = true
					isGrid = slices.Contains(classes, "grid")
				}
			}
		}
	}
	if !foundListing {
		t.Fatalf("serving %s: no listing in response", pageURL)
	}
	return hrefs, isGrid
}

func TestBrowseCustomTemplateFile(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tplDir := t.TempDir()
	nativePath := filepath.Join(tplDir, "list.html")
	if err := os.WriteFile(nativePath, []byte(`custom:{{len .Items}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name         string
		templateFile string
	}{
		{
			name:         "native path",
			templateFile: nativePath,
		},
		{
			name:         "slash path",
			templateFile: filepath.ToSlash(nativePath),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsrv := FileServer{
				Root: root,
				Browse: &Browse{
					TemplateFile: tc.templateFile,
				},
			}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			if err := fsrv.Provision(ctx); err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			reqCtx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
			reqCtx = context.WithValue(reqCtx, caddyhttp.OriginalRequestCtxKey, *req)
			req = req.WithContext(reqCtx)

			w := httptest.NewRecorder()
			if err := fsrv.ServeHTTP(w, req, nil); err != nil {
				t.Fatalf("ServeHTTP returned error: %v", err)
			}
			if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Fatalf("Content-Type = %q, want %q", got, "text/html; charset=utf-8")
			}
			if got := w.Body.String(); got != "custom:3" {
				t.Fatalf("response body = %q, want %q", got, "custom:3")
			}
		})
	}
}
