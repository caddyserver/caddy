package encode

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func BenchmarkOpenResponseWriter(b *testing.B) {
	enc := new(Encode)
	for b.Loop() {
		enc.openResponseWriter("test", nil, false)
	}
}

// discardResponseWriter is a minimal http.ResponseWriter used to isolate
// WriteHeader's own cost from a real transport.
type discardResponseWriter struct {
	header http.Header
}

func (w *discardResponseWriter) Header() http.Header         { return w.header }
func (w *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardResponseWriter) WriteHeader(int)             {}

// BenchmarkResponseWriterWriteHeader covers the branches inside WriteHeader:
// the plain/common case, the SSE Content-Type check (both when it doesn't
// match and when it does and rw.init() runs), CONNECT 2xx, informational
// (1xx), and 304 Not Modified (Vary bookkeeping).
func BenchmarkResponseWriterWriteHeader(b *testing.B) {
	benchCases := []struct {
		name        string
		encoding    string
		isConnect   bool
		status      int
		contentType string
	}{
		{name: "plain", encoding: "test", status: http.StatusOK},
		{name: "html", encoding: "test", status: http.StatusOK, contentType: "text/html; charset=utf-8"},
		{name: "event-stream", encoding: "gzip", status: http.StatusOK, contentType: "text/event-stream"},
		{name: "connect", encoding: "test", isConnect: true, status: http.StatusOK},
		{name: "informational", encoding: "test", status: http.StatusEarlyHints},
		{name: "not-modified", encoding: "test", status: http.StatusNotModified},
	}

	for _, bc := range benchCases {
		b.Run(bc.name, func(b *testing.B) {
			enc := new(Encode)
			if bc.name == "event-stream" {
				enc.writerPools = map[string]*sync.Pool{
					"gzip": {New: func() any { return mockEncoder{} }},
				}
				ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
				defer cancel()
				if err := enc.Provision(ctx); err != nil {
					b.Fatalf("Provision() error = %v", err)
				}
			}

			w := &discardResponseWriter{header: make(http.Header)}
			rw := enc.openResponseWriter(bc.encoding, w, bc.isConnect)

			for b.Loop() {
				for k := range rw.Header() {
					delete(rw.Header(), k)
				}
				if bc.contentType != "" {
					rw.Header().Set("Content-Type", bc.contentType)
				}
				rw.wroteHeader = false
				rw.statusCode = 0
				rw.disabled = false
				rw.w = nil
				rw.WriteHeader(bc.status)
			}
		})
	}
}

func TestIsSSE(t *testing.T) {
	for _, tc := range []struct {
		contentType string
		want        bool
	}{
		{"", false},
		{"text/plain", false},
		{"text/event-stream", true},
		{"Text/Event-Stream", true},
		{"text/event-stream; charset=utf-8", true},
		{"text/event-stream ; charset=utf-8", true},
		{"text/event-stream  ", true},
		{"text/event-streamfoo", false},
		{"text/event-stream nonsense", false},
		{"text/event-stream x; charset=utf-8", false},
	} {
		if got := isSSE(tc.contentType); got != tc.want {
			t.Errorf("isSSE(%q) = %v, want %v", tc.contentType, got, tc.want)
		}
	}
}

func TestPreferOrder(t *testing.T) {
	testCases := []struct {
		name     string
		accept   string
		prefer   []string
		expected []string
	}{
		{
			name:     "PreferOrder(): 4 accept, 3 prefer",
			accept:   "deflate, gzip, br, zstd",
			prefer:   []string{"zstd", "br", "gzip"},
			expected: []string{"zstd", "br", "gzip", "deflate"},
		},
		{
			name:     "PreferOrder(): 2 accept, 3 prefer",
			accept:   "deflate, zstd",
			prefer:   []string{"zstd", "br", "gzip"},
			expected: []string{"zstd", "deflate"},
		},
		{
			name:     "PreferOrder(): 2 accept (1 empty), 3 prefer",
			accept:   "gzip,,zstd",
			prefer:   []string{"zstd", "br", "gzip"},
			expected: []string{"zstd", "gzip"},
		},
		{
			name:     "PreferOrder(): 1 accept, 2 prefer",
			accept:   "gzip",
			prefer:   []string{"zstd", "gzip"},
			expected: []string{"gzip"},
		},
		{
			name:     "PreferOrder(): 4 accept (1 duplicate), 1 prefer",
			accept:   "deflate, gzip, br, br",
			prefer:   []string{"br"},
			expected: []string{"br", "br", "deflate", "gzip"},
		},
		{
			name:     "PreferOrder(): empty accept, 0 prefer",
			accept:   "",
			prefer:   []string{},
			expected: []string{},
		},
		{
			name:     "PreferOrder(): empty accept, 1 prefer",
			accept:   "",
			prefer:   []string{"gzip"},
			expected: []string{},
		},
		{
			name:     "PreferOrder(): with q-factor",
			accept:   "deflate;q=0.8, gzip;q=0.4, br;q=0.2, zstd",
			prefer:   []string{"gzip"},
			expected: []string{"zstd", "deflate", "gzip", "br"},
		},
		{
			name:     "PreferOrder(): with q-factor, no prefer",
			accept:   "deflate;q=0.8, gzip;q=0.4, br;q=0.2, zstd",
			prefer:   []string{},
			expected: []string{"zstd", "deflate", "gzip", "br"},
		},
		{
			name:     "PreferOrder(): q-factor=0 filtered out",
			accept:   "deflate;q=0.1, gzip;q=0.4, br;q=0.5, zstd;q=0",
			prefer:   []string{"gzip"},
			expected: []string{"br", "gzip", "deflate"},
		},
		{
			name:     "PreferOrder(): q-factor=0 filtered out, no prefer",
			accept:   "deflate;q=0.1, gzip;q=0.4, br;q=0.5, zstd;q=0",
			prefer:   []string{},
			expected: []string{"br", "gzip", "deflate"},
		},
		{
			name:     "PreferOrder(): with invalid q-factor",
			accept:   "br, deflate, gzip;q=2, zstd;q=0.1",
			prefer:   []string{"zstd", "gzip"},
			expected: []string{"gzip", "br", "deflate", "zstd"},
		},
		{
			name:     "PreferOrder(): with invalid q-factor, no prefer",
			accept:   "br, deflate, gzip;q=2, zstd;q=0.1",
			prefer:   []string{},
			expected: []string{"br", "deflate", "gzip", "zstd"},
		},
	}

	enc := new(Encode)
	r, _ := http.NewRequest("", "", nil)

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			if test.accept == "" {
				r.Header.Del("Accept-Encoding")
			} else {
				r.Header.Set("Accept-Encoding", test.accept)
			}
			enc.Prefer = test.prefer
			result := AcceptedEncodings(r, enc.Prefer)
			if !slices.Equal(result, test.expected) {
				t.Errorf("AcceptedEncodings() actual: %s expected: %s",
					result,
					test.expected)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	type testCase struct {
		name    string
		prefer  []string
		wantErr bool
	}

	var err error
	var testCases []testCase
	enc := new(Encode)

	enc.writerPools = map[string]*sync.Pool{
		"zstd": nil,
		"gzip": nil,
		"br":   nil,
	}
	testCases = []testCase{
		{
			name:    "ValidatePrefer (zstd, gzip & br enabled): valid order with all encoder",
			prefer:  []string{"zstd", "br", "gzip"},
			wantErr: false,
		},
		{
			name:    "ValidatePrefer (zstd, gzip & br enabled): valid order with 2 out of 3 encoders",
			prefer:  []string{"br", "gzip"},
			wantErr: false,
		},
		{
			name:    "ValidatePrefer (zstd, gzip & br enabled): valid order with 1 out of 3 encoders",
			prefer:  []string{"gzip"},
			wantErr: false,
		},
		{
			name:    "ValidatePrefer (zstd, gzip & br enabled): 1 duplicated (once) encoder",
			prefer:  []string{"gzip", "zstd", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd, gzip & br enabled): 1 not enabled encoder in prefer list",
			prefer:  []string{"br", "zstd", "gzip", "deflate"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd, gzip & br enabled): no prefer list",
			prefer:  []string{},
			wantErr: false,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			enc.Prefer = test.prefer
			err = enc.Validate()
			if (err != nil) != test.wantErr {
				t.Errorf("Validate() error = %v, wantErr = %v", err, test.wantErr)
			}
		})
	}

	enc.writerPools = map[string]*sync.Pool{
		"zstd": nil,
		"gzip": nil,
	}
	testCases = []testCase{
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 1 not enabled encoder in prefer list",
			prefer:  []string{"zstd", "br", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 2 not enabled encoder in prefer list",
			prefer:  []string{"br", "zstd", "gzip", "deflate"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): only not enabled encoder in prefer list",
			prefer:  []string{"deflate", "br", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 1 duplicated (once) encoder in prefer list",
			prefer:  []string{"gzip", "zstd", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 1 duplicated (twice) encoder in prefer list",
			prefer:  []string{"gzip", "zstd", "gzip", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 1 duplicated encoder in prefer list",
			prefer:  []string{"zstd", "zstd", "gzip", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 1 duplicated not enabled encoder in prefer list",
			prefer:  []string{"br", "br", "gzip"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): 2 duplicated not enabled encoder in prefer list",
			prefer:  []string{"br", "deflate", "br", "deflate"},
			wantErr: true,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): valid order zstd first",
			prefer:  []string{"zstd", "gzip"},
			wantErr: false,
		},
		{
			name:    "ValidatePrefer (zstd & gzip enabled): valid order gzip first",
			prefer:  []string{"gzip", "zstd"},
			wantErr: false,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			enc.Prefer = test.prefer
			err = enc.Validate()
			if (err != nil) != test.wantErr {
				t.Errorf("Validate() error = %v, wantErr = %v", err, test.wantErr)
			}
		})
	}
}

func TestServeHTTPResponseNoTransform(t *testing.T) {
	enc := &Encode{
		MinLength: 1,
		writerPools: map[string]*sync.Pool{
			"gzip": {New: func() any { return mockEncoder{} }},
		},
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := enc.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	for _, tc := range []struct {
		cacheControl []string
		encoded      bool
	}{
		{cacheControl: nil, encoded: true},
		{cacheControl: []string{"no-cache, no-transform"}, encoded: false},
		{cacheControl: []string{"max-age=0, No-Transform"}, encoded: false},
		{cacheControl: []string{"no-cache", "no-transform"}, encoded: false},
		{cacheControl: []string{`private="Set-Cookie, Vary", no-transform`}, encoded: false},
		// extension values and longer tokens are not the directive
		{cacheControl: []string{`community="no-transform"`}, encoded: true},
		{cacheControl: []string{"community=no-transform"}, encoded: true},
		{cacheControl: []string{"x-no-transform-ext, no-transformation"}, encoded: true},
		// semicolons are not Cache-Control list separators
		{cacheControl: []string{"no-cache; no-transform"}, encoded: true},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		err := enc.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.Header()["Content-Type"] = []string{"text/plain"}
			w.Header()["Cache-Control"] = tc.cacheControl
			_, err := w.Write([]byte("hello"))
			return err
		}))
		if err != nil {
			t.Fatalf("Cache-Control %q: ServeHTTP: %v", tc.cacheControl, err)
		}
		if encoded := w.Header().Get("Content-Encoding") == "gzip"; encoded != tc.encoded {
			t.Errorf("Cache-Control %q: encoded = %t, want %t", tc.cacheControl, encoded, tc.encoded)
		}
	}
}

type mockEncoder struct{}

func (mockEncoder) Write(p []byte) (n int, err error) { return len(p), nil }
func (mockEncoder) Close() error                      { return nil }
func (mockEncoder) Reset(w io.Writer)                 {}
func (mockEncoder) Flush() error                      { return nil }

func TestServeHTTPDefaultEncodingPreference(t *testing.T) {
	enc := new(Encode)
	enc.MinLength = 1 // compress everything
	enc.writerPools = map[string]*sync.Pool{
		"gzip": {
			New: func() any { return mockEncoder{} },
		},
		"zstd": {
			New: func() any { return mockEncoder{} },
		},
	}

	// Call Provision() with a valid caddy.Context to exercise the real path
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := enc.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	// Test default preference: zstd preferred over gzip
	r, err := http.NewRequest("GET", "/", nil)
	if err != nil {
		t.Fatalf("error creating request: %v", err)
	}
	r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")

	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "text/plain")

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte("Hello, world! This is a long enough string to satisfy min length if it wasn't 1."))
		return err
	})

	err = enc.ServeHTTP(w, r, next)
	if err != nil {
		t.Fatalf("ServeHTTP returned error: %v", err)
	}

	// ETag suffix or Content-Encoding header should reflect zstd
	contentEncoding := w.Header().Get("Content-Encoding")
	if contentEncoding != "zstd" {
		t.Errorf("Expected Content-Encoding to be 'zstd' by default, got '%s'", contentEncoding)
	}

	// Test explicit user preference: gzip over zstd
	enc.Prefer = []string{"gzip", "zstd"}

	w2 := httptest.NewRecorder()
	w2.Header().Set("Content-Type", "text/plain")
	err = enc.ServeHTTP(w2, r, next)
	if err != nil {
		t.Fatalf("ServeHTTP returned error: %v", err)
	}

	contentEncoding2 := w2.Header().Get("Content-Encoding")
	if contentEncoding2 != "gzip" {
		t.Errorf("Expected Content-Encoding to be 'gzip' when explicitly preferred, got '%s'", contentEncoding2)
	}
}

// RFC 9110 section 5.3: a recipient MAY combine multiple field lines with the
// same name by joining their values with commas; the semantics of a list-based
// field like Accept-Encoding do not change when it is split across lines.
func TestAcceptedEncodingsMultipleFieldLines(t *testing.T) {
	for _, tc := range []struct {
		lines    []string
		expected []string
	}{
		{[]string{"gzip", "br"}, []string{"br", "gzip"}},
		{[]string{"identity", "br"}, []string{"br", "identity"}},
		{[]string{"gzip;q=0", "br"}, []string{"br"}},
		{[]string{"", "gzip"}, []string{"gzip"}},
		{[]string{"gzip;q=0.5", "zstd;q=0.8, br;q=0"}, []string{"zstd", "gzip"}},
	} {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		for _, l := range tc.lines {
			r.Header.Add("Accept-Encoding", l)
		}
		got := AcceptedEncodings(r, []string{"zstd", "br", "gzip"})
		if !slices.Equal(got, tc.expected) {
			t.Errorf("Accept-Encoding lines %q: got %v, expected %v", tc.lines, got, tc.expected)
		}
	}
}

func TestServeHTTPMultipleAcceptEncodingLines(t *testing.T) {
	enc := new(Encode)
	enc.MinLength = 1
	enc.writerPools = map[string]*sync.Pool{
		"br": {New: func() any { return mockEncoder{} }},
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := enc.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add("Accept-Encoding", "identity")
	r.Header.Add("Accept-Encoding", "br")
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "text/plain")
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte("hello world"))
		return err
	})
	if err := enc.ServeHTTP(w, r, next); err != nil {
		t.Fatal(err)
	}
	if ce := w.Header().Get("Content-Encoding"); ce != "br" {
		t.Errorf("expected Content-Encoding br, got %q", ce)
	}
}

type passthroughEncoder struct {
	w io.Writer
}

func (e *passthroughEncoder) Write(p []byte) (int, error) { return e.w.Write(p) }
func (e *passthroughEncoder) Close() error                { return nil }
func (e *passthroughEncoder) Reset(w io.Writer)           { e.w = w }
func (e *passthroughEncoder) Flush() error                { return nil }

type statusCaptureWriter struct {
	header   http.Header
	statuses []int
	body     bytes.Buffer
}

func (w *statusCaptureWriter) Header() http.Header { return w.header }

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.statuses = append(w.statuses, code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	return w.body.Write(p)
}

func TestInformationalResponsesNotDuplicated(t *testing.T) {
	errBoom := errors.New("handler failed")

	for _, tc := range []struct {
		name         string
		next         caddyhttp.HandlerFunc
		wantErr      error
		wantStatuses []int
		wantEncoding string
		wantBody     string
	}{
		{
			name: "103 followed by implicit body write",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Add("Link", "</app.css>; rel=preload; as=style")
				w.WriteHeader(http.StatusEarlyHints)
				_, err := w.Write([]byte("hello world"))
				return err
			},
			wantStatuses: []int{http.StatusEarlyHints},
			wantEncoding: "br",
			wantBody:     "hello world",
		},
		{
			name: "103 followed by empty return",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.WriteHeader(http.StatusEarlyHints)
				return nil
			},
			wantStatuses: []int{http.StatusEarlyHints},
		},
		{
			name: "multiple 103 followed by implicit body write",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusEarlyHints)
				_, err := w.Write([]byte("hello world"))
				return err
			},
			wantStatuses: []int{http.StatusEarlyHints, http.StatusEarlyHints},
			wantEncoding: "br",
			wantBody:     "hello world",
		},
		{
			name: "103 followed by explicit 200",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte("hello world"))
				return err
			},
			wantStatuses: []int{http.StatusEarlyHints, http.StatusOK},
			wantEncoding: "br",
			wantBody:     "hello world",
		},
		{
			name: "103 followed by 101 switching protocols",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusSwitchingProtocols)
				_, err := w.Write([]byte("raw upgrade bytes"))
				return err
			},
			wantStatuses: []int{http.StatusEarlyHints, http.StatusSwitchingProtocols},
			wantBody:     "raw upgrade bytes",
		},
		{
			name: "101 switching protocols is terminal and unencoded",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusSwitchingProtocols)
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte("raw upgrade bytes"))
				return err
			},
			wantStatuses: []int{http.StatusSwitchingProtocols},
			wantBody:     "raw upgrade bytes",
		},
		{
			name: "101 switching protocols without body is not replayed on close",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.WriteHeader(http.StatusSwitchingProtocols)
				return nil
			},
			wantStatuses: []int{http.StatusSwitchingProtocols},
		},
		{
			name: "103 followed by handler error does not replay 103",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.WriteHeader(http.StatusEarlyHints)
				return errBoom
			},
			wantErr:      errBoom,
			wantStatuses: []int{http.StatusEarlyHints},
		},
		{
			name: "buffered final status ignores later 103, 101, and final statuses",
			next: func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusCreated)
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusSwitchingProtocols)
				w.WriteHeader(http.StatusInternalServerError)
				_, err := w.Write([]byte("hello world"))
				return err
			},
			wantStatuses: []int{http.StatusCreated},
			wantEncoding: "br",
			wantBody:     "hello world",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc := new(Encode)
			enc.MinLength = 1
			enc.writerPools = map[string]*sync.Pool{
				"br": {New: func() any { return new(passthroughEncoder) }},
			}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			if err := enc.Provision(ctx); err != nil {
				t.Fatal(err)
			}

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Accept-Encoding", "br")
			w := &statusCaptureWriter{header: make(http.Header)}

			err := enc.ServeHTTP(w, r, tc.next)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ServeHTTP() error = %v, want %v", err, tc.wantErr)
			}
			if !slices.Equal(w.statuses, tc.wantStatuses) {
				t.Errorf("WriteHeader statuses = %v, want %v", w.statuses, tc.wantStatuses)
			}
			if got := w.Header().Get("Content-Encoding"); got != tc.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tc.wantEncoding)
			}
			if w.body.String() != tc.wantBody {
				t.Errorf("body = %q, want %q", w.body.String(), tc.wantBody)
			}
		})
	}
}

func TestInformationalResponseWireNotDuplicated(t *testing.T) {
	for _, tc := range []struct {
		name         string
		minLength    int
		writeBody    bool
		wantEncoding string
		wantBody     string
	}{
		{
			name:      "unencoded body",
			minLength: 1024,
			writeBody: true,
			wantBody:  "hello world",
		},
		{
			name:         "encoded body",
			minLength:    1,
			writeBody:    true,
			wantEncoding: "br",
			wantBody:     "hello world",
		},
		{
			name:      "empty body",
			minLength: 1024,
			writeBody: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc := new(Encode)
			enc.MinLength = tc.minLength
			enc.writerPools = map[string]*sync.Pool{
				"br": {New: func() any { return new(passthroughEncoder) }},
			}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			if err := enc.Provision(ctx); err != nil {
				t.Fatal(err)
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
					w.Header().Set("Content-Type", "text/plain")
					w.Header().Add("Link", "</app.css>; rel=preload; as=style")
					w.WriteHeader(http.StatusEarlyHints)
					if tc.writeBody {
						_, err := w.Write([]byte("hello world"))
						return err
					}
					return nil
				})
				if err := enc.ServeHTTP(w, r, next); err != nil {
					t.Errorf("ServeHTTP() error = %v", err)
				}
			}))
			defer srv.Close()

			addr := strings.TrimPrefix(srv.URL, "http://")
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}

			req := "GET / HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n"
			if _, err := conn.Write([]byte(req)); err != nil {
				t.Fatal(err)
			}

			var sb strings.Builder
			sc := bufio.NewScanner(conn)
			for sc.Scan() {
				sb.WriteString(sc.Text())
				sb.WriteByte('\n')
			}
			if err := sc.Err(); err != nil {
				t.Fatal(err)
			}

			raw := sb.String()
			idx103 := strings.Index(raw, "HTTP/1.1 103 Early Hints")
			idx200 := strings.Index(raw, "HTTP/1.1 200 OK")
			if got := strings.Count(raw, "HTTP/1.1 103 Early Hints"); got != 1 {
				t.Errorf("wire contained %d Early Hints blocks, want 1:\n%s", got, raw)
			}
			if got := strings.Count(raw, "HTTP/1.1 200 OK"); got != 1 {
				t.Errorf("wire contained %d final 200 OK responses, want 1:\n%s", got, raw)
			}
			if idx103 == -1 || idx200 == -1 || idx103 > idx200 {
				t.Errorf("expected 103 before 200:\n%s", raw)
			}
			if !strings.Contains(raw, "Link: </app.css>; rel=preload; as=style") {
				t.Errorf("wire missing Link header:\n%s", raw)
			}
			if tc.wantEncoding != "" && !strings.Contains(raw, "Content-Encoding: "+tc.wantEncoding) {
				t.Errorf("wire missing Content-Encoding %q:\n%s", tc.wantEncoding, raw)
			}
			if tc.wantEncoding == "" && strings.Contains(raw, "Content-Encoding:") {
				t.Errorf("unexpected Content-Encoding header:\n%s", raw)
			}
			if tc.wantBody != "" && !strings.Contains(raw, tc.wantBody) {
				t.Errorf("wire missing body %q:\n%s", tc.wantBody, raw)
			}
		})
	}
}
