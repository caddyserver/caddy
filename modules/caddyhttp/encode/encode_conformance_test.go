package encode_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/encode"
)

const conformanceContentType = "text/plain"

func TestEncodeIfNoneMatch(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			enc := newEncodeHandler(t, encCase, 1)
			for _, tc := range []struct {
				name   string
				values []string
				want   []string
				etag   string
				status int
			}{
				{"single", []string{`"response-%s"`}, []string{`"response"`}, `"response"`, 304},
				{"matching first", []string{`"response-%s", "stale-%s"`}, []string{`"response", "stale"`}, `"response"`, 304},
				{"matching last", []string{`"stale-%s", "response-%s"`}, []string{`"stale", "response"`}, `"response"`, 304},
				{"weak", []string{`W/"response-%s"`}, []string{`W/"response"`}, `"response"`, 304},
				{"mixed", []string{`W/"stale-%s", "response-%s"`}, []string{`W/"stale", "response"`}, `"response"`, 304},
				{"quoted comma", []string{`"response,part-%s", "stale-%s"`}, []string{`"response,part", "stale"`}, `"response,part"`, 304},
				{"multiple lines", []string{`"stale-%s"`, `W/"response-%s"`}, []string{`"stale", W/"response"`}, `"response"`, 304},
				{"wildcard", []string{`*`}, []string{`*`}, `"response"`, 304},
				{"unencoded", []string{`"response"`}, []string{`"response"`}, `"response"`, 304},
				{"other suffix", []string{`"response-other"`}, []string{`"response-other"`}, `"response"`, 200},
				{"suffix inside tag", []string{`"response-%s-extra"`}, []string{`"response-%s-extra"`}, `"response"`, 200},
				{"unterminated", []string{`"response-%s`}, []string{`"response-%s`}, `"response"`, 200},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := httptest.NewRequest(http.MethodGet, "/", nil)
					r.Header.Set("Accept-Encoding", encCase.encoding.AcceptEncoding())
					values, want := slices.Clone(tc.values), slices.Clone(tc.want)
					for _, list := range [][]string{values, want} {
						for i := range list {
							list[i] = strings.ReplaceAll(list[i], "%s", encCase.encoding.AcceptEncoding())
						}
					}
					r.Header["If-None-Match"] = values
					w := httptest.NewRecorder()
					next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
						if got := r.Header.Values("If-None-Match"); !slices.Equal(got, want) {
							t.Errorf("If-None-Match = %q, want %q", got, want)
						}
						w.Header().Set("Etag", tc.etag)
						http.ServeContent(w, r, "asset.txt", time.Time{}, strings.NewReader("response body"))
						return nil
					})
					if err := enc.ServeHTTP(w, r, next); err != nil {
						t.Fatal(err)
					}
					if w.Code != tc.status {
						t.Errorf("status = %d, want %d", w.Code, tc.status)
					}
				})
			}
		})
	}
}

// TestEncodeIfMatch verifies that the upstream gets its own ETag back when a client
// updates a resource that it got encoded, so that the update isn't refused.
func TestEncodeIfMatch(t *testing.T) {
	encodings := caddy.ModuleMap{}
	for _, encCase := range standardEncoderCases(t) {
		encodings[encCase.encoding.AcceptEncoding()] = caddyconfig.JSON(encCase.encoding, nil)
	}
	enc := &encode.Encode{EncodingsRaw: encodings, MinLength: 1}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	defer cancel()
	if err := enc.Provision(ctx); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name           string
		acceptEncoding string
		values         []string
		want           string
	}{
		{"same encoding", "gzip", []string{`"response-gzip"`}, `"response"`},
		{"other encoding", "gzip", []string{`"response-zstd"`}, `"response"`},
		{"no encoding accepted", "", []string{`"response-zstd"`}, `"response"`},
		{"list", "gzip", []string{`"a,b-gzip", "response-zstd", "c"`}, `"a,b", "response", "c"`},
		{"multiple lines", "gzip", []string{`"a-gzip"`, `"response-zstd"`}, `"a", "response"`},
		{"only the last encoding is ours", "gzip", []string{`"response-gzip-zstd"`}, `"response-gzip"`},
		{"encoding of the upstream", "gzip", []string{`"response--gzip"`}, `"response--gzip"`},
		{"encoding inside tag", "gzip", []string{`"response-gzip-2"`}, `"response-gzip-2"`},
		{"not encoded", "gzip", []string{`"response"`}, `"response"`},
		{"wildcard", "gzip", []string{`*`}, `*`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "/", nil)
			r.Header.Set("Accept-Encoding", tc.acceptEncoding)
			r.Header["If-Match"] = tc.values
			r.Header.Set("If-Range", `"response-gzip"`)
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				if got := r.Header["If-Match"]; !slices.Equal(got, []string{tc.want}) {
					t.Errorf("If-Match = %q, want %q", got, tc.want)
				}
				if got, want := r.Header.Get("If-Range"), `"response-gzip"`; got != want {
					t.Errorf("If-Range = %s, want %s", got, want)
				}
				return nil
			})
			if err := enc.ServeHTTP(httptest.NewRecorder(), r, next); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestEncodeNotModifiedETag verifies that a 304 carries the ETag a 200 for the
// same request would have sent (RFC 9110 section 15.4.5), so caches keep the
// encoded representation's validator.
func TestEncodeNotModifiedETag(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			enc := newEncodeHandler(t, encCase, 1)
			for _, tc := range []struct {
				name   string
				values []string
				etag   string
				want   string
			}{
				{"encoded", []string{`"response-%s"`}, `"response"`, `"response-%s"`},
				{"weak request tag", []string{`W/"response-%s"`}, `"response"`, `"response-%s"`},
				{"matching last", []string{`"stale-%s", "response-%s"`}, `"response"`, `"response-%s"`},
				{"multiple lines", []string{`"stale-%s"`, `"response-%s"`}, `"response"`, `"response-%s"`},
				{"quoted comma", []string{`"response,part-%s"`}, `"response,part"`, `"response,part-%s"`},
				{"unencoded", []string{`"response"`}, `"response"`, `"response"`},
				{"wildcard", []string{`*`}, `"response"`, `"response"`},
				{"weak response tag", []string{`W/"response"`}, `W/"response"`, `W/"response"`},
				{"other tag encoded", []string{`"stale-%s", "response"`}, `"response"`, `"response"`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					name := encCase.encoding.AcceptEncoding()
					r := httptest.NewRequest(http.MethodGet, "/", nil)
					r.Header.Set("Accept-Encoding", name)
					values := slices.Clone(tc.values)
					for i := range values {
						values[i] = strings.ReplaceAll(values[i], "%s", name)
					}
					r.Header["If-None-Match"] = values
					w := httptest.NewRecorder()
					next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
						w.Header().Set("Content-Type", conformanceContentType)
						w.Header().Set("Etag", tc.etag)
						http.ServeContent(w, r, "asset.txt", time.Time{}, strings.NewReader("response body"))
						return nil
					})
					if err := enc.ServeHTTP(w, r, next); err != nil {
						t.Fatal(err)
					}
					if w.Code != http.StatusNotModified {
						t.Fatalf("status = %d, want 304", w.Code)
					}
					if got, want := w.Header().Get("Etag"), strings.ReplaceAll(tc.want, "%s", name); got != want {
						t.Errorf("Etag = %s, want %s", got, want)
					}
				})
			}
		})
	}
}

// These headers on a 304 make init() run even though there's no body,
// which must not append the encoding to the ETag a second time.
func TestEncodeNotModifiedETagOnlyOnce(t *testing.T) {
	encCase := standardEncoderCases(t)[0]
	name := encCase.encoding.AcceptEncoding()
	for header, value := range map[string]string{"Content-Length": "5000", "Incremental": "?1"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", name)
		r.Header.Set("If-None-Match", `"response-`+name+`"`)
		w := httptest.NewRecorder()
		err := newEncodeHandler(t, encCase, 1).ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.Header().Set("Content-Type", conformanceContentType)
			w.Header().Set("Etag", `"response"`)
			w.Header().Set(header, value)
			w.WriteHeader(http.StatusNotModified)
			return nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := w.Header().Get("Etag"), `"response-`+name+`"`; got != want {
			t.Errorf("with %s: Etag = %s, want %s", header, got, want)
		}
	}
}

// TestStandardEncoderContract verifies Reset, Flush, Close, and Reset-after-Close
// reuse for each encoder using the same HTML/JSON/JS/CSS payloads as the benchmark suite.
func TestStandardEncoderContract(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			for _, corpus := range benchmarkCorpora(t) {
				t.Run(corpus.name, func(t *testing.T) {
					encoder := encCase.encoding.NewEncoder()
					original := corpus.data

					encodeAndVerifyRoundTrip(t, encCase, encoder, original)

					// Simulate writer-pool reuse: Close → Reset(nil) → Reset(writer).
					encoder.Reset(nil)
					encodeAndVerifyRoundTrip(t, encCase, encoder, original)
				})
			}
		})
	}
}

// TestEncodeCorpusResponse verifies encoded-response semantics (Content-Encoding, Vary,
// ETag suffix, header stripping) for each benchmark corpus and encoder.
func TestEncodeCorpusResponse(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			for _, corpus := range benchmarkCorpora(t) {
				t.Run(corpus.name, func(t *testing.T) {
					enc := newEncodeHandler(t, encCase, 1)
					r := httptest.NewRequest(http.MethodGet, "/", nil)
					r.Header.Set("Accept-Encoding", encCase.encoding.AcceptEncoding())
					w := httptest.NewRecorder()

					next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
						w.Header().Set("Content-Type", corpus.contentType)
						w.Header().Set("Content-Length", fmt.Sprintf("%d", len(corpus.data)))
						w.Header().Set("Accept-Ranges", "bytes")
						w.Header().Set("Etag", `"response"`)
						_, err := w.Write(corpus.data)
						return err
					})

					if err := enc.ServeHTTP(w, r, next); err != nil {
						t.Fatalf("ServeHTTP() error = %v", err)
					}
					checkEncodedCorpusResponse(t, w, encCase, corpus)
				})
			}
		})
	}
}

type encodeScenario struct {
	name          string
	method        string
	minLength     int
	reqHeaders    func(encoderCase) http.Header
	checkRequest  func(*testing.T, *http.Request)
	next          func(encoderCase) caddyhttp.Handler
	checkResponse func(*testing.T, *httptest.ResponseRecorder, encoderCase)
}

var encodeScenarios = []encodeScenario{
	{
		name:      "minimum length prevents encoding",
		method:    http.MethodGet,
		minLength: 1024,
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				_, err := w.Write([]byte("short"))
				return err
			})
		},
		checkResponse: checkMinLengthPreventsEncoding,
	},
	{
		name:      "not modified adds vary without encoding",
		method:    http.MethodGet,
		minLength: 1,
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusNotModified)
				return nil
			})
		},
		checkResponse: checkNotModifiedVary,
	},
	{
		name:      "head response headers can be encoded without body",
		method:    http.MethodHead,
		minLength: 1,
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				w.Header().Set("Content-Length", "128")
				return nil
			})
		},
		checkResponse: checkHeadEncodedHeaders,
	},
	{
		name:      "range response bypasses encoding",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encoderCase) http.Header {
			return http.Header{"Range": {"bytes=0-15"}}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				w.Header().Set("Content-Range", "bytes 0-15/128")
				w.Header().Set("Accept-Ranges", "bytes")
				w.WriteHeader(http.StatusPartialContent)
				_, err := w.Write([]byte("0123456789abcdef"))
				return err
			})
		},
		checkResponse: checkRangeResponseBypassesEncoding,
	},
	{
		name:      "websocket handshake bypasses encoding",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encoderCase) http.Header {
			return http.Header{
				"Connection":        {"Upgrade"},
				"Sec-WebSocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="},
				"Upgrade":           {"websocket"},
			}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusSwitchingProtocols)
				return nil
			})
		},
		checkResponse: checkWebSocketBypass,
	},
	{
		name:      "strips encoded etag suffix before next handler",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encCase encoderCase) http.Header {
			return http.Header{
				"If-None-Match": {fmt.Sprintf(`"response-%s"`, encCase.encoding.AcceptEncoding())},
			}
		},
		checkRequest: func(t *testing.T, r *http.Request) {
			if got := r.Header.Get("If-None-Match"); got != `"response"` {
				t.Fatalf("If-None-Match = %q, want %q", got, `"response"`)
			}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusNotModified)
				return nil
			})
		},
		checkResponse: checkStripsEncodedETagSuffix,
	},
	{
		name:      "request cache-control no-transform does not prevent encoding",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encoderCase) http.Header {
			return http.Header{"Cache-Control": {"no-cache, no-transform"}}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return conformanceLargeBodyHandler(conformanceContentType)
		},
		checkResponse: checkEncodesConformanceBody,
	},
	{
		name:      "response cache-control no-transform prevents encoding",
		method:    http.MethodGet,
		minLength: 1,
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				w.Header().Set("Cache-Control", "no-cache, no-transform")
				_, err := w.Write(conformanceLargeBody())
				return err
			})
		},
		checkResponse: checkBypassesEncoding,
	},
	{
		name:      "response cache-control no-transform on a later line prevents encoding",
		method:    http.MethodGet,
		minLength: 1,
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				w.Header()["Cache-Control"] = []string{"no-cache", "no-transform"}
				_, err := w.Write(conformanceLargeBody())
				return err
			})
		},
		checkResponse: checkBypassesEncoding,
	},
	{
		name:      "content-encoding after an empty line prevents encoding",
		method:    http.MethodGet,
		minLength: 1,
		next: func(encoderCase) caddyhttp.Handler {
			return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				w.Header()["Content-Encoding"] = []string{"", "gzip"}
				_, err := w.Write(conformanceLargeBody())
				return err
			})
		},
		checkResponse: checkKeepsUpstreamContentEncoding,
	},
	{
		name:      "content type matcher rejection prevents encoding",
		method:    http.MethodGet,
		minLength: 1,
		next: func(encoderCase) caddyhttp.Handler {
			return conformanceLargeBodyHandler("image/png")
		},
		checkResponse: checkBypassesEncoding,
	},
	{
		name:      "missing accept-encoding keeps identity and varies",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encoderCase) http.Header {
			return http.Header{"Accept-Encoding": nil}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return conformanceLargeBodyHandler(conformanceContentType)
		},
		checkResponse: checkIdentityVaries,
	},
	{
		name:      "identity accept-encoding keeps identity and varies",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encoderCase) http.Header {
			return http.Header{"Accept-Encoding": {"identity"}}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return conformanceLargeBodyHandler(conformanceContentType)
		},
		checkResponse: checkIdentityVaries,
	},
	{
		name:      "missing accept-encoding with content type matcher rejection does not vary",
		method:    http.MethodGet,
		minLength: 1,
		reqHeaders: func(encoderCase) http.Header {
			return http.Header{"Accept-Encoding": nil}
		},
		next: func(encoderCase) caddyhttp.Handler {
			return conformanceLargeBodyHandler("image/png")
		},
		checkResponse: checkBypassesEncoding,
	},
}

// TestEncodeResponseSemantics verifies HTTP edge cases (304, HEAD, range, WebSocket,
// minimum_length, ETag request rewriting, no-transform, matcher rejection) independent
// of the benchmark corpora.
func TestEncodeResponseSemantics(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			for _, sc := range encodeScenarios {
				t.Run(sc.name, func(t *testing.T) {
					runEncodeScenario(t, encCase, sc)
				})
			}
		})
	}
}

func runEncodeScenario(t *testing.T, encCase encoderCase, sc encodeScenario) {
	t.Helper()

	enc := newEncodeHandler(t, encCase, sc.minLength)
	r := httptest.NewRequest(sc.method, "/", nil)
	r.Header.Set("Accept-Encoding", encCase.encoding.AcceptEncoding())
	if sc.reqHeaders != nil {
		for name, values := range sc.reqHeaders(encCase) {
			r.Header.Del(name)
			for _, value := range values {
				r.Header.Add(name, value)
			}
		}
	}
	w := httptest.NewRecorder()

	var rw http.ResponseWriter = w
	if sc.method == http.MethodHead {
		// httptest.ResponseRecorder still stores body writes on HEAD; discard them
		// so Close() path matches real clients that must not receive a body.
		rw = noBodyResponseWriter{ResponseRecorder: w}
	}

	next := sc.next(encCase)
	if sc.checkRequest != nil {
		inner := next
		next = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			sc.checkRequest(t, r)
			return inner.ServeHTTP(w, r)
		})
	}

	if err := enc.ServeHTTP(rw, r, next); err != nil {
		t.Fatalf("%s: ServeHTTP() error = %v", sc.name, err)
	}
	sc.checkResponse(t, w, encCase)
}

// noBodyResponseWriter discards Write data while still allowing the encode
// middleware to observe writes for Content-Length / min-length decisions.
type noBodyResponseWriter struct {
	*httptest.ResponseRecorder
}

func (w noBodyResponseWriter) Write(p []byte) (int, error) {
	return len(p), nil
}

func checkEncodedCorpusResponse(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase, corpus benchmarkCorpus) {
	t.Helper()

	encName := encCase.encoding.AcceptEncoding()
	if got := w.Header().Get("Content-Encoding"); got != encName {
		t.Fatalf("Content-Encoding = %q, want %q", got, encName)
	}
	if !httpguts.HeaderValuesContainsToken(w.Header()["Vary"], "Accept-Encoding") {
		t.Fatalf("Vary = %q, want Accept-Encoding", w.Header().Values("Vary"))
	}
	if got := w.Header().Get("Content-Length"); got != "" {
		t.Fatalf("Content-Length = %q, want empty", got)
	}
	if got := w.Header().Get("Accept-Ranges"); got != "" {
		t.Fatalf("Accept-Ranges = %q, want empty", got)
	}
	wantETag := fmt.Sprintf(`"response-%s"`, encName)
	if got := w.Header().Get("Etag"); got != wantETag {
		t.Fatalf("Etag = %q, want %q", got, wantETag)
	}
	assertDecompresses(t, encCase, w.Body.Bytes(), corpus.data)
}

func checkMinLengthPreventsEncoding(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if got := w.Body.String(); got != "short" {
		t.Fatalf("body = %q, want short", got)
	}
}

func checkNotModifiedVary(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got := w.Code; got != http.StatusNotModified {
		t.Fatalf("status = %d, want %d", got, http.StatusNotModified)
	}
	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if !httpguts.HeaderValuesContainsToken(w.Header()["Vary"], "Accept-Encoding") {
		t.Fatalf("Vary = %q, want Accept-Encoding", w.Header().Values("Vary"))
	}
	if got := w.Body.Len(); got != 0 {
		t.Fatalf("body length = %d, want 0", got)
	}
}

func checkHeadEncodedHeaders(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got := w.Header().Get("Content-Encoding"); got != encCase.encoding.AcceptEncoding() {
		t.Fatalf("Content-Encoding = %q, want %q", got, encCase.encoding.AcceptEncoding())
	}
	if got := w.Body.Len(); got != 0 {
		t.Fatalf("body length = %d, want 0", got)
	}
}

func checkRangeResponseBypassesEncoding(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got := w.Code; got != http.StatusPartialContent {
		t.Fatalf("status = %d, want %d", got, http.StatusPartialContent)
	}
	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if got := w.Header().Get("Content-Range"); got != "bytes 0-15/128" {
		t.Fatalf("Content-Range = %q, want %q", got, "bytes 0-15/128")
	}
	if got := w.Header().Get("Accept-Ranges"); got != "bytes" {
		t.Fatalf("Accept-Ranges = %q, want bytes", got)
	}
	if got := w.Body.String(); got != "0123456789abcdef" {
		t.Fatalf("body = %q, want %q", got, "0123456789abcdef")
	}
}

func checkWebSocketBypass(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got := w.Code; got != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want %d", got, http.StatusSwitchingProtocols)
	}
	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
}

func checkStripsEncodedETagSuffix(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got := w.Code; got != http.StatusNotModified {
		t.Fatalf("status = %d, want %d", got, http.StatusNotModified)
	}
	if !httpguts.HeaderValuesContainsToken(w.Header()["Vary"], "Accept-Encoding") {
		t.Fatalf("Vary = %q, want Accept-Encoding", w.Header().Values("Vary"))
	}
}

func conformanceLargeBodyHandler(contentType string) caddyhttp.Handler {
	body := conformanceLargeBody()
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", contentType)
		_, err := w.Write(body)
		return err
	})
}

func checkEncodesConformanceBody(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	encName := encCase.encoding.AcceptEncoding()
	if got := w.Header().Get("Content-Encoding"); got != encName {
		t.Fatalf("Content-Encoding = %q, want %q", got, encName)
	}
	assertDecompresses(t, encCase, w.Body.Bytes(), conformanceLargeBody())
}

func checkBypassesEncoding(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	want := conformanceLargeBody()
	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("body len = %d, want len = %d", w.Body.Len(), len(want))
	}
	if httpguts.HeaderValuesContainsToken(w.Header()["Vary"], "Accept-Encoding") {
		t.Fatalf("Vary = %q, want no Accept-Encoding", w.Header().Values("Vary"))
	}
}

func checkIdentityVaries(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	want := conformanceLargeBody()
	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got)
	}
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("body len = %d, want len = %d", w.Body.Len(), len(want))
	}
	if !httpguts.HeaderValuesContainsToken(w.Header()["Vary"], "Accept-Encoding") {
		t.Fatalf("Vary = %q, want Accept-Encoding", w.Header().Values("Vary"))
	}
}

func checkKeepsUpstreamContentEncoding(t *testing.T, w *httptest.ResponseRecorder, encCase encoderCase) {
	t.Helper()

	if got, want := w.Header().Values("Content-Encoding"), []string{"", "gzip"}; !slices.Equal(got, want) {
		t.Fatalf("Content-Encoding = %q, want %q", got, want)
	}
	if want := conformanceLargeBody(); !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("body len = %d, want len = %d", w.Body.Len(), len(want))
	}
}

// TestEncodeHeadResponseContentLength verifies that a HEAD response does not
// advertise the length of an empty encoded stream.
func TestEncodeHeadResponseContentLength(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			enc := newEncodeHandler(t, encCase, 1)
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", conformanceContentType)
				w.Header().Set("Content-Length", "128")
				return nil
			})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := enc.ServeHTTP(w, r, next); err != nil {
					t.Errorf("ServeHTTP() error = %v", err)
				}
			}))
			defer srv.Close()

			req, err := http.NewRequest(http.MethodHead, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept-Encoding", encCase.encoding.AcceptEncoding())
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			if got := resp.Header.Get("Content-Encoding"); got != encCase.encoding.AcceptEncoding() {
				t.Fatalf("Content-Encoding = %q, want %q", got, encCase.encoding.AcceptEncoding())
			}
			if resp.ContentLength != -1 {
				t.Fatalf("ContentLength = %d, want -1", resp.ContentLength)
			}
		})
	}
}

// TestEncodeHeaderOnlyResponseHasNoBody verifies that a response whose header
// is written without any body does not get an empty encoded stream as its body.
func TestEncodeHeaderOnlyResponseHasNoBody(t *testing.T) {
	for _, encCase := range standardEncoderCases(t) {
		t.Run(encCase.name, func(t *testing.T) {
			enc := newEncodeHandler(t, encCase, 1)
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				return nil
			})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := enc.ServeHTTP(w, r, next); err != nil {
					t.Errorf("ServeHTTP() error = %v", err)
				}
			}))
			defer srv.Close()

			req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept-Encoding", encCase.encoding.AcceptEncoding())
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}

			if got := resp.Header.Get("Content-Encoding"); got != encCase.encoding.AcceptEncoding() {
				t.Fatalf("Content-Encoding = %q, want %q", got, encCase.encoding.AcceptEncoding())
			}
			if len(body) != 0 {
				t.Fatalf("body len = %d, want 0", len(body))
			}
		})
	}
}
