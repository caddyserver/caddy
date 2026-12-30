package caddyhttp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type responseWriterSpy interface {
	http.ResponseWriter
	Written() string
	CalledReadFrom() bool
}

var (
	_ responseWriterSpy = (*baseRespWriter)(nil)
	_ responseWriterSpy = (*readFromRespWriter)(nil)
)

// a barebones http.ResponseWriter mock
type baseRespWriter []byte

func (brw *baseRespWriter) Write(d []byte) (int, error) {
	*brw = append(*brw, d...)
	return len(d), nil
}
func (brw *baseRespWriter) Header() http.Header        { return nil }
func (brw *baseRespWriter) WriteHeader(statusCode int) {}
func (brw *baseRespWriter) Written() string            { return string(*brw) }
func (brw *baseRespWriter) CalledReadFrom() bool       { return false }

// an http.ResponseWriter mock that supports ReadFrom
type readFromRespWriter struct {
	baseRespWriter
	called bool
}

func (rf *readFromRespWriter) ReadFrom(r io.Reader) (int64, error) {
	rf.called = true
	return io.Copy(&rf.baseRespWriter, r)
}

func (rf *readFromRespWriter) CalledReadFrom() bool { return rf.called }

type hijackRespWriter struct {
	baseRespWriter
	header http.Header
	status int
	conn   net.Conn
}

func newHijackRespWriter() *hijackRespWriter {
	return &hijackRespWriter{
		header: make(http.Header),
		conn:   stubConn{},
	}
}

func (hrw *hijackRespWriter) Header() http.Header {
	return hrw.header
}

func (hrw *hijackRespWriter) WriteHeader(statusCode int) {
	hrw.status = statusCode
}

func (hrw *hijackRespWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	br := bufio.NewReader(hrw.conn)
	bw := bufio.NewWriter(hrw.conn)
	return hrw.conn, bufio.NewReadWriter(br, bw), nil
}

type stubConn struct{}

func (stubConn) Read(_ []byte) (int, error)       { return 0, io.EOF }
func (stubConn) Write(p []byte) (int, error)      { return len(p), nil }
func (stubConn) Close() error                     { return nil }
func (stubConn) LocalAddr() net.Addr              { return stubAddr("local") }
func (stubConn) RemoteAddr() net.Addr             { return stubAddr("remote") }
func (stubConn) SetDeadline(time.Time) error      { return nil }
func (stubConn) SetReadDeadline(time.Time) error  { return nil }
func (stubConn) SetWriteDeadline(time.Time) error { return nil }

type stubAddr string

func (a stubAddr) Network() string { return "tcp" }
func (a stubAddr) String() string  { return string(a) }

func TestResponseWriterWrapperReadFrom(t *testing.T) {
	tests := map[string]struct {
		responseWriter responseWriterSpy
		wantReadFrom   bool
	}{
		"no ReadFrom": {
			responseWriter: &baseRespWriter{},
			wantReadFrom:   false,
		},
		"has ReadFrom": {
			responseWriter: &readFromRespWriter{},
			wantReadFrom:   true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// what we expect middlewares to do:
			type myWrapper struct {
				*ResponseWriterWrapper
			}

			wrapped := myWrapper{
				ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: tt.responseWriter},
			}

			const srcData = "boo!"
			// hides everything but Read, since strings.Reader implements WriteTo it would
			// take precedence over our ReadFrom.
			src := struct{ io.Reader }{strings.NewReader(srcData)}

			if _, err := io.Copy(wrapped, src); err != nil {
				t.Errorf("%s: Copy() err = %v", name, err)
			}

			if got := tt.responseWriter.Written(); got != srcData {
				t.Errorf("%s: data = %q, want %q", name, got, srcData)
			}

			if tt.responseWriter.CalledReadFrom() != tt.wantReadFrom {
				if tt.wantReadFrom {
					t.Errorf("%s: ReadFrom() should have been called", name)
				} else {
					t.Errorf("%s: ReadFrom() should not have been called", name)
				}
			}
		})
	}
}

func TestResponseWriterWrapperUnwrap(t *testing.T) {
	w := &ResponseWriterWrapper{&baseRespWriter{}}

	if _, ok := w.Unwrap().(*baseRespWriter); !ok {
		t.Errorf("Unwrap() doesn't return the underlying ResponseWriter")
	}
}

func TestResponseRecorderReadFrom(t *testing.T) {
	tests := map[string]struct {
		responseWriter responseWriterSpy
		shouldBuffer   bool
		wantReadFrom   bool
	}{
		"buffered plain": {
			responseWriter: &baseRespWriter{},
			shouldBuffer:   true,
			wantReadFrom:   false,
		},
		"streamed plain": {
			responseWriter: &baseRespWriter{},
			shouldBuffer:   false,
			wantReadFrom:   false,
		},
		"buffered ReadFrom": {
			responseWriter: &readFromRespWriter{},
			shouldBuffer:   true,
			wantReadFrom:   false,
		},
		"streamed ReadFrom": {
			responseWriter: &readFromRespWriter{},
			shouldBuffer:   false,
			wantReadFrom:   true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer

			rr := NewResponseRecorder(tt.responseWriter, &buf, func(status int, header http.Header) bool {
				return tt.shouldBuffer
			})

			const srcData = "boo!"
			// hides everything but Read, since strings.Reader implements WriteTo it would
			// take precedence over our ReadFrom.
			src := struct{ io.Reader }{strings.NewReader(srcData)}

			if _, err := io.Copy(rr, src); err != nil {
				t.Errorf("Copy() err = %v", err)
			}

			wantStreamed := srcData
			wantBuffered := ""
			if tt.shouldBuffer {
				wantStreamed = ""
				wantBuffered = srcData
			}

			if got := tt.responseWriter.Written(); got != wantStreamed {
				t.Errorf("streamed data = %q, want %q", got, wantStreamed)
			}
			if got := buf.String(); got != wantBuffered {
				t.Errorf("buffered data = %q, want %q", got, wantBuffered)
			}

			if tt.responseWriter.CalledReadFrom() != tt.wantReadFrom {
				if tt.wantReadFrom {
					t.Errorf("ReadFrom() should have been called")
				} else {
					t.Errorf("ReadFrom() should not have been called")
				}
			}
		})
	}
}

func TestResponseRecorderSwitchingProtocolsIsHijackAware(t *testing.T) {
	w := newHijackRespWriter()
	var buf bytes.Buffer

	rr := NewResponseRecorder(w, &buf, func(status int, header http.Header) bool {
		return true
	})
	rr.WriteHeader(http.StatusSwitchingProtocols)

	if rr.Status() != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want %d", rr.Status(), http.StatusSwitchingProtocols)
	}
	if w.status != http.StatusSwitchingProtocols {
		t.Fatalf("underlying status = %d, want %d", w.status, http.StatusSwitchingProtocols)
	}

	hj, ok := rr.(http.Hijacker)
	if !ok {
		t.Fatal("response recorder does not implement http.Hijacker")
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		t.Fatalf("Hijack() error = %v", err)
	}
	defer conn.Close()

	if err := http.NewResponseController(rr).Flush(); !errors.Is(err, http.ErrHijacked) {
		t.Fatalf("Flush() after hijack = %v, want http.ErrHijacked", err)
	}
	if rr.Buffered() {
		t.Fatal("hijacked response should not remain buffered")
	}
	if rr.DetachAfterHijack(true) {
		t.Fatal("response recorder should report hijacked state by returning false")
	}
	req := requestWithResponseWriterBoundary(w)
	if DetachResponseWriterAfterHijack(rr, req, true) {
		t.Fatal("DetachResponseWriterAfterHijack() should report false after hijack")
	}
	if err := rr.WriteResponse(); err != nil {
		t.Fatalf("WriteResponse() after hijack returned error: %v", err)
	}
	if rr.Size() != 0 {
		t.Fatalf("size = %d, want 0 after hijack handshake", rr.Size())
	}
	if got := w.Written(); got != "" {
		t.Fatalf("unexpected buffered body write after hijack: %q", got)
	}
}

func TestResponseRecorderNestedDetach(t *testing.T) {
	for _, detached := range []bool{false, true} {
		name := "attached"
		if detached {
			name = "detached"
		}
		t.Run(name, func(t *testing.T) {
			inner := NewResponseRecorder(newHijackRespWriter(), nil, nil)
			// Include an intervening middleware wrapper in the recorder chain.
			outer := NewResponseRecorder(&ResponseWriterWrapper{ResponseWriter: inner}, nil, nil)
			outer.WriteHeader(http.StatusSwitchingProtocols)
			req := requestWithResponseWriterBoundary(inner)
			if !DetachResponseWriterAfterHijack(outer, req, detached) {
				t.Fatal("detach configuration failed")
			}
			conn, brw, err := http.NewResponseController(outer).Hijack()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			const payload = "stream payload"
			if _, err := conn.Write([]byte(payload)); err != nil {
				t.Fatal(err)
			}
			if _, err := brw.WriteString(payload); err != nil {
				t.Fatal(err)
			}
			if err := brw.Flush(); err != nil {
				t.Fatal(err)
			}
			want := 2 * len(payload)
			if detached {
				want = 0
			}
			for name, rr := range map[string]ResponseRecorder{"inner": inner, "outer": outer} {
				if rr.Size() != want {
					t.Errorf("%s recorder size = %d, want %d", name, rr.Size(), want)
				}
			}
			if DetachResponseWriterAfterHijack(outer, req, true) {
				t.Error("detach should fail after hijack")
			}
		})
	}
}

func TestDetachResponseWriterAfterHijackRejectsOpaqueInnerWriter(t *testing.T) {
	raw := newHijackRespWriter()
	opaque := struct{ http.ResponseWriter }{raw}
	recorder := NewResponseRecorder(opaque, nil, nil)
	req := requestWithResponseWriterBoundary(raw)

	if DetachResponseWriterAfterHijack(recorder, req, true) {
		t.Fatal("detach succeeded through a writer without Unwrap")
	}
}

func TestDetachResponseWriterAfterHijackAtBoundary(t *testing.T) {
	w := newHijackRespWriter()
	req := requestWithResponseWriterBoundary(w)
	if !DetachResponseWriterAfterHijack(w, req, true) {
		t.Fatal("detach failed at the server-owned writer")
	}
	if DetachResponseWriterAfterHijack(w, nil, true) {
		t.Fatal("detach succeeded without a request")
	}
}

func TestDetachResponseWriterAfterHijackRejectsCycles(t *testing.T) {
	raw := newHijackRespWriter()
	req := requestWithResponseWriterBoundary(raw)
	a := &cycleWriter{}
	b := &cycleWriter{next: a}
	a.next = b

	for name, w := range map[string]http.ResponseWriter{
		"uncomparable self-reference": uncomparableWriter{},
		"indirect cycle":              a,
	} {
		t.Run(name, func(t *testing.T) {
			if DetachResponseWriterAfterHijack(w, req, true) {
				t.Fatal("detach succeeded without reaching the server-owned writer")
			}
		})
	}
}

func requestWithResponseWriterBoundary(w http.ResponseWriter) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := context.WithValue(req.Context(), responseWriterBoundaryCtxKey, w)
	return req.WithContext(ctx)
}

// targetIface is an interface that only the innermost writer in the tests
// below implements; it's used to assert UnwrapResponseWriterAs walks past
// outer wrappers to find it.
type targetIface interface {
	http.ResponseWriter
	magic() string
}

type targetWriter struct {
	baseRespWriter
}

func (*targetWriter) magic() string { return "ok" }

// plainWrapper wraps an http.ResponseWriter and forwards only the mandatory
// methods. It implements Unwrap() so the helper can traverse it.
type plainWrapper struct{ inner http.ResponseWriter }

func (p *plainWrapper) Header() http.Header         { return p.inner.Header() }
func (p *plainWrapper) Write(b []byte) (int, error) { return p.inner.Write(b) }
func (p *plainWrapper) WriteHeader(statusCode int)  { p.inner.WriteHeader(statusCode) }
func (p *plainWrapper) Unwrap() http.ResponseWriter { return p.inner }

func TestUnwrapResponseWriterAs(t *testing.T) {
	inner := &targetWriter{}
	for _, tc := range []struct {
		name string
		w    http.ResponseWriter
		ok   bool
	}{
		{"direct", inner, true},
		{"single wrapper", &ResponseWriterWrapper{ResponseWriter: inner}, true},
		{"multiple wrappers", &plainWrapper{inner: &ResponseWriterWrapper{ResponseWriter: &plainWrapper{inner: inner}}}, true},
		{"not found", &ResponseWriterWrapper{ResponseWriter: &baseRespWriter{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := UnwrapResponseWriterAs[targetIface](tc.w)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && got.magic() != "ok" {
				t.Errorf("unexpected writer returned: %v", got)
			}
		})
	}
}

type selfUnwrapWriter struct{ baseRespWriter }

func (s *selfUnwrapWriter) Unwrap() http.ResponseWriter { return s }

func TestUnwrapResponseWriterAs_StopsOnSelfReference(t *testing.T) {
	// A wrapper whose Unwrap returns itself must not loop forever.
	loop := &selfUnwrapWriter{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = UnwrapResponseWriterAs[targetIface](loop)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UnwrapResponseWriterAs hung on self-referential Unwrap")
	}
}

// uncomparableWriter contains a slice so the concrete type is not comparable.
// The previous `next == w` guard panics on this shape. Methods use value
// receivers so the wrapper is stored as a non-pointer in the interface.
type uncomparableWriter struct {
	hdr http.Header
	_   []byte
}

func (u uncomparableWriter) Header() http.Header         { return u.hdr }
func (u uncomparableWriter) Write(b []byte) (int, error) { return len(b), nil }
func (u uncomparableWriter) WriteHeader(int)             {}
func (u uncomparableWriter) Unwrap() http.ResponseWriter { return u }

func TestUnwrapResponseWriterAs_UncomparableWriter(t *testing.T) {
	w := uncomparableWriter{}
	done := make(chan struct{})
	var panicked any
	go func() {
		defer close(done)
		defer func() { panicked = recover() }()
		_, _ = UnwrapResponseWriterAs[targetIface](w)
	}()
	select {
	case <-done:
		if panicked != nil {
			t.Fatalf("panicked on uncomparable writer: %v", panicked)
		}
	case <-time.After(time.Second):
		t.Fatal("UnwrapResponseWriterAs hung on uncomparable self-unwrap")
	}
}

type cycleWriter struct {
	baseRespWriter
	next http.ResponseWriter
}

func (c *cycleWriter) Unwrap() http.ResponseWriter { return c.next }

func TestUnwrapResponseWriterAs_StopsOnIndirectCycle(t *testing.T) {
	a := &cycleWriter{}
	b := &cycleWriter{next: a}
	a.next = b
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = UnwrapResponseWriterAs[targetIface](a)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UnwrapResponseWriterAs hung on A→B→A unwrap cycle")
	}
}

type headerSpy struct {
	baseRespWriter
	status int
}

func (h *headerSpy) WriteHeader(code int) { h.status = code }

func TestRecordHijackedStatus(t *testing.T) {
	inner := &headerSpy{}
	rec := NewResponseRecorder(inner, new(bytes.Buffer), nil)
	wrapped := &ResponseWriterWrapper{ResponseWriter: rec}

	if rec.Status() != 0 {
		t.Fatalf("status = %d, want 0 before hijack", rec.Status())
	}
	RecordHijackedStatus(wrapped, http.StatusOK)
	if rec.Status() != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Status())
	}
	if inner.status != 0 {
		t.Errorf("WriteHeader(%d) called on inner writer; hijack must not write again", inner.status)
	}
}

type readerOnly struct{ io.Reader }

func TestResponseWriterWrapperReadFromConcurrent(t *testing.T) {
	const size = 64*1024 + 7
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			payload := bytes.Repeat([]byte{byte(g + 1)}, size)
			for range 20 {
				var dst baseRespWriter
				w := &ResponseWriterWrapper{ResponseWriter: &dst}
				n, err := w.ReadFrom(&readerOnly{bytes.NewReader(payload)})
				if err != nil {
					t.Errorf("ReadFrom() err = %v", err)
					return
				}
				if n != size || !bytes.Equal(dst, payload) {
					t.Errorf("ReadFrom() copied %d bytes (want %d), data mismatch", n, size)
					return
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkResponseWriterWrapperReadFrom(b *testing.B) {
	payload := make([]byte, 64*1024)
	rec := httptest.NewRecorder()
	rec.Body = nil
	rec.WriteHeader(http.StatusOK)

	rww := &ResponseWriterWrapper{ResponseWriter: rec}
	var br bytes.Reader
	src := &readerOnly{&br}

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		br.Reset(payload)
		if _, err := rww.ReadFrom(src); err != nil {
			b.Fatal(err)
		}
	}
}

// A proxy may write a WebSocket close message while it is still copying.
func TestHijackedConnConcurrentWrites(t *testing.T) {
	underlying := newHijackRespWriter()
	client, server := net.Pipe()
	underlying.conn = server
	go io.Copy(io.Discard, client) //nolint:errcheck
	defer client.Close()

	rec := NewResponseRecorder(underlying, nil, nil)
	conn, _, err := http.NewResponseController(rec).Hijack()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 100 {
				if _, err := conn.Write([]byte("hello")); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if rec.Size() != 1000 {
		t.Errorf("Size() = %d, want 1000", rec.Size())
	}
}
