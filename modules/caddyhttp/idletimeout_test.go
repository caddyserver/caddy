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
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type readDeadlineRecorder struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
	failAt    int
}

func (w *readDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, deadline)
	if len(w.deadlines) == w.failAt {
		return errors.New("deadline failure")
	}
	return nil
}

func (w *readDeadlineRecorder) snapshot() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Time(nil), w.deadlines...)
}

type blockingReadCloser struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingReadCloser) Read([]byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	return 0, io.EOF
}

func (*blockingReadCloser) Close() error { return nil }

// pacedReader emits chunkCount chunks of chunkSize bytes, sleeping delay
// before each one, simulating a client that trickles a request body.
type pacedReader struct {
	delay      time.Duration
	chunkSize  int
	chunkCount int
}

func (p *pacedReader) Read(b []byte) (int, error) {
	if p.chunkCount <= 0 {
		return 0, io.EOF
	}
	time.Sleep(p.delay)
	p.chunkCount--
	n := copy(b, make([]byte, p.chunkSize))
	return n, nil
}

func TestIdleTimeoutReader(t *testing.T) {
	const timeout = 150 * time.Millisecond

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       http.NewResponseController(w),
			Deadline:   IdleDeadline{Timeout: timeout},
			Logger:     zap.NewNop(),
		}
		_, err := io.Copy(io.Discard, wrapped)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Run("slow but steadily progressing upload is not killed", func(t *testing.T) {
		// each gap is well under timeout, but the cumulative transfer
		// time is well over it; a hard deadline would kill this
		body := &pacedReader{delay: timeout / 4, chunkSize: 8, chunkCount: 8}
		resp, err := http.Post(srv.URL, "application/octet-stream", body)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("stalled upload is aborted", func(t *testing.T) {
		// a single gap that exceeds timeout must trip the deadline
		body := &pacedReader{delay: timeout * 4, chunkSize: 8, chunkCount: 2}
		resp, err := http.Post(srv.URL, "application/octet-stream", body)
		if err != nil {
			// the connection may also be reset outright, which is fine
			return
		}
		defer resp.Body.Close()
		assert.NotEqual(t, http.StatusOK, resp.StatusCode)
	})
}

func TestIdleTimeoutReaderClearsDeadlineAtEOF(t *testing.T) {
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser: io.NopCloser(strings.NewReader("body")),
		Ctrl:       http.NewResponseController(w),
		Deadline:   IdleDeadline{Timeout: time.Second},
		Logger:     zap.NewNop(),
	}

	_, err := io.Copy(io.Discard, r)
	require.NoError(t, err)
	deadlines := w.snapshot()
	require.NotEmpty(t, deadlines)
	assert.True(t, deadlines[len(deadlines)-1].IsZero())
}

func TestIdleTimeoutReaderTerminalError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		err          error
		keepDeadline bool
	}{
		{"timeout", os.ErrDeadlineExceeded, true},
		{"wrapped timeout", fmt.Errorf("read body: %w", os.ErrDeadlineExceeded), true},
		{"EOF", io.EOF, false},
		{"other error", errors.New("read failed"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(-time.Second)
			w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			r := &IdleTimeoutReader{
				ReadCloser:    io.NopCloser(iotest.ErrReader(tc.err)),
				Ctrl:          http.NewResponseController(w),
				Deadline:      IdleDeadline{Timeout: time.Hour, HardDeadline: deadline},
				Logger:        zap.NewNop(),
				DrainDeadline: true,
			}
			_, err := r.Read(make([]byte, 1))
			require.ErrorIs(t, err, tc.err)
			want := time.Time{}
			if tc.keepDeadline {
				want = deadline
			}
			deadlines := w.snapshot()
			require.NotEmpty(t, deadlines)
			assert.Equal(t, want, deadlines[len(deadlines)-1], "after Read")
			r.HandlerDone()
			deadlines = w.snapshot()
			assert.Equal(t, want, deadlines[len(deadlines)-1], "after HandlerDone")

			_, err = r.Read(make([]byte, 1))
			require.ErrorIs(t, err, tc.err)
			r.HandlerDone()
			assert.Equal(t, deadlines, w.snapshot(), "late reads and repeated completion must not change deadlines")
		})
	}
}

// Only an expired deadline successfully installed for a draining request may
// survive a timeout; a failed replacement must not change that decision.
func TestIdleTimeoutReaderTimeoutDeadlineCleanup(t *testing.T) {
	for _, tc := range []struct {
		name        string
		drain       bool
		initial     time.Duration
		replacement time.Duration
		failAt      int
		wrapped     bool
		wantClear   bool
		wantCalls   int
	}{
		{name: "early timeout", drain: true, initial: time.Hour, wantClear: true, wantCalls: 2},
		{name: "wrapped early timeout", drain: true, initial: time.Hour, wrapped: true, wantClear: true, wantCalls: 2},
		{name: "expired without drain", initial: -time.Hour, wantClear: true, wantCalls: 2},
		{name: "initial installation fails", drain: true, initial: -time.Hour, failAt: 1, wantCalls: 1},
		{name: "failed expired replacement", drain: true, initial: time.Hour, replacement: -time.Hour, failAt: 2, wantClear: true, wantCalls: 3},
		{name: "failed future replacement", drain: true, initial: -time.Hour, replacement: time.Hour, failAt: 2, wantCalls: 2},
		{name: "failed clear retries at completion", drain: true, initial: time.Hour, failAt: 2, wantClear: true, wantCalls: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), failAt: tc.failAt}
			terminalErr := error(os.ErrDeadlineExceeded)
			if tc.wrapped {
				terminalErr = fmt.Errorf("read body: %w", terminalErr)
			}
			r := &IdleTimeoutReader{
				ReadCloser: io.NopCloser(iotest.ErrReader(terminalErr)),
				Ctrl:       http.NewResponseController(w),
				Deadline:   IdleDeadline{Timeout: tc.initial},
				Logger:     zap.NewNop(), DrainDeadline: tc.drain,
			}
			// Install once, then exercise a failed replacement during Read.
			if tc.replacement != 0 {
				r.setDeadlineLocked("initial deadline")
				r.Deadline.Timeout = tc.replacement
			}
			_, err := r.Read(make([]byte, 1))
			require.ErrorIs(t, err, terminalErr)
			afterRead := w.snapshot()
			if tc.wantClear {
				require.True(t, afterRead[len(afterRead)-1].IsZero(), "must attempt clearing after Read")
			}
			r.HandlerDone()
			deadlines := w.snapshot()
			require.Len(t, deadlines, tc.wantCalls)
			if tc.wantClear {
				assert.True(t, deadlines[len(deadlines)-1].IsZero())
			} else if tc.failAt != 1 {
				assert.True(t, deadlines[0].Before(time.Now()), "the successfully installed deadline expired")
			}
			_, err = r.Read(make([]byte, 1))
			require.ErrorIs(t, err, terminalErr)
			r.HandlerDone()
			assert.Equal(t, deadlines, w.snapshot(), "late reads and completion must leave deadlines alone")
		})
	}
}

func TestIdleTimeoutReaderTimeoutAfterOverride(t *testing.T) {
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser:    io.NopCloser(iotest.ErrReader(os.ErrDeadlineExceeded)),
		Ctrl:          http.NewResponseController(w),
		Deadline:      IdleDeadline{Timeout: time.Hour},
		Logger:        zap.NewNop(),
		DrainDeadline: true,
	}
	restore := r.Override(-time.Second, 0)
	_, err := r.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	deadlines := w.snapshot()
	require.NotEmpty(t, deadlines)
	expired := deadlines[0]
	require.True(t, expired.Before(time.Now()))
	assert.Equal(t, expired, deadlines[len(deadlines)-1])

	// Unwinding a route-level timeout must not rearm the longer server timeout.
	restore()
	r.HandlerDone()
	deadlines = w.snapshot()
	assert.Equal(t, expired, deadlines[len(deadlines)-1])
}

func TestIdleTimeoutReaderHandlerDone(t *testing.T) {
	body := &blockingReadCloser{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser: body,
		Ctrl:       http.NewResponseController(w),
		Deadline:   IdleDeadline{Timeout: time.Second},
		Logger:     zap.NewNop(),
	}

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = r.Read(make([]byte, 1))
	}()
	<-body.started

	r.HandlerDone()
	deadlines := w.snapshot()
	require.Len(t, deadlines, 1)
	assert.False(t, deadlines[0].IsZero())

	close(body.release)
	<-readDone
	_, _ = r.Read(make([]byte, 1))
	r.HandlerDone()
	assert.Len(t, w.snapshot(), len(deadlines))
}

func TestIdleTimeoutReaderHandlerDoneAfterResetFailure(t *testing.T) {
	w := &readDeadlineRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		failAt:           2,
	}
	r := &IdleTimeoutReader{
		ReadCloser: io.NopCloser(strings.NewReader("body")),
		Ctrl:       http.NewResponseController(w),
		Deadline:   IdleDeadline{Timeout: time.Second},
		Logger:     zap.NewNop(),
	}

	_, _ = r.Read(make([]byte, 1))
	_, _ = r.Read(make([]byte, 1))
	r.HandlerDone()

	deadlines := w.snapshot()
	require.Len(t, deadlines, 2)
	assert.False(t, deadlines[0].IsZero())
	assert.False(t, deadlines[1].IsZero())
}

func TestIdleTimeoutReaderHandlerDoneRetriesTerminalClear(t *testing.T) {
	w := &readDeadlineRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		failAt:           3,
	}
	r := &IdleTimeoutReader{
		ReadCloser: io.NopCloser(strings.NewReader("body")),
		Ctrl:       http.NewResponseController(w),
		Deadline:   IdleDeadline{Timeout: time.Second},
		Logger:     zap.NewNop(),
	}

	_, err := io.Copy(io.Discard, r)
	require.NoError(t, err)
	r.HandlerDone()

	deadlines := w.snapshot()
	require.Len(t, deadlines, 4)
	assert.False(t, deadlines[0].IsZero())
	assert.False(t, deadlines[1].IsZero())
	assert.True(t, deadlines[2].IsZero())
	assert.True(t, deadlines[3].IsZero())
}

func TestIdleTimeoutReaderHandlerDoneArmsDrain(t *testing.T) {
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser:    io.NopCloser(strings.NewReader("body")),
		Ctrl:          http.NewResponseController(w),
		Deadline:      IdleDeadline{Timeout: time.Second},
		Logger:        zap.NewNop(),
		DrainDeadline: true,
	}

	r.HandlerDone()
	deadlines := w.snapshot()
	require.Len(t, deadlines, 1)
	assert.False(t, deadlines[0].IsZero())
}

func TestIdleTimeoutReaderHandlerDoneArmsDrainAfterHandlerDeadline(t *testing.T) {
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser:    io.NopCloser(strings.NewReader("body")),
		Ctrl:          http.NewResponseController(w),
		Deadline:      IdleDeadline{Timeout: time.Second},
		Logger:        zap.NewNop(),
		DrainDeadline: true,
	}
	handlerDeadline := time.Now().Add(time.Hour)
	require.NoError(t, r.SetReadDeadline(handlerDeadline))

	r.HandlerDone()
	deadlines := w.snapshot()
	require.Len(t, deadlines, 2)
	assert.False(t, deadlines[1].IsZero())
	assert.True(t, deadlines[1].Before(handlerDeadline))
}

func TestIdleTimeoutReaderHandlerDoneWithoutDrainDeadline(t *testing.T) {
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser: io.NopCloser(strings.NewReader("body")),
		Ctrl:       http.NewResponseController(w),
		Deadline:   IdleDeadline{Timeout: time.Second},
		Logger:     zap.NewNop(),
	}

	r.HandlerDone()
	assert.Empty(t, w.snapshot())
}

func TestIdleTimeoutReaderAfterHandlerReturnsHTTP2(t *testing.T) {
	lateBody := make(chan io.ReadCloser, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       http.NewResponseController(w),
			Deadline:   IdleDeadline{Timeout: time.Second},
			Logger:     zap.NewNop(),
		}
		defer wrapped.HandlerDone()
		lateBody <- wrapped
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	resp, err := srv.Client().Post(srv.URL, "text/plain", strings.NewReader("body"))
	require.NoError(t, err)
	responseBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 2, resp.ProtoMajor)
	require.Equal(t, "ok", string(responseBody))

	readResult := make(chan error, 1)
	go func() {
		var result error
		defer func() {
			if recovered := recover(); recovered != nil {
				result = fmt.Errorf("late request-body read panicked: %v", recovered)
			}
			readResult <- result
		}()
		_, _ = io.Copy(io.Discard, <-lateBody)
	}()
	select {
	case err := <-readResult:
		assert.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("late request-body read did not return")
	}
}

func TestIdleTimeoutReaderHandlerDonePreservesHTTP1Connection(t *testing.T) {
	const idle = 100 * time.Millisecond

	remoteAddresses := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser:    r.Body,
			Ctrl:          http.NewResponseController(w),
			Deadline:      IdleDeadline{Timeout: idle},
			Logger:        zap.NewNop(),
			DrainDeadline: r.ProtoMajor == 1 && r.ContentLength != 0,
		}
		defer wrapped.HandlerDone()
		remoteAddresses <- r.RemoteAddr
		if r.Method == http.MethodPost {
			_, _ = wrapped.Read(make([]byte, 1))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	transport := &http.Transport{MaxConnsPerHost: 1}
	client := &http.Client{Transport: transport}
	defer transport.CloseIdleConnections()

	resp, err := client.Post(srv.URL, "text/plain", strings.NewReader("body"))
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	firstAddress := <-remoteAddresses

	time.Sleep(3 * idle)
	resp, err = client.Get(srv.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Equal(t, firstAddress, <-remoteAddresses)
}

func TestIdleTimeoutReaderDeadlineClearedAfterBodyEOF(t *testing.T) {
	const idle = 150 * time.Millisecond

	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer upstream.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       http.NewResponseController(w),
			Deadline:   IdleDeadline{Timeout: idle},
			Logger:     zap.NewNop(),
		}
		defer wrapped.HandlerDone()

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstream.URL, wrapped)
		if err != nil {
			t.Error(err)
			return
		}
		upReq.ContentLength = r.ContentLength
		resp, err := http.DefaultClient.Do(upReq)
		if err != nil {
			t.Error(err)
			return
		}
		_ = resp.Body.Close()

		select {
		case <-r.Context().Done():
			w.WriteHeader(http.StatusTeapot)
		case <-time.After(3 * idle):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	resp, err := http.Post(srv.URL, "application/octet-stream", strings.NewReader("{}"))
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestIdleTimeoutReader_HardDeadlineCapsIdleReset(t *testing.T) {
	const idle = 500 * time.Millisecond
	const hard = 200 * time.Millisecond

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       http.NewResponseController(w),
			Deadline: IdleDeadline{
				Timeout:      idle,
				HardDeadline: time.Now().Add(hard),
			},
			Logger: zap.NewNop(),
		}
		_, err := io.Copy(io.Discard, wrapped)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// each gap is under the idle timeout, so the connection is never
	// idle, but the cumulative transfer time exceeds hardDeadline: an
	// explicit hard ceiling must still cut it off despite the ongoing
	// idle-reset activity
	body := &pacedReader{delay: hard, chunkSize: 8, chunkCount: 8}
	resp, err := http.Post(srv.URL, "application/octet-stream", body)
	if err != nil {
		// the connection may also be reset outright, which is fine
		return
	}
	defer resp.Body.Close()
	assert.NotEqual(t, http.StatusOK, resp.StatusCode)
}

func TestIdleTimeoutReader_MinRateCatchesTrickle(t *testing.T) {
	const idle = 250 * time.Millisecond
	const chunkDelay = 150 * time.Millisecond

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       http.NewResponseController(w),
			Deadline: IdleDeadline{
				Start:   time.Now(),
				Timeout: idle,
				// a huge min rate means even a full-size read call
				// earns virtually no extra credit, so a byte-sized
				// trickle can't keep the connection alive past idle
				MinRate: 100_000_000,
			},
			Logger: zap.NewNop(),
		}
		_, err := io.Copy(io.Discard, wrapped)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// each individual gap (150ms) is under the idle window (250ms), so
	// pure idle-reset alone would never trip; MinRate must still catch
	// this trickle since it never earns meaningful credit
	body := &pacedReader{delay: chunkDelay, chunkSize: 1, chunkCount: 6}
	resp, err := http.Post(srv.URL, "application/octet-stream", body)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	assert.NotEqual(t, http.StatusOK, resp.StatusCode)
}

func TestIdleTimeoutReader_MinRateAllowsSustainedRate(t *testing.T) {
	const idle = 250 * time.Millisecond
	const chunkDelay = 100 * time.Millisecond
	const minRate = 1000 // bytes/second

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutReader{
			ReadCloser: r.Body,
			Ctrl:       http.NewResponseController(w),
			Deadline: IdleDeadline{
				Start:   time.Now(),
				Timeout: idle,
				MinRate: minRate,
			},
			Logger: zap.NewNop(),
		}
		_, err := io.Copy(io.Discard, wrapped)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 200 bytes every 100ms is 2000 bytes/second, comfortably above the
	// 1000 bytes/second minRate, so credit earned per chunk (200ms)
	// outpaces the real time elapsed per chunk (100ms): this transfer
	// must complete despite exceeding the idle window cumulatively
	body := &pacedReader{delay: chunkDelay, chunkSize: 200, chunkCount: 8}
	resp, err := http.Post(srv.URL, "application/octet-stream", body)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestIdleTimeoutWriter(t *testing.T) {
	const timeout = 150 * time.Millisecond

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutWriter{
			ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: w},
			Ctrl:                  http.NewResponseController(w),
			Deadline:              IdleDeadline{Timeout: timeout},
			Logger:                zap.NewNop(),
		}
		flusher, _ := wrapped.ResponseWriterWrapper.ResponseWriter.(http.Flusher)
		for range 8 {
			time.Sleep(timeout / 4)
			_, err := wrapped.Write(make([]byte, 8))
			if err != nil {
				t.Errorf("unexpected write error: %v", err)
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	// each write gap is well under timeout, but the cumulative streaming
	// time is well over it; a hard deadline would kill this response
	resp, err := http.Get(srv.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	n, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	assert.EqualValues(t, 64, n)
}

func TestIdleTimeoutWriter_HardDeadlineCapsIdleReset(t *testing.T) {
	const idle = 500 * time.Millisecond
	const hard = 200 * time.Millisecond

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutWriter{
			ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: w},
			Ctrl:                  http.NewResponseController(w),
			Deadline: IdleDeadline{
				Timeout:      idle,
				HardDeadline: time.Now().Add(hard),
			},
			Logger: zap.NewNop(),
		}
		flusher, _ := wrapped.ResponseWriterWrapper.ResponseWriter.(http.Flusher)
		for range 8 {
			time.Sleep(hard)
			if _, err := wrapped.Write(make([]byte, 8)); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	// each write gap is under the idle timeout, so the connection is
	// never idle, but the cumulative streaming time exceeds
	// hardDeadline: an explicit hard ceiling must still cut it off,
	// whether that surfaces as a failed request, a truncated body, or
	// both
	resp, err := http.Get(srv.URL)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	n, err := io.Copy(io.Discard, resp.Body)
	if err == nil {
		assert.Less(t, n, int64(64))
	}
}

// TestIdleTimeoutWriter_Streaming covers #8118: on HTTP/2 the write
// deadline is a timer that resets the stream when it fires, so a
// deadline left armed between writes kills a stream that merely pauses.
func TestIdleTimeoutWriter_Streaming(t *testing.T) {
	const idle = 100 * time.Millisecond
	const interval = 250 * time.Millisecond
	const count = 3

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &IdleTimeoutWriter{
			ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: w},
			Ctrl:                  http.NewResponseController(w),
			Deadline:              IdleDeadline{Timeout: idle},
			Logger:                zap.NewNop(),
			ClearBetweenWrites:    r.ProtoMajor == 2,
		}
		defer wrapped.HandlerDone()
		wrapped.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(wrapped)

		for i := range count {
			time.Sleep(interval)
			if _, err := fmt.Fprintf(wrapped, "data: %d\n\n", i); err != nil {
				t.Logf("write error: %v", err)
				return
			}
			if err := rc.Flush(); err != nil {
				t.Logf("flush error: %v", err)
				return
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 2, resp.ProtoMajor)

	scanner := bufio.NewScanner(resp.Body)
	var linesRead int
	for scanner.Scan() {
		linesRead++
	}
	require.NoError(t, scanner.Err())
	require.Equal(t, 2*count, linesRead)
}

// writeDeadlineRecorder records every write deadline set on it.
type writeDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *writeDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestIdleTimeoutWriter_ClearBetweenWrites(t *testing.T) {
	const idle = time.Hour
	hard := time.Now().Add(2 * time.Hour)

	// the values recorded for each SetWriteDeadline call
	const (
		idleSet  = "idle"
		zeroSet  = "zero"
		hardSet  = "hard"
		otherSet = "other"
	)

	for i, tc := range []struct {
		name     string
		clear    bool
		hard     bool
		idle     time.Duration
		ops      func(w *IdleTimeoutWriter) error
		expected []string
	}{
		{
			name:     "write keeps the deadline when not clearing",
			ops:      func(w *IdleTimeoutWriter) error { _, err := w.Write([]byte("x")); return err },
			expected: []string{idleSet},
		},
		{
			name:     "write clears the deadline",
			clear:    true,
			ops:      func(w *IdleTimeoutWriter) error { _, err := w.Write([]byte("x")); return err },
			expected: []string{idleSet, zeroSet},
		},
		{
			name:     "write puts back the hard deadline",
			clear:    true,
			hard:     true,
			ops:      func(w *IdleTimeoutWriter) error { _, err := w.Write([]byte("x")); return err },
			expected: []string{idleSet, hardSet},
		},
		{
			name:     "empty write leaves the deadline alone",
			clear:    true,
			hard:     true,
			ops:      func(w *IdleTimeoutWriter) error { _, err := w.Write(nil); return err },
			expected: nil,
		},
		{
			name:     "read from clears the deadline",
			clear:    true,
			ops:      func(w *IdleTimeoutWriter) error { _, err := w.ReadFrom(bytes.NewReader([]byte("x"))); return err },
			expected: []string{idleSet, zeroSet},
		},
		{
			name:     "flush is bounded by the idle deadline",
			ops:      func(w *IdleTimeoutWriter) error { return w.FlushError() },
			expected: []string{idleSet},
		},
		{
			name:     "flush clears the deadline",
			clear:    true,
			ops:      func(w *IdleTimeoutWriter) error { return w.FlushError() },
			expected: []string{idleSet, zeroSet},
		},
		{
			name:  "handler done arms a deadline for unflushed writes",
			clear: true,
			ops: func(w *IdleTimeoutWriter) error {
				_, err := w.Write([]byte("x"))
				w.HandlerDone()
				return err
			},
			expected: []string{idleSet, zeroSet, idleSet},
		},
		{
			name:  "handler done does nothing after a flush",
			clear: true,
			ops: func(w *IdleTimeoutWriter) error {
				if _, err := w.Write([]byte("x")); err != nil {
					return err
				}
				err := w.FlushError()
				w.HandlerDone()
				return err
			},
			expected: []string{idleSet, zeroSet, idleSet, zeroSet},
		},
		{
			name:  "hard deadline is restored for each operation",
			clear: true,
			hard:  true,
			idle:  3 * time.Hour,
			ops: func(w *IdleTimeoutWriter) error {
				if _, err := w.Write([]byte("x")); err != nil {
					return err
				}
				if _, err := w.Write([]byte("x")); err != nil {
					return err
				}
				w.HandlerDone()
				return nil
			},
			expected: []string{hardSet, hardSet, hardSet, hardSet, hardSet},
		},
		{
			name: "handler done does nothing when not clearing",
			ops: func(w *IdleTimeoutWriter) error {
				_, err := w.Write([]byte("x"))
				w.HandlerDone()
				return err
			},
			expected: []string{idleSet},
		},
	} {
		timeout := idle
		if tc.idle > 0 {
			timeout = tc.idle
		}
		rec := &writeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		w := &IdleTimeoutWriter{
			ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: rec},
			Ctrl:                  http.NewResponseController(rec),
			Deadline:              IdleDeadline{Timeout: timeout},
			Logger:                zap.NewNop(),
			ClearBetweenWrites:    tc.clear,
		}
		if tc.hard {
			w.Deadline.HardDeadline = hard
		}

		before := time.Now()
		if err := tc.ops(w); err != nil {
			t.Errorf("Test %d (%s): unexpected error: %v", i, tc.name, err)
		}
		after := time.Now()

		var actual []string
		for _, d := range rec.deadlines {
			switch {
			case d.IsZero():
				actual = append(actual, zeroSet)
			case d.Equal(hard):
				actual = append(actual, hardSet)
			case !d.Before(before.Add(idle)) && !d.After(after.Add(idle)):
				actual = append(actual, idleSet)
			default:
				actual = append(actual, otherSet)
			}
		}
		assert.Equal(t, tc.expected, actual, "Test %d (%s)", i, tc.name)
	}
}

func TestIdleTimeoutWriter_HandlerDeadline(t *testing.T) {
	const idle = time.Hour
	now := time.Now()
	earlier := now.Add(30 * time.Minute)
	later := now.Add(2 * time.Hour)
	hard := now.Add(20 * time.Minute)

	// the values recorded for each SetWriteDeadline call
	const (
		idleSet    = "idle"
		zeroSet    = "zero"
		earlierSet = "earlier"
		laterSet   = "later"
		hardSet    = "hard"
		otherSet   = "other"
	)

	for i, tc := range []struct {
		name      string
		clear     bool
		hard      bool
		deadlines []time.Time
		expected  []string
	}{
		{
			name:      "earlier handler deadline caps the idle reset",
			deadlines: []time.Time{earlier},
			expected:  []string{earlierSet, earlierSet},
		},
		{
			name:      "clearing puts back the handler deadline",
			clear:     true,
			deadlines: []time.Time{earlier},
			expected:  []string{earlierSet, earlierSet, earlierSet},
		},
		{
			name:      "later handler deadline doesn't loosen the idle timeout",
			deadlines: []time.Time{later},
			expected:  []string{laterSet, idleSet},
		},
		{
			name:      "clearing puts back a later handler deadline",
			clear:     true,
			deadlines: []time.Time{later},
			expected:  []string{laterSet, idleSet, laterSet},
		},
		{
			name:      "zero handler deadline removes the ceiling",
			deadlines: []time.Time{earlier, {}},
			expected:  []string{earlierSet, zeroSet, idleSet},
		},
		{
			name:      "earlier hard deadline stays the ceiling",
			clear:     true,
			hard:      true,
			deadlines: []time.Time{earlier},
			expected:  []string{earlierSet, hardSet, hardSet},
		},
	} {
		rec := &writeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		w := &IdleTimeoutWriter{
			ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: rec},
			Ctrl:                  http.NewResponseController(rec),
			Deadline:              IdleDeadline{Timeout: idle},
			Logger:                zap.NewNop(),
			ClearBetweenWrites:    tc.clear,
		}
		if tc.hard {
			w.Deadline.HardDeadline = hard
		}

		// handlers usually reach the writer through other wrappers
		ctrl := http.NewResponseController(&ResponseWriterWrapper{ResponseWriter: w})
		for _, d := range tc.deadlines {
			require.NoError(t, ctrl.SetWriteDeadline(d))
		}

		before := time.Now()
		_, err := w.Write([]byte("x"))
		require.NoError(t, err)
		after := time.Now()

		var actual []string
		for _, d := range rec.deadlines {
			switch {
			case d.IsZero():
				actual = append(actual, zeroSet)
			case d.Equal(earlier):
				actual = append(actual, earlierSet)
			case d.Equal(later):
				actual = append(actual, laterSet)
			case d.Equal(hard):
				actual = append(actual, hardSet)
			case !d.Before(before.Add(idle)) && !d.After(after.Add(idle)):
				actual = append(actual, idleSet)
			default:
				actual = append(actual, otherSet)
			}
		}
		assert.Equal(t, tc.expected, actual, "Test %d (%s)", i, tc.name)
	}
}

// readFromCounter is a fake http.ResponseWriter that records how many
// times ReadFrom was called on it and the size of the largest call, so
// tests can assert on chunking behavior deterministically instead of
// depending on real TCP timing.
type readFromCounter struct {
	*httptest.ResponseRecorder
	calls        int
	maxCall      int
	total        int64
	readers      []io.Reader
	writeCalls   int
	maxWriteCall int
}

func (c *readFromCounter) SetWriteDeadline(time.Time) error { return nil }

func (c *readFromCounter) ReadFrom(r io.Reader) (int64, error) {
	c.calls++
	c.readers = append(c.readers, r)
	n, err := io.Copy(io.Discard, r)
	c.total += n
	if int(n) > c.maxCall {
		c.maxCall = int(n)
	}
	return n, err
}

func (c *readFromCounter) Write(p []byte) (int, error) {
	c.writeCalls++
	if len(p) > c.maxWriteCall {
		c.maxWriteCall = len(p)
	}
	return c.ResponseRecorder.Write(p)
}

func TestIdleTimeoutWriter_ReadFromChunksLargeTransfer(t *testing.T) {
	const size = DefaultMaxWriteChunk*3 + 100 // 3 full chunks plus a partial tail

	counter := &readFromCounter{ResponseRecorder: httptest.NewRecorder()}
	wrapped := &IdleTimeoutWriter{
		ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: counter},
		Ctrl:                  http.NewResponseController(counter),
		Deadline:              IdleDeadline{Timeout: time.Second},
		Logger:                zap.NewNop(),
	}

	n, err := wrapped.ReadFrom(bytes.NewReader(make([]byte, size)))
	require.NoError(t, err)
	assert.EqualValues(t, size, n)
	assert.EqualValues(t, size, counter.total)
	assert.LessOrEqual(t, counter.maxCall, DefaultMaxWriteChunk,
		"no single underlying ReadFrom call should cover more than DefaultMaxWriteChunk bytes, "+
			"since SetWriteDeadline bounds the whole call it precedes, not just a stall within it")
	assert.Equal(t, 4, counter.calls, "expected 3 full chunks plus a partial tail chunk")
}

func TestIdleTimeoutWriter_ReadFromDoesNotNestLimitedReader(t *testing.T) {
	const size = DefaultMaxWriteChunk * 2

	counter := &readFromCounter{ResponseRecorder: httptest.NewRecorder()}
	wrapped := &IdleTimeoutWriter{
		ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: counter},
		Ctrl:                  http.NewResponseController(counter),
		Deadline:              IdleDeadline{Timeout: time.Second},
		Logger:                zap.NewNop(),
	}

	lr := &io.LimitedReader{R: bytes.NewReader(make([]byte, size+100)), N: size}
	n, err := wrapped.ReadFrom(lr)
	require.NoError(t, err)
	assert.EqualValues(t, size, n)
	assert.EqualValues(t, 0, lr.N)
	assert.Equal(t, 2, counter.calls, "exact chunk multiple should not make an extra EOF call")
	assert.LessOrEqual(t, counter.maxCall, DefaultMaxWriteChunk)
	for _, got := range counter.readers {
		limited, ok := got.(*io.LimitedReader)
		require.True(t, ok)
		assert.Same(t, lr.R, limited.R, "must not nest limited readers, or net.sendFile won't find the file")
	}

	// An error mid-chunk must still update lr.N to reflect the unread remainder.
	boom := errors.New("read failed")
	errLR := &io.LimitedReader{
		R: io.MultiReader(bytes.NewReader(make([]byte, 100)), iotest.ErrReader(boom)),
		N: size,
	}
	n, err = wrapped.ReadFrom(errLR)
	require.ErrorIs(t, err, boom)
	assert.EqualValues(t, 100, n)
	assert.EqualValues(t, size-100, errLR.N)
}

func TestIdleTimeoutWriter_WriteChunksLargePayload(t *testing.T) {
	const size = DefaultMaxWriteChunk*2 + 1

	counter := &readFromCounter{ResponseRecorder: httptest.NewRecorder()}
	wrapped := &IdleTimeoutWriter{
		ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: counter},
		Ctrl:                  http.NewResponseController(counter),
		Deadline:              IdleDeadline{Timeout: time.Second},
		Logger:                zap.NewNop(),
	}

	n, err := wrapped.Write(make([]byte, size))
	require.NoError(t, err)
	assert.EqualValues(t, size, n)
	assert.EqualValues(t, size, counter.ResponseRecorder.Body.Len())
	assert.LessOrEqual(t, counter.maxWriteCall, DefaultMaxWriteChunk,
		"no single underlying Write call should cover more than DefaultMaxWriteChunk bytes")
	assert.Equal(t, 3, counter.writeCalls, "expected 2 full chunks plus a 1-byte tail chunk")
}

func TestIdleTimeoutWriter_MaxChunkOverride(t *testing.T) {
	const size = 1000
	const maxChunk = 100

	counter := &readFromCounter{ResponseRecorder: httptest.NewRecorder()}
	wrapped := &IdleTimeoutWriter{
		ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: counter},
		Ctrl:                  http.NewResponseController(counter),
		Deadline:              IdleDeadline{Timeout: time.Second},
		MaxChunk:              maxChunk,
		Logger:                zap.NewNop(),
	}

	n, err := wrapped.Write(make([]byte, size))
	require.NoError(t, err)
	assert.EqualValues(t, size, n)
	assert.LessOrEqual(t, counter.maxWriteCall, maxChunk,
		"a configured MaxChunk should override DefaultMaxWriteChunk")
	assert.Equal(t, size/maxChunk, counter.writeCalls)
}

func TestIdleDeadlineOverrideRestore(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	hard := time.Now().Add(time.Hour)
	d := IdleDeadline{Start: start, Timeout: time.Second, MinRate: 10, HardDeadline: hard, transferred: 100}

	o := d.override(time.Minute, 0)
	assert.Equal(t, time.Minute, d.Timeout)
	assert.Zero(t, d.MinRate)
	assert.Zero(t, d.transferred)
	assert.Equal(t, hard, d.HardDeadline)
	assert.True(t, d.Start.After(start))

	// pretend the override lasted 10s and transferred some bytes; the
	// previous window is suspended for that long and ignores them
	o.at = o.at.Add(-10 * time.Second)
	d.transferred += 50
	before := time.Now()
	d.restore(o)
	after := time.Now()

	assert.Equal(t, time.Second, d.Timeout)
	assert.EqualValues(t, 10, d.MinRate)
	assert.EqualValues(t, 100, d.transferred)
	assert.Equal(t, hard, d.HardDeadline)
	assert.WithinRange(t, d.Start,
		start.Add(10*time.Second).Add(before.Sub(o.at.Add(10*time.Second))),
		start.Add(10*time.Second).Add(after.Sub(o.at.Add(10*time.Second))))
}

// TestIdleTimeoutReaderOverrideSuspendsMinRate checks that time spent
// under nested overrides doesn't count against the minimum-rate windows
// that are restored afterwards.
func TestIdleTimeoutReaderOverrideSuspendsMinRate(t *testing.T) {
	const timeout = 200 * time.Millisecond
	const overridden = 150 * time.Millisecond

	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser: io.NopCloser(strings.NewReader("body")),
		Ctrl:       http.NewResponseController(w),
		Deadline:   IdleDeadline{Start: time.Now(), Timeout: timeout, MinRate: 1 << 30},
		Logger:     zap.NewNop(),
	}

	// an outer scope with its own minimum rate, then an inner one; each
	// is overridden for longer than the outer timeout in total
	restoreOuter := r.Override(timeout, 1<<30)
	time.Sleep(overridden)
	restoreInner := r.Override(time.Hour, 0)
	time.Sleep(2 * overridden)
	restoreInner()
	_, err := r.Read(make([]byte, 1))
	require.NoError(t, err)
	deadlines := w.snapshot()
	require.NotEmpty(t, deadlines)
	assert.True(t, deadlines[len(deadlines)-1].After(time.Now()),
		"the restored outer scope's deadline should not have expired while overridden")
	restoreOuter()

	_, err = r.Read(make([]byte, 1))
	require.NoError(t, err)
	deadlines = w.snapshot()
	assert.True(t, deadlines[len(deadlines)-1].After(time.Now()),
		"the restored server-wide deadline should not have expired while overridden")
}

// TestIdleTimeoutReaderPausedHandlerHTTP2 checks that a handler that
// stops reading the body for longer than the idle timeout doesn't lose
// it on HTTP/2, where the read deadline is a timer that fails the body
// when it fires, even with no read in flight. The client isn't stalled:
// it's held back by flow control while the handler isn't reading.
func TestIdleTimeoutReaderPausedHandlerHTTP2(t *testing.T) {
	const startupIdle = 5 * time.Second
	const idle = 100 * time.Millisecond
	const pause = 300 * time.Millisecond
	const size = 4 << 20 // more than the HTTP/2 flow control window

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reader := &IdleTimeoutReader{
			ReadCloser:        r.Body,
			Ctrl:              http.NewResponseController(w),
			Deadline:          IdleDeadline{Start: time.Now(), Timeout: startupIdle},
			Logger:            zap.NewNop(),
			ClearBetweenReads: r.ProtoMajor == 2,
		}
		defer reader.HandlerDone()

		if _, err := io.ReadFull(reader, make([]byte, 8)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Override re-arms the short deadline if the first read failed to release it.
		restore := reader.Override(idle, 0)
		time.Sleep(pause)
		// The short deadline only matters for the pause. Slow machines
		// may need longer than that for the next data to arrive.
		restore()
		n, err := io.Copy(io.Discard, reader)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestTimeout)
			return
		}
		_, _ = fmt.Fprint(w, n+8)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	resp, err := srv.Client().Post(srv.URL, "application/octet-stream", bytes.NewReader(make([]byte, size)))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 2, resp.ProtoMajor)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	assert.Equal(t, fmt.Sprint(size), string(body))
}

// TestIdleTimeoutReaderStalledClientHTTP2 checks that clearing the
// deadline between reads still aborts a read from a client that stops
// sending.
func TestIdleTimeoutReaderStalledClientHTTP2(t *testing.T) {
	const idle = 100 * time.Millisecond

	readErr := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reader := &IdleTimeoutReader{
			ReadCloser:        r.Body,
			Ctrl:              http.NewResponseController(w),
			Deadline:          IdleDeadline{Start: time.Now(), Timeout: idle},
			Logger:            zap.NewNop(),
			ClearBetweenReads: r.ProtoMajor == 2,
		}
		defer reader.HandlerDone()
		_, err := io.Copy(io.Discard, reader)
		readErr <- err
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { _, _ = pw.Write(make([]byte, 8)) }() // then stall
	go func() {
		resp, err := srv.Client().Post(srv.URL, "application/octet-stream", pr)
		if err == nil {
			resp.Body.Close()
		}
	}()

	select {
	case err := <-readErr:
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("read from a stalled client was not aborted")
	}
}

func TestIdleTimeoutReaderClearBetweenReads(t *testing.T) {
	const idle = time.Hour
	hard := time.Now().Add(2 * time.Hour)

	for i, tc := range []struct {
		clear    bool
		hard     bool
		expected []string
	}{
		// a read of "ab", then one returning io.EOF
		{clear: false, expected: []string{"idle", "idle", "zero"}},
		{clear: true, expected: []string{"idle", "zero", "idle", "zero"}},
		{clear: true, hard: true, expected: []string{"idle", "hard", "idle", "zero"}},
	} {
		w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		r := &IdleTimeoutReader{
			ReadCloser:        io.NopCloser(strings.NewReader("ab")),
			Ctrl:              http.NewResponseController(w),
			Deadline:          IdleDeadline{Timeout: idle},
			Logger:            zap.NewNop(),
			ClearBetweenReads: tc.clear,
		}
		if tc.hard {
			r.Deadline.HardDeadline = hard
		}

		before := time.Now()
		_, err := io.Copy(io.Discard, r)
		after := time.Now()
		require.NoError(t, err)

		var actual []string
		for _, d := range w.snapshot() {
			switch {
			case d.IsZero():
				actual = append(actual, "zero")
			case d.Equal(hard):
				actual = append(actual, "hard")
			case !d.Before(before.Add(idle)) && !d.After(after.Add(idle)):
				actual = append(actual, "idle")
			default:
				actual = append(actual, "other")
			}
		}
		assert.Equal(t, tc.expected, actual, "Test %d", i)
	}
}

func TestIdleTimeoutReader_HandlerDeadline(t *testing.T) {
	const idle = time.Hour
	now := time.Now()
	earlier := now.Add(30 * time.Minute)
	later := now.Add(2 * time.Hour)
	hard := now.Add(20 * time.Minute)

	// the values recorded for each SetReadDeadline call
	const (
		idleSet    = "idle"
		zeroSet    = "zero"
		earlierSet = "earlier"
		laterSet   = "later"
		hardSet    = "hard"
		otherSet   = "other"
	)

	for i, tc := range []struct {
		name      string
		clear     bool
		hard      bool
		deadlines []time.Time
		expected  []string
	}{
		{
			name:      "earlier handler deadline caps the idle reset",
			deadlines: []time.Time{earlier},
			expected:  []string{earlierSet, earlierSet, earlierSet, zeroSet},
		},
		{
			name:      "clearing puts back the handler deadline",
			clear:     true,
			deadlines: []time.Time{earlier},
			expected:  []string{earlierSet, earlierSet, earlierSet, earlierSet, zeroSet},
		},
		{
			name:      "later handler deadline doesn't loosen the idle timeout",
			deadlines: []time.Time{later},
			expected:  []string{laterSet, idleSet, idleSet, zeroSet},
		},
		{
			name:      "clearing puts back a later handler deadline",
			clear:     true,
			deadlines: []time.Time{later},
			expected:  []string{laterSet, idleSet, laterSet, idleSet, zeroSet},
		},
		{
			name:      "zero handler deadline removes the ceiling",
			deadlines: []time.Time{earlier, {}},
			expected:  []string{earlierSet, zeroSet, idleSet, idleSet, zeroSet},
		},
		{
			name:      "earlier hard deadline stays the ceiling",
			clear:     true,
			hard:      true,
			deadlines: []time.Time{earlier},
			expected:  []string{hardSet, hardSet, hardSet, hardSet, zeroSet},
		},
		{
			name:      "later handler deadline doesn't lift the hard deadline",
			hard:      true,
			deadlines: []time.Time{later},
			expected:  []string{hardSet, hardSet, hardSet, zeroSet},
		},
		{
			name:      "zero handler deadline keeps the hard deadline",
			hard:      true,
			deadlines: []time.Time{{}},
			expected:  []string{hardSet, hardSet, hardSet, zeroSet},
		},
	} {
		rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		r := &IdleTimeoutReader{
			ReadCloser:        io.NopCloser(strings.NewReader("ab")),
			Ctrl:              http.NewResponseController(rec),
			Deadline:          IdleDeadline{Timeout: idle},
			Logger:            zap.NewNop(),
			ClearBetweenReads: tc.clear,
		}
		if tc.hard {
			r.Deadline.HardDeadline = hard
		}

		// handlers usually reach the reader through other wrappers
		w := &readDeadlineWriter{ResponseWriter: rec, reader: r}
		ctrl := http.NewResponseController(&ResponseWriterWrapper{ResponseWriter: w})
		for _, d := range tc.deadlines {
			require.NoError(t, ctrl.SetReadDeadline(d))
		}

		before := time.Now()
		_, err := io.Copy(io.Discard, r)
		require.NoError(t, err)
		after := time.Now()

		var actual []string
		for _, d := range rec.snapshot() {
			switch {
			case d.IsZero():
				actual = append(actual, zeroSet)
			case d.Equal(earlier):
				actual = append(actual, earlierSet)
			case d.Equal(later):
				actual = append(actual, laterSet)
			case d.Equal(hard):
				actual = append(actual, hardSet)
			case !d.Before(before.Add(idle)) && !d.After(after.Add(idle)):
				actual = append(actual, idleSet)
			default:
				actual = append(actual, otherSet)
			}
		}
		assert.Equal(t, tc.expected, actual, "Test %d (%s)", i, tc.name)
	}
}

// TestIdleTimeoutReaderHandlerDeadlineDuringRead checks that a handler
// can bring the idle deadline of a blocked read forward but can't
// remove it or push it back.
func TestIdleTimeoutReaderHandlerDeadlineDuringRead(t *testing.T) {
	earlier := time.Now().Add(time.Minute)
	for i, tc := range []struct {
		name          string
		deadline      time.Time
		expectHandler bool
	}{
		{name: "zero", deadline: time.Time{}},
		{name: "later", deadline: time.Now().Add(2 * time.Hour)},
		{name: "earlier", deadline: earlier, expectHandler: true},
	} {
		body := &blockingReadCloser{started: make(chan struct{}), release: make(chan struct{})}
		w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		r := &IdleTimeoutReader{
			ReadCloser: body,
			Ctrl:       http.NewResponseController(w),
			Deadline:   IdleDeadline{Timeout: time.Hour},
			Logger:     zap.NewNop(),
		}

		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _ = r.Read(make([]byte, 1))
		}()
		<-body.started

		require.NoError(t, r.SetReadDeadline(tc.deadline))
		deadlines := w.snapshot()
		require.Len(t, deadlines, 2, "Test %d (%s)", i, tc.name)
		expected := deadlines[0]
		if tc.expectHandler {
			expected = earlier
		}
		assert.Equal(t, expected, deadlines[1], "Test %d (%s)", i, tc.name)

		close(body.release)
		<-readDone
		deadlines = w.snapshot()
		assert.True(t, deadlines[len(deadlines)-1].IsZero(), "Test %d (%s): the deadline should be cleared at EOF", i, tc.name)
	}
}

// TestIdleTimeoutReaderHandlerDeadlineAfterTimeout checks that a
// handler can't lift the expired deadline bounding the HTTP/1 drain of
// a body that timed out.
func TestIdleTimeoutReaderHandlerDeadlineAfterTimeout(t *testing.T) {
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser:    io.NopCloser(iotest.ErrReader(os.ErrDeadlineExceeded)),
		Ctrl:          http.NewResponseController(w),
		Deadline:      IdleDeadline{Timeout: -time.Second},
		Logger:        zap.NewNop(),
		DrainDeadline: true,
	}
	_, err := r.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	expired := w.snapshot()[0]

	require.NoError(t, r.SetReadDeadline(time.Time{}))
	r.HandlerDone()
	deadlines := w.snapshot()
	assert.Equal(t, expired, deadlines[len(deadlines)-1])
}

// TestIdleTimeoutReaderHandlerDoneClearsReleasedHardDeadline checks
// that the hard deadline put back after a partial read doesn't outlive
// the handler when it returns without reading the rest of the body.
func TestIdleTimeoutReaderHandlerDoneClearsReleasedHardDeadline(t *testing.T) {
	hard := time.Now().Add(time.Hour)
	w := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := &IdleTimeoutReader{
		ReadCloser:        io.NopCloser(strings.NewReader("abcd")),
		Ctrl:              http.NewResponseController(w),
		Deadline:          IdleDeadline{Timeout: time.Minute, HardDeadline: hard},
		Logger:            zap.NewNop(),
		ClearBetweenReads: true,
	}

	_, err := r.Read(make([]byte, 2))
	require.NoError(t, err)
	deadlines := w.snapshot()
	require.Len(t, deadlines, 2)
	assert.Equal(t, hard, deadlines[1], "the idle deadline should be released to the hard one")

	r.HandlerDone()
	deadlines = w.snapshot()
	require.Len(t, deadlines, 3)
	assert.True(t, deadlines[2].IsZero(), "the released hard deadline should be cleared")
}

// TestIdleTimeoutReaderRestoresHardDeadline checks that another handler's
// deadline update between reads cannot bypass the wrapper's hard ceiling.
func TestIdleTimeoutReaderRestoresHardDeadline(t *testing.T) {
	for _, clear := range []bool{false, true} {
		t.Run(fmt.Sprintf("clear=%t", clear), func(t *testing.T) {
			hard := time.Now().Add(time.Minute)
			rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			ctrl := http.NewResponseController(rec)
			r := &IdleTimeoutReader{
				ReadCloser:        io.NopCloser(strings.NewReader("abcd")),
				Ctrl:              ctrl,
				Deadline:          IdleDeadline{Timeout: time.Hour, HardDeadline: hard},
				Logger:            zap.NewNop(),
				ClearBetweenReads: clear,
			}
			_, err := r.Read(make([]byte, 2))
			require.NoError(t, err)
			// A handler can use its own response controller to change the deadline.
			require.NoError(t, ctrl.SetReadDeadline(time.Time{}))
			_, err = r.Read(make([]byte, 2))
			require.NoError(t, err)
			deadlines := rec.snapshot()
			assert.Equal(t, hard, deadlines[len(deadlines)-1])
		})
	}
}

// TestIdleTimeoutReaderTerminalBodyDropsHardDeadline checks #8399: once
// the body has reached its terminal state, a handler clearing its read
// deadline must not re-arm the hard deadline. The hard deadline bounds
// reading the body, so re-arming it after the body was read would fail
// the request long after the handler cleared its own deadline.
func TestIdleTimeoutReaderTerminalBodyDropsHardDeadline(t *testing.T) {
	for _, clear := range []bool{false, true} {
		t.Run(fmt.Sprintf("clear=%t", clear), func(t *testing.T) {
			hard := time.Now().Add(time.Minute)
			rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			r := &IdleTimeoutReader{
				ReadCloser:        io.NopCloser(strings.NewReader("abcd")),
				Ctrl:              http.NewResponseController(rec),
				Deadline:          IdleDeadline{Timeout: time.Hour, HardDeadline: hard},
				Logger:            zap.NewNop(),
				ClearBetweenReads: clear,
			}
			_, err := io.Copy(io.Discard, r)
			require.NoError(t, err)
			// The handler clears its own deadline after reading the body.
			require.NoError(t, r.SetReadDeadline(time.Time{}))
			deadlines := rec.snapshot()
			assert.True(t, deadlines[len(deadlines)-1].IsZero(),
				"a cleared handler deadline must not re-arm the hard deadline after the body was read")
		})
	}
}

// TestIdleTimeoutWriterRestoresHardDeadline checks that another handler's
// deadline update cannot bypass the hard ceiling on writes or the final flush.
func TestIdleTimeoutWriterRestoresHardDeadline(t *testing.T) {
	for _, op := range []string{"write", "read from", "flush", "handler done"} {
		t.Run(op, func(t *testing.T) {
			hard := time.Now().Add(time.Minute)
			rec := &writeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			ctrl := http.NewResponseController(rec)
			w := &IdleTimeoutWriter{
				ResponseWriterWrapper: &ResponseWriterWrapper{ResponseWriter: rec},
				Ctrl:                  ctrl,
				Deadline:              IdleDeadline{Timeout: time.Hour, HardDeadline: hard},
				Logger:                zap.NewNop(),
				ClearBetweenWrites:    true,
			}
			_, err := w.Write([]byte("x"))
			require.NoError(t, err)
			require.NoError(t, ctrl.SetWriteDeadline(time.Time{}))
			switch op {
			case "write":
				_, err = w.Write([]byte("x"))
			case "read from":
				_, err = w.ReadFrom(strings.NewReader("x"))
			case "flush":
				err = w.FlushError()
			case "handler done":
				w.HandlerDone()
			}
			require.NoError(t, err)
			assert.Equal(t, hard, rec.deadlines[len(rec.deadlines)-1])
		})
	}
}

func TestIdleDeadlineMinRateLargeTransfer(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const gb = 1_000_000_000
	for _, tc := range []struct {
		name        string
		transferred int64
		minRate     int64
		want        time.Duration // allowance past start, excluding Timeout
	}{
		{"small", 5 * 1024 * 1024, 1024 * 1024, 5 * time.Second},
		{"just below overflow", 9 * gb, gb, 9 * time.Second},
		{"10 GB at 1 MB/s", 10 * gb, 1_000_000, 10_000 * time.Second},
		{"100 GB at 1 GB/s", 100 * gb, gb, 100 * time.Second},
		{"1 TB at 1 B/s", 1000 * gb, 1, math.MaxInt64},
		{"max int64 bytes", math.MaxInt64, 1, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := IdleDeadline{Start: start, Timeout: time.Minute, MinRate: tc.minRate, transferred: tc.transferred}
			got := d.next()
			if tc.want == math.MaxInt64 {
				if !got.After(start.Add(100 * 365 * 24 * time.Hour)) {
					t.Fatalf("deadline = %v, want far in the future", got)
				}
				return
			}
			if want := start.Add(time.Minute + tc.want); !got.Equal(want) {
				t.Fatalf("deadline = %v, want %v", got, want)
			}
		})
	}
}

// TestIdleTimeoutReaderExtendedByResponse checks that a request body without
// any data for longer than the idle timeout is not aborted while the client
// receives the response, but still is once the response stalls as well.
func TestIdleTimeoutReaderExtendedByResponse(t *testing.T) {
	const idle = 400 * time.Millisecond

	for _, tc := range []struct {
		name    string
		http2   bool
		minRate int64
		aborted bool
	}{
		{name: "HTTP/1", http2: false},
		{name: "HTTP/2", http2: true},
		{name: "HTTP/2 with minimum rate", http2: true, minRate: 1000, aborted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readErr := make(chan error, 1)
			responded := make(chan struct{})
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reader := &IdleTimeoutReader{
					ReadCloser:        r.Body,
					Ctrl:              http.NewResponseController(w),
					Deadline:          IdleDeadline{Start: time.Now(), Timeout: idle, MinRate: tc.minRate},
					Logger:            zap.NewNop(),
					ClearBetweenReads: r.ProtoMajor == 2,
				}
				defer reader.HandlerDone()
				w = &readDeadlineWriter{ResponseWriter: w, reader: reader}
				ctrl := http.NewResponseController(w)
				_ = ctrl.EnableFullDuplex()

				done := make(chan struct{})
				go func() {
					defer close(done)
					_, err := io.Copy(io.Discard, reader)
					readErr <- err
				}()
				for start := time.Now(); time.Since(start) < 3*idle; time.Sleep(idle / 20) {
					_, _ = io.WriteString(w, "data")
					_ = ctrl.Flush()
				}
				close(responded)
				<-done
			}))
			srv.EnableHTTP2 = tc.http2
			srv.StartTLS()
			defer srv.Close()

			pr, pw := io.Pipe()
			defer pw.Close()
			go func() {
				resp, err := srv.Client().Post(srv.URL, "application/octet-stream", pr)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}()
			_, _ = pw.Write(make([]byte, 8)) // then send nothing

			select {
			case err := <-readErr:
				if !tc.aborted {
					t.Fatalf("body was aborted during the response: %v", err)
				}
				assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
				return
			case <-responded:
				if tc.aborted {
					t.Fatal("body was not aborted during the response")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no response was sent")
			}

			select {
			case err := <-readErr:
				assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
			case <-time.After(10 * time.Second):
				t.Fatal("body was not aborted after the response stalled")
			}
		})
	}
}

func TestIdleTimeoutReaderExtendKeepsCeilings(t *testing.T) {
	hard := time.Now().Add(time.Second)
	for i, tc := range []struct {
		hard     time.Time
		handler  time.Time
		inFlight bool
	}{
		{hard: hard, inFlight: true},
		{handler: hard, inFlight: true},
		{inFlight: false},
	} {
		rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		body := &blockingReadCloser{started: make(chan struct{}), release: make(chan struct{})}
		r := &IdleTimeoutReader{
			ReadCloser: body,
			Ctrl:       http.NewResponseController(rec),
			Deadline:   IdleDeadline{Timeout: time.Hour, HardDeadline: tc.hard},
			Logger:     zap.NewNop(),
		}
		if !tc.handler.IsZero() {
			require.NoError(t, r.SetReadDeadline(tc.handler))
		}
		readDone := make(chan struct{})
		if tc.inFlight {
			go func() {
				defer close(readDone)
				_, _ = r.Read(make([]byte, 1))
			}()
			<-body.started
		}
		before := len(rec.snapshot())

		w := &readDeadlineWriter{ResponseWriter: rec, reader: r}
		_, err := io.WriteString(w, "data")
		require.NoError(t, err)

		for _, d := range rec.snapshot()[before:] {
			assert.True(t, tc.inFlight && d.Equal(hard), "Test %d: unexpected deadline %v", i, d)
		}
		if tc.inFlight {
			close(body.release)
			<-readDone
		}
	}
}

// An expired deadline must stay expired: the read is about to fail with
// it, and HTTP/1 relies on it to bound the drain of the body.
func TestIdleTimeoutReaderExtendKeepsExpiredDeadline(t *testing.T) {
	rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	body := &blockingReadCloser{started: make(chan struct{}), release: make(chan struct{})}
	r := &IdleTimeoutReader{
		ReadCloser: body,
		Ctrl:       http.NewResponseController(rec),
		Deadline:   IdleDeadline{Timeout: time.Millisecond},
		Logger:     zap.NewNop(),
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = r.Read(make([]byte, 1))
	}()
	<-body.started
	time.Sleep(10 * time.Millisecond)

	_, err := io.WriteString(r.WrapResponseWriter(rec), "data")
	require.NoError(t, err)
	assert.Len(t, rec.snapshot(), 1)

	close(body.release)
	<-readDone
}
