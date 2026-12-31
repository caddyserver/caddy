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

package caddyevents

import (
	"context"
	"io"
	"sync"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
)

// discardLogger stands in for a production logger: a real core at info level,
// so debug output is filtered but everything else behaves normally.
func discardLogger() *zap.Logger {
	return zap.New(zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
		zapcore.AddSync(io.Discard),
		zapcore.InfoLevel,
	))
}

func testApp(tb testing.TB) (*App, caddy.Context, context.CancelFunc) {
	tb.Helper()
	app := &App{logger: discardLogger()}
	app.subscriptions.Store(new(subscriptionMap))
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	return app, ctx, cancel
}

type countingHandler struct{ count int }

func (h *countingHandler) Handle(context.Context, caddy.Event) error {
	h.count++
	return nil
}

// Emit takes a shortcut when nothing is subscribed; a handler bound to the
// event by name must still be invoked.
func TestEmitDispatchesToNamedSubscriber(t *testing.T) {
	app, ctx, cancel := testApp(t)
	defer cancel()

	h := new(countingHandler)
	if err := app.On("cert_obtained", h); err != nil {
		t.Fatal(err)
	}

	app.Emit(ctx, "cert_obtained", nil)
	if h.count != 1 {
		t.Errorf("handler invoked %d times, want 1", h.count)
	}

	// an event nobody subscribed to must not reach it
	app.Emit(ctx, "cert_failed", nil)
	if h.count != 1 {
		t.Errorf("handler invoked %d times after unrelated event, want 1", h.count)
	}
}

// Only useful with the race detector.
func TestEmitWhileSubscribing(t *testing.T) {
	app, ctx, cancel := testApp(t)
	defer cancel()

	h := new(countingHandler)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			app.Emit(ctx, "healthy", nil)
		}
	})
	for range 100 {
		if err := app.On("healthy", h); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()

	h.count = 0
	app.Emit(ctx, "healthy", nil)
	if h.count != 100 {
		t.Errorf("handler invoked %d times, want 100", h.count)
	}
}

// Subscribing without naming an event binds to every event, which is stored
// under the empty event name; the shortcut has to account for that.
func TestEmitDispatchesToCatchAllSubscriber(t *testing.T) {
	app, ctx, cancel := testApp(t)
	defer cancel()

	h := new(countingHandler)
	if err := app.Subscribe(&Subscription{Handlers: []Handler{h}}); err != nil {
		t.Fatal(err)
	}

	app.Emit(ctx, "tls_get_certificate", nil)
	if h.count != 1 {
		t.Errorf("handler invoked %d times, want 1", h.count)
	}
}

// Emit writes a debug line for every event, so with debug logging on an event
// is observable even when nothing is subscribed. A predicate that answered
// only about subscribers would silence that line.
func TestShouldEmit(t *testing.T) {
	app, _, cancel := testApp(t)
	defer cancel()

	if app.ShouldEmit("cert_obtained") {
		t.Error("nothing is subscribed and debug is off; should not emit")
	}

	if err := app.On("cert_obtained", new(countingHandler)); err != nil {
		t.Fatal(err)
	}
	if !app.ShouldEmit("cert_obtained") {
		t.Error("a handler is bound by name; should emit")
	}
	if app.ShouldEmit("tls_get_certificate") {
		t.Error("nothing is bound to this event; should not emit")
	}
}

func TestShouldEmitWithCatchAllSubscriber(t *testing.T) {
	app, _, cancel := testApp(t)
	defer cancel()

	if err := app.Subscribe(&Subscription{Handlers: []Handler{new(countingHandler)}}); err != nil {
		t.Fatal(err)
	}
	if !app.ShouldEmit("tls_get_certificate") {
		t.Error("a catch-all subscription observes every event; should emit")
	}
}

func TestShouldEmitWithDebugLogging(t *testing.T) {
	app, _, cancel := testApp(t)
	defer cancel()
	app.logger = zap.New(zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
		zapcore.AddSync(io.Discard),
		zapcore.DebugLevel,
	))

	if !app.ShouldEmit("tls_get_certificate") {
		t.Error("debug logging observes every event; should emit")
	}
}

// Some events, such as tls_get_certificate, are emitted on every TLS
// handshake, whether or not anything is subscribed to them.
func BenchmarkEmitNoSubscribers(b *testing.B) {
	app, ctx, cancel := testApp(b)
	defer cancel()

	data := map[string]any{"client_hello": "example.com"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		app.Emit(ctx, "tls_get_certificate", data)
	}
}

func BenchmarkEmitNoSubscribersParallel(b *testing.B) {
	app, ctx, cancel := testApp(b)
	defer cancel()

	data := map[string]any{"client_hello": "example.com"}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			app.Emit(ctx, "tls_get_certificate", data)
		}
	})
}

func BenchmarkEmitWithSubscriber(b *testing.B) {
	app, ctx, cancel := testApp(b)
	defer cancel()

	if err := app.On("tls_get_certificate", new(countingHandler)); err != nil {
		b.Fatal(err)
	}
	data := map[string]any{"client_hello": "example.com"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		app.Emit(ctx, "tls_get_certificate", data)
	}
}
