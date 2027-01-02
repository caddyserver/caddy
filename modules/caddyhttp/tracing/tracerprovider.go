package tracing

import (
	"context"
	"fmt"
	"sync"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const defaultShutdownTimeout = 5 * time.Second

// globalTracerProvider stores global tracer provider and is responsible for graceful shutdown when nobody is using it.
var globalTracerProvider = &tracerProvider{shutdownTimeout: defaultShutdownTimeout}

type tracerProvider struct {
	mu                     sync.Mutex
	tracerProvider         *sdktrace.TracerProvider
	tracerProvidersCounter int
	shutdownTimeout        time.Duration
}

// getTracerProvider create or return an existing global TracerProvider.
//
// buildOpts is only invoked when a new provider must actually be created.
// This matters because some options (notably sdktrace.WithBatcher) eagerly
// start background goroutines when constructed. Building them unconditionally
// and then discarding them on the reuse path would leak a BatchSpanProcessor
// goroutine on every config reload.
func (t *tracerProvider) getTracerProvider(buildOpts func() ([]sdktrace.TracerProviderOption, error)) (*sdktrace.TracerProvider, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.tracerProvider == nil {
		opts, err := buildOpts()
		if err != nil {
			return nil, err
		}
		t.tracerProvider = sdktrace.NewTracerProvider(
			opts...,
		)
	}

	t.tracerProvidersCounter++

	return t.tracerProvider, nil
}

// cleanupTracerProvider gracefully shuts down the TracerProvider when its last user releases it.
func (t *tracerProvider) cleanupTracerProvider() error {
	t.mu.Lock()

	if t.tracerProvidersCounter > 0 {
		t.tracerProvidersCounter--
	}

	if t.tracerProvidersCounter > 0 || t.tracerProvider == nil {
		t.mu.Unlock()
		return nil
	}

	tp := t.tracerProvider
	t.tracerProvider = nil
	timeout := t.shutdownTimeout
	t.mu.Unlock()

	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := tp.Shutdown(ctx); err != nil {
		return fmt.Errorf("tracerProvider shutdown error: %w", err)
	}

	return nil
}
