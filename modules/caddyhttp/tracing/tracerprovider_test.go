package tracing

import (
	"context"
	"errors"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func noOpts() ([]sdktrace.TracerProviderOption, error) {
	return nil, nil
}

func Test_tracersProvider_getTracerProvider(t *testing.T) {
	tp := tracerProvider{}

	_, _ = tp.getTracerProvider(noOpts)
	_, _ = tp.getTracerProvider(noOpts)

	if tp.tracerProvider == nil {
		t.Errorf("There should be tracer provider")
	}

	if tp.tracerProvidersCounter != 2 {
		t.Errorf("Tracer providers counter should equal to 2")
	}
}

func Test_tracersProvider_cleanupTracerProvider(t *testing.T) {
	tp := tracerProvider{}

	_, _ = tp.getTracerProvider(noOpts)
	_, _ = tp.getTracerProvider(noOpts)

	err := tp.cleanupTracerProvider()
	if err != nil {
		t.Errorf("There should be no error: %v", err)
	}

	if tp.tracerProvider == nil {
		t.Errorf("There should be tracer provider")
	}

	if tp.tracerProvidersCounter != 1 {
		t.Errorf("Tracer providers counter should equal to 1")
	}
}

// Test_tracersProvider_buildOptsOnlyOnCreate guards against a goroutine leak on
// config reload: buildOpts must be invoked only when a new provider is actually
// created, never on the reuse path. Some options (e.g. sdktrace.WithBatcher)
// eagerly start a BatchSpanProcessor goroutine when constructed, so calling
// buildOpts on every reload would leak one goroutine per reload.
func Test_tracersProvider_buildOptsOnlyOnCreate(t *testing.T) {
	tp := tracerProvider{}

	builds := 0
	build := func() ([]sdktrace.TracerProviderOption, error) {
		builds++
		return nil, nil
	}

	// First call creates the provider and must build options.
	_, _ = tp.getTracerProvider(build)
	// Subsequent calls reuse the existing provider and must NOT build options again.
	for i := 0; i < 5; i++ {
		_, _ = tp.getTracerProvider(build)
	}

	if builds != 1 {
		t.Errorf("buildOpts should be invoked exactly once (on create), got %d", builds)
	}
	if tp.tracerProvidersCounter != 6 {
		t.Errorf("Tracer providers counter should equal to 6, got %d", tp.tracerProvidersCounter)
	}
}

// Test_tracersProvider_buildOptsError verifies that an error from buildOpts is
// propagated and that no provider is created nor the counter incremented, so a
// failed build leaves the tracerProvider in its initial state.
func Test_tracersProvider_buildOptsError(t *testing.T) {
	tp := tracerProvider{}

	wantErr := errors.New("build failed")
	build := func() ([]sdktrace.TracerProviderOption, error) {
		return nil, wantErr
	}

	_, err := tp.getTracerProvider(build)
	if !errors.Is(err, wantErr) {
		t.Errorf("Expected error %v, got %v", wantErr, err)
	}

	if tp.tracerProvider != nil {
		t.Errorf("There should be no tracer provider when buildOpts fails")
	}

	if tp.tracerProvidersCounter != 0 {
		t.Errorf("Tracer providers counter should equal to 0, got %d", tp.tracerProvidersCounter)
	}
}

type shutdownSpanProcessor struct {
	shutdown func(context.Context) error
}

func (*shutdownSpanProcessor) OnStart(context.Context, sdktrace.ReadWriteSpan) {}
func (*shutdownSpanProcessor) OnEnd(sdktrace.ReadOnlySpan)                     {}
func (*shutdownSpanProcessor) ForceFlush(context.Context) error                { return nil }
func (p *shutdownSpanProcessor) Shutdown(ctx context.Context) error            { return p.shutdown(ctx) }

func TestTracerProviderRecreatesAfterShutdownError(t *testing.T) {
	tp := tracerProvider{}
	wantErr := errors.New("shutdown failed")
	recorder := tracetest.NewSpanRecorder()
	builds := 0
	build := func() ([]sdktrace.TracerProviderOption, error) {
		builds++
		if builds == 1 {
			return []sdktrace.TracerProviderOption{sdktrace.WithSpanProcessor(&shutdownSpanProcessor{
				shutdown: func(context.Context) error { return wantErr },
			})}, nil
		}
		return []sdktrace.TracerProviderOption{
			sdktrace.WithSpanProcessor(recorder),
			sdktrace.WithSampler(sdktrace.AlwaysSample()),
		}, nil
	}

	old, err := tp.getTracerProvider(build)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.cleanupTracerProvider(); !errors.Is(err, wantErr) {
		t.Fatalf("expected shutdown error %v, got %v", wantErr, err)
	}
	if tp.tracerProvider != nil || tp.tracerProvidersCounter != 0 {
		t.Fatal("failed shutdown left a provider or reference behind")
	}

	provider, err := tp.getTracerProvider(build)
	if err != nil {
		t.Fatal(err)
	}
	if builds != 2 || provider == old {
		t.Fatal("expected a new provider to be built after shutdown failure")
	}
	_, span := provider.Tracer("test").Start(context.Background(), "new span")
	span.End()
	if len(recorder.Ended()) != 1 {
		t.Fatal("new provider did not record a span")
	}
	if err := tp.cleanupTracerProvider(); err != nil {
		t.Fatal(err)
	}
}

func TestTracerProviderAcquireDuringShutdown(t *testing.T) {
	tp := tracerProvider{shutdownTimeout: time.Minute}
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	defer close(release)
	processor := &shutdownSpanProcessor{shutdown: func(ctx context.Context) error {
		close(started)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	old, err := tp.getTracerProvider(func() ([]sdktrace.TracerProviderOption, error) {
		return []sdktrace.TracerProviderOption{sdktrace.WithSpanProcessor(processor)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- tp.cleanupTracerProvider() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not start")
	}

	recorder := tracetest.NewSpanRecorder()
	type result struct {
		provider *sdktrace.TracerProvider
		err      error
	}
	acquired := make(chan result, 1)
	go func() {
		provider, err := tp.getTracerProvider(func() ([]sdktrace.TracerProviderOption, error) {
			return []sdktrace.TracerProviderOption{
				sdktrace.WithSpanProcessor(recorder),
				sdktrace.WithSampler(sdktrace.AlwaysSample()),
			}, nil
		})
		acquired <- result{provider, err}
	}()

	var provider *sdktrace.TracerProvider
	select {
	case res := <-acquired:
		if res.err != nil {
			t.Fatal(res.err)
		}
		provider = res.provider
	case <-time.After(5 * time.Second):
		t.Fatal("acquisition blocked on the previous provider's shutdown")
	}
	if provider == old {
		t.Fatal("acquisition returned the shutting-down provider")
	}
	_, span := provider.Tracer("test").Start(context.Background(), "new span")
	span.End()
	if len(recorder.Ended()) != 1 {
		t.Fatal("new provider did not record a span during shutdown")
	}

	release <- struct{}{}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	if tp.tracerProvider != provider || tp.tracerProvidersCounter != 1 {
		t.Fatal("previous shutdown affected the new provider")
	}
	if err := tp.cleanupTracerProvider(); err != nil {
		t.Fatal(err)
	}
}

func TestTracerProviderShutdownTimeout(t *testing.T) {
	tp := tracerProvider{shutdownTimeout: 10 * time.Millisecond}
	abort := make(chan struct{})
	defer close(abort)
	processor := &shutdownSpanProcessor{shutdown: func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-abort:
			return errors.New("test aborted")
		}
	}}
	_, err := tp.getTracerProvider(func() ([]sdktrace.TracerProviderOption, error) {
		return []sdktrace.TracerProviderOption{sdktrace.WithSpanProcessor(processor)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- tp.cleanupTracerProvider() }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected deadline exceeded, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not time out")
	}
	if tp.tracerProvider != nil || tp.tracerProvidersCounter != 0 {
		t.Fatal("timed-out shutdown left a provider or reference behind")
	}
}
