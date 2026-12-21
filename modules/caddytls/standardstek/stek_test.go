package standardstek

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
)

func TestStandardSTEKProviderProvisionSetsLogger(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	var p standardSTEKProvider
	if err := p.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if p.logger == nil {
		t.Fatal("expected Provision to initialize logger")
	}
}

func TestStandardSTEKProviderLogFallback(t *testing.T) {
	var p standardSTEKProvider
	if p.log() == nil {
		t.Fatal("expected non-nil fallback logger")
	}
}

func TestStandardSTEKProviderRotateLogsPanicWithStructuredLogger(t *testing.T) {
	core, logs := observer.New(zap.ErrorLevel)
	p := &standardSTEKProvider{
		logger: zap.New(core),
		timer:  time.NewTimer(time.Millisecond),
		// nil stekConfig causes panic when timer fires and RotateSTEKs is called
	}

	done := make(chan struct{})
	keys := make(chan [][32]byte, 1)
	p.rotate(done, keys)

	entries := logs.FilterMessage("panic in standard STEK rotation").All()
	if len(entries) != 1 {
		t.Fatalf("expected 1 structured panic log entry, got %d", len(entries))
	}
}
