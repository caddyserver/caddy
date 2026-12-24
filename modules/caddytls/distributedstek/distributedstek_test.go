package distributedstek

import (
	"context"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
)

func TestProviderProvisionSetsLogger(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	p := Provider{
		storage: &certmagic.FileStorage{Path: t.TempDir()},
	}
	if err := p.Provision(ctx); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if p.logger == nil {
		t.Fatal("expected Provision to initialize logger")
	}
}

func TestProviderLogFallback(t *testing.T) {
	var p Provider
	if p.log() == nil {
		t.Fatal("expected non-nil fallback logger")
	}
}

func TestProviderRotateLogsPanicWithStructuredLogger(t *testing.T) {
	core, logs := observer.New(zap.ErrorLevel)
	p := &Provider{
		logger: zap.New(core),
		timer:  time.NewTimer(time.Millisecond),
	}

	done := make(chan struct{})
	keys := make(chan [][32]byte, 1)
	p.rotate(done, keys)

	entries := logs.FilterMessage("panic in distributed STEK rotation").All()
	if len(entries) != 1 {
		t.Fatalf("expected 1 structured panic log entry, got %d", len(entries))
	}
}
