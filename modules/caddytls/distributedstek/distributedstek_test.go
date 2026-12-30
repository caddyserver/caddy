package distributedstek

import (
	"context"
	"errors"
	"io/fs"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

type flakySTEKStorage struct {
	certmagic.Storage
	failLock atomic.Bool
	lockErr  error
	data     []byte
}

func (f *flakySTEKStorage) Lock(context.Context, string) error {
	if f.failLock.Load() {
		return f.lockErr
	}
	return nil
}
func (f *flakySTEKStorage) Unlock(context.Context, string) error { return nil }
func (f *flakySTEKStorage) Load(context.Context, string) ([]byte, error) {
	if f.data == nil {
		return nil, fs.ErrNotExist
	}
	return f.data, nil
}
func (f *flakySTEKStorage) Store(_ context.Context, _ string, value []byte) error {
	f.data = append([]byte(nil), value...)
	return nil
}

func TestRotateRetriesAfterErrorAndStopsCleanly(t *testing.T) {
	storage := &flakySTEKStorage{lockErr: errors.New("transient lock error")}
	p := &Provider{
		logger:  zap.NewNop(),
		storage: storage,
		stekConfig: &caddytls.SessionTicketService{
			RotationInterval: caddy.Duration(25 * time.Millisecond),
			MaxKeys:          4,
		},
		timer: time.NewTimer(10 * time.Millisecond),
		ctx:   caddy.Context{Context: context.Background()},
	}

	// First tick fails; rotation must reset the timer and succeed on the next tick.
	storage.failLock.Store(true)
	doneChan := make(chan struct{})
	keysChan := make(chan [][32]byte)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		p.rotate(doneChan, keysChan)
	}()

	time.Sleep(25 * time.Millisecond)
	storage.failLock.Store(false)

	select {
	case keys := <-keysChan:
		if len(keys) == 0 {
			t.Fatal("expected rotated keys after transient error")
		}
	case <-time.After(500 * time.Millisecond):
		close(doneChan)
		t.Fatal("rotate halted permanently after transient error")
	}

	// Second tick fails right before shutdown; closing doneChan must not deadlock on <-s.timer.C.
	storage.failLock.Store(true)
	time.Sleep(40 * time.Millisecond)
	close(doneChan)

	select {
	case <-exited:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("rotate deadlocked on doneChan after timer already fired")
	}
}

func TestRotateExitsWhenKeysChanSendIsBlocked(t *testing.T) {
	storage := &flakySTEKStorage{}
	p := &Provider{
		logger:  zap.NewNop(),
		storage: storage,
		stekConfig: &caddytls.SessionTicketService{
			RotationInterval: caddy.Duration(time.Hour),
			MaxKeys:          4,
		},
		timer: time.NewTimer(10 * time.Millisecond),
		ctx:   caddy.Context{Context: context.Background()},
	}

	doneChan := make(chan struct{})
	keysChan := make(chan [][32]byte) // unbuffered, no receiver
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		p.rotate(doneChan, keysChan)
	}()

	time.Sleep(30 * time.Millisecond)
	close(doneChan)

	select {
	case <-exited:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("rotate leaked blocked on keysChan send after doneChan closed")
	}
}
