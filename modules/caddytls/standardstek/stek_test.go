package standardstek

import (
	"bytes"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func TestRotateExitsWhenKeysChanSendIsBlocked(t *testing.T) {
	mutex.Lock()
	prevKeys, prevLast := keys, lastRotation
	keys = nil
	lastRotation = time.Time{}
	mutex.Unlock()
	t.Cleanup(func() {
		mutex.Lock()
		keys, lastRotation = prevKeys, prevLast
		mutex.Unlock()
	})

	p := &standardSTEKProvider{
		stekConfig: &caddytls.SessionTicketService{
			RotationInterval: caddy.Duration(time.Hour),
			MaxKeys:          4,
		},
		timer: time.NewTimer(10 * time.Millisecond),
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

func TestRotateDoesNotMutatePreviousKeysBackingArray(t *testing.T) {
	k1 := [32]byte{1}
	k2 := [32]byte{2}
	orig := [][32]byte{k1, k2}

	mutex.Lock()
	prevKeys, prevLast := keys, lastRotation
	keys = orig
	lastRotation = time.Now()
	mutex.Unlock()
	t.Cleanup(func() {
		mutex.Lock()
		keys, lastRotation = prevKeys, prevLast
		mutex.Unlock()
	})

	p := &standardSTEKProvider{
		stekConfig: &caddytls.SessionTicketService{
			RotationInterval: caddy.Duration(time.Hour),
			MaxKeys:          2,
		},
		timer: time.NewTimer(10 * time.Millisecond),
	}

	doneChan := make(chan struct{})
	defer close(doneChan)
	keysChan := make(chan [][32]byte, 1)
	go p.rotate(doneChan, keysChan)

	select {
	case rotated := <-keysChan:
		if len(rotated) != 2 {
			t.Fatalf("len(rotated) = %d, want 2", len(rotated))
		}
		if !bytes.Equal(orig[1][:], k2[:]) {
			t.Fatal("RotateSTEKs mutated the previous global keys backing array in place")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for rotated keys")
	}
}
