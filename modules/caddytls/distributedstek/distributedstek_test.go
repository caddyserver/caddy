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

package distributedstek

import (
	"context"
	"errors"
	"io/fs"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

type testStorage struct {
	certmagic.Storage
	value []byte
	down  atomic.Bool
}

func (s *testStorage) Lock(context.Context, string) error {
	if s.down.Load() {
		return errors.New("storage is down")
	}
	return nil
}

func (s *testStorage) Unlock(context.Context, string) error { return nil }

func (s *testStorage) Load(context.Context, string) ([]byte, error) {
	if s.value == nil {
		return nil, fs.ErrNotExist
	}
	return s.value, nil
}

func (s *testStorage) Store(_ context.Context, _ string, value []byte) error {
	s.value = value
	return nil
}

func TestRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 12 * time.Hour
		storage := new(testStorage)
		p := &Provider{storage: storage, logger: zap.NewNop(), ctx: caddy.Context{Context: t.Context()}}
		oldKeys, err := p.Initialize(&caddytls.SessionTicketService{RotationInterval: caddy.Duration(interval), MaxKeys: 4})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		keysChan := p.Next(done)

		// if it fails, it must try again
		storage.down.Store(true)
		time.Sleep(interval + 30*time.Second)
		select {
		case <-keysChan:
			t.Fatal("expected no new keys while the storage is down")
		default:
		}
		storage.down.Store(false)
		select {
		case newKeys := <-keysChan:
			if len(newKeys) != 2 || newKeys[1] != oldKeys[0] {
				t.Errorf("expected a new key and the old one, got %d keys", len(newKeys))
			}
		case <-time.After(time.Minute):
			t.Fatal("expected another attempt after 1 minute")
		}

		// it must also stop if nobody receives the next keys,
		// or else the test fails with a deadlock
		time.Sleep(interval + time.Second)
		close(done)
	})
}
