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

package standardstek

import (
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func TestRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 12 * time.Hour
		keys, lastRotation = nil, time.Time{}
		p := &standardSTEKProvider{logger: zap.NewNop()}
		oldKeys, err := p.Initialize(&caddytls.SessionTicketService{RotationInterval: caddy.Duration(interval), MaxKeys: 1})
		if err != nil {
			t.Fatal(err)
		}
		oldKey := oldKeys[0]
		done := make(chan struct{})
		keysChan := p.Next(done)

		time.Sleep(interval)
		newKeys := <-keysChan
		if len(newKeys) != 1 || newKeys[0] == oldKey {
			t.Errorf("expected only a new key, got %d keys", len(newKeys))
		}
		if oldKeys[0] != oldKey {
			t.Error("keys that may still be in use were modified")
		}

		// it must also stop if nobody receives the next keys,
		// or else the test fails with a deadlock
		time.Sleep(interval + time.Second)
		close(done)
	})
}
