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

package caddyzstd

import "testing"

func TestParseEncoderLevel(t *testing.T) {
	for level, valid := range map[string]bool{
		"fastest": true,
		"default": true,
		"better":  true,
		"best":    true,
		"ultra":   false,
		"invalid": false,
	} {
		if _, err := parseEncoderLevel(level); (err == nil) != valid {
			t.Errorf("%s: expected valid=%t, got error: %v", level, valid, err)
		}
	}
}
