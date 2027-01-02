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

package plugins

import "testing"

func TestModuleContainsPackage(t *testing.T) {
	tests := []struct {
		name        string
		modulePath  string
		packagePath string
		want        bool
	}{
		{name: "module root", modulePath: "example.com/mod", packagePath: "example.com/mod", want: true},
		{name: "module package", modulePath: "example.com/mod", packagePath: "example.com/mod/pkg", want: true},
		{name: "shared prefix", modulePath: "example.com/mod", packagePath: "example.com/module", want: false},
		{name: "caddy module shared prefix", modulePath: "github.com/caddyserver/caddy/v2", packagePath: "github.com/caddyserver/caddy/v20", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := moduleContainsPackage(tt.modulePath, tt.packagePath); got != tt.want {
				t.Fatalf("moduleContainsPackage(%q, %q) = %v, want %v", tt.modulePath, tt.packagePath, got, tt.want)
			}
		})
	}
}
