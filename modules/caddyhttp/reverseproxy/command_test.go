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

package reverseproxy

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
)

func TestCommandRejectsInvalidTransport(t *testing.T) {
	for i, tc := range []struct {
		args    []string
		wantErr string
	}{
		{args: []string{"--transport", "foo"}, wantErr: `invalid --transport "foo"`},
		{args: []string{"--transport", "fastcgi", "--insecure"}, wantErr: "--insecure is not valid"},
		{args: []string{"--transport", "fastcgi", "--to", "https://localhost:9000"}, wantErr: `scheme "https" is not valid`},
		{args: []string{"--transport", "fastcgi", "--to", "unix+h2c//run/app.sock"}, wantErr: `scheme "h2c" is not valid`},
	} {
		cmd := new(cobra.Command)
		caddycmd.Commands()["reverse-proxy"].CobraFunc(cmd)
		if err := cmd.Flags().Parse(append(tc.args, "--to", "localhost:9000")); err != nil {
			t.Fatal(err)
		}
		_, err := cmdReverseProxy(caddycmd.Flags{FlagSet: cmd.Flags()})
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("Test %d: got error %v, want %q", i, err, tc.wantErr)
		}
	}
}
