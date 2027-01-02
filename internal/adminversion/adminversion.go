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

package adminversion

import (
	"encoding/json"
	"net/http"
	"runtime"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/internal/plugins"
)

func init() {
	caddy.RegisterModule(AdminVersion{})
}

// AdminVersion is a module that provides a GET /version endpoint on the
// admin API, returning the version and the plugins of the running
// Caddy instance.
type AdminVersion struct{}

// CaddyModule returns the Caddy module information.
func (AdminVersion) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api.version",
		New: func() caddy.Module { return new(AdminVersion) },
	}
}

// Routes returns a route for the /version endpoint.
func (av AdminVersion) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{
		{Pattern: "/version", Handler: caddy.AdminHandlerFunc(av.handleVersion)},
	}
}

// versionResponse is the JSON structure returned by GET /version. Its
// fields are part of the admin API contract.
type versionResponse struct {
	// Version is the short version string.
	Version string `json:"version"`

	// VersionFull is the full version string, as printed by `caddy version`.
	VersionFull string `json:"version_full"`

	// GoVersion is the Go toolchain version used to build Caddy.
	GoVersion string `json:"go_version"`

	// OS is the target operating system.
	OS string `json:"os"`

	// Arch is the target architecture.
	Arch string `json:"arch"`

	// Plugins are the packages with Caddy modules that
	// don't come with the standard distribution.
	Plugins []pluginInfo `json:"plugins"`
}

// pluginInfo is the JSON structure for a plugin.
type pluginInfo struct {
	// Package is the path of the Go module, as used to install the plugin.
	Package string `json:"package"`

	// Version is the version of the Go module, if known.
	Version string `json:"version,omitempty"`

	// Modules are the IDs of its Caddy modules.
	Modules []string `json:"modules"`
}

func (AdminVersion) handleVersion(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		return caddy.APIError{
			HTTPStatus: http.StatusMethodNotAllowed,
			Message:    "method not allowed",
		}
	}

	simple, full := caddy.Version()
	// without build info in the binary, this fails, and no plugins are listed
	_, nonstandard, _, _ := plugins.Modules() //nolint:dogsled

	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(versionResponse{
		Version:     simple,
		VersionFull: full,
		GoVersion:   runtime.Version(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Plugins:     groupPlugins(nonstandard),
	})
}

// groupPlugins returns the plugins that the modules belong to.
func groupPlugins(modules []plugins.Module) []pluginInfo {
	infos := []pluginInfo{} // not null in JSON
	for _, mod := range modules {
		info := pluginInfo{Package: mod.Package}
		if mod.GoModule != nil {
			info.Package, info.Version = mod.GoModule.Path, mod.GoModule.Version
		}
		i := slices.IndexFunc(infos, func(other pluginInfo) bool { return other.Package == info.Package })
		if i < 0 {
			i = len(infos)
			infos = append(infos, info)
		}
		infos[i].Modules = append(infos[i].Modules, mod.ID)
	}
	slices.SortFunc(infos, func(a, b pluginInfo) int { return strings.Compare(a.Package, b.Package) })
	return infos
}

// Interface guards
var _ caddy.AdminRouter = (*AdminVersion)(nil)
