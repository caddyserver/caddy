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

package fileserver

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
)

// appDirs are the directories where Caddy keeps its own data, such as private
// keys, and its last configuration. A site root may contain them, but they are
// not part of the site.
//
// Nothing about site roots or requests is remembered here, so nothing gets
// outdated when a root or a link changes.
type appDirs struct {
	paths []string
	names []string // folded names of the paths and of what they link to
}

// newAppDirs returns the appDirs with the given paths, which may not exist yet.
func newAppDirs(paths ...string) appDirs {
	var a appDirs
	for _, path := range paths {
		if slices.Contains(a.paths, path) {
			continue
		}
		a.paths = append(a.paths, path)

		// a directory that was moved and replaced by a link has two names; like
		// Linux, give up after 40 links in case they form a loop
		for range 40 {
			if name := foldName(path); !slices.Contains(a.names, name) {
				a.names = append(a.names, name)
			}
			target, err := readLink(path)
			if err != nil {
				break
			}
			path = target
		}
	}
	return a
}

// contain reports whether filename is one of the directories or is reached
// through one of them on the way from root. What is above the root does not
// matter: a root inside of the data directory is a deliberate choice, such as
// to publish the root certificate of the local CA. The info must be that of
// filename.
func (a appDirs) contain(fsys fs.FS, root, filename string, info fs.FileInfo) bool {
	root = filepath.Clean(root)
	for dir := filename; dir != root; {
		if a.has(fsys, dir, info) {
			return true
		}
		// this is what filepath.Dir does, but without cleaning the path again
		i := strings.LastIndex(dir, separator)
		if i <= len(filepath.VolumeName(dir)) {
			// what remains is a root such as "." or "/"
			break
		}
		dir = dir[:i]
	}
	return a.has(fsys, root, info)
}

// has reports whether dir is one of the directories, by whatever path. The info
// can be that of any file in fsys.
func (a appDirs) has(fsys fs.FS, dir string, info fs.FileInfo) bool {
	// the name rules out most directories without a system call
	if !slices.Contains(a.names, foldName(dir)) {
		return false
	}
	// SameFile is false for all that is not from the os package, even compared
	// to itself, so a virtual file system does not have to be asked anything
	if !os.SameFile(info, info) {
		return false
	}
	info, err := fs.Stat(fsys, dir)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(a.paths, func(path string) bool {
		own, err := os.Stat(path)
		return err == nil && os.SameFile(info, own)
	})
}

// readLink returns the path that the link at path leads to. Unlike
// filepath.EvalSymlinks, it does not need the target to exist, and it follows
// Windows junctions.
func readLink(path string) (string, error) {
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(target) {
		// a ".." in the target is relative to where the parent really is
		parent := filepath.Dir(path)
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parent = resolved
		}
		target = filepath.Join(parent, target)
	}
	// a trailing separator would keep the target from being read as a link
	return filepath.Clean(target), nil
}

// foldName returns the last element of path without the differences that some
// file systems ignore: letter case, trailing dots and spaces, and characters
// without a width. It drops all characters outside of ASCII, so names that are
// not the same can become equal; it only tells which ones need a closer look.
func foldName(path string) string {
	name := filepath.Base(path)
	if name == "." || name == ".." {
		// a relative root does not tell its own name
		if abs, err := caddy.FastAbs(path); err == nil {
			name = filepath.Base(abs)
		}
	}
	name = strings.Map(func(r rune) rune {
		if r >= utf8.RuneSelf {
			return -1
		}
		return r
	}, foldCase(name))
	return strings.TrimRight(name, ". ")
}
