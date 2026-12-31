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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	// appDirsMaxAge is how long requests rely on the names of an appDir. To read
	// its links takes too many system calls to do it for every request, so a new
	// name can go unnoticed for that long.
	appDirsMaxAge = time.Second

	// appDirsMaxInfoAge is how long requests rely on the identity of an appDir.
	// It is short, because only paths with one of the names need that, but not
	// zero, because every request needs it if the site root is one like ".".
	appDirsMaxInfoAge = 10 * time.Millisecond

	// appDirsMaxWait is how long requests wait for the disk of an appDir before
	// they rely on what was known until then.
	appDirsMaxWait = 100 * time.Millisecond
)

// appDirs are the directories where Caddy keeps its own data, such as private
// keys, and its last configuration. A site root may contain them, but they are
// not part of the site.
//
// They are recognized by identity, but only where a path has one of their names
// or, like ".", does not tell the name. That way, most requests don't need a
// system call for it. A link or mount with another name is served, because it has
// to be made on purpose. Not recognized are directories that get replaced while a
// request is being handled or right before that, and those in a file system that
// wraps the file infos of the os package.
//
// Nothing about site roots or requests is remembered here, so nothing gets
// outdated when a root or a link in it changes.
type appDirs []*appDir

// newAppDirs returns the appDirs with the given paths, which may not exist yet.
func newAppDirs(paths ...string) appDirs {
	var a appDirs
	for _, path := range paths {
		if slices.ContainsFunc(a, func(d *appDir) bool { return d.path == path }) {
			continue
		}
		d := &appDir{path: path, stat: os.Stat}
		d.snapshot.Store(d.read())
		a = append(a, d)
	}
	return a
}

// refreshNames makes sure that the names are not older than appDirsMaxAge. This
// has to be done once for a request, before anything else.
func (a appDirs) refreshNames() {
	now := time.Now()
	a.refresh(func(last *appDirSnapshot) bool { return now.Sub(last.taken) >= appDirsMaxAge })
}

// refresh replaces the snapshots that are outdated. If the disk of a directory
// does not respond in time, then its last snapshot remains in use. It reports
// whether it joined a refresh that was going on already, because that one can be
// too early to show what happened right before the call.
func (a appDirs) refresh(outdated func(last *appDirSnapshot) bool) (joined bool) {
	var pending []<-chan struct{}
	for _, d := range a {
		if outdated(d.snapshot.Load()) {
			done, started := d.refresh()
			pending = append(pending, done)
			joined = joined || !started
		}
	}
	// all of them are going on by now, so this does not add up
	for _, done := range pending {
		<-done
	}
	return joined
}

// contain reports whether filename is one of the directories or is reached
// through one of them on the way from root. What is above the root does not
// matter: a root inside of the data directory is a deliberate choice, such as
// to publish the root certificate of the local CA. The info must be that of
// filename, or nil if it is not known.
func (a appDirs) contain(fsys fs.FS, root, filename string, info fs.FileInfo) bool {
	root = filepath.Clean(root)
	if filename == root {
		if info != nil {
			return a.is(root, info)
		}
		return a.has(fsys, root, nil)
	}
	return a.has(fsys, root, info) || a.below(fsys, root, filename, info)
}

// below is like contain for a file whose path starts with that of a directory
// which was checked before, so it leaves out dir itself. The info must be that
// of filename too, but can be nil if it is not known.
func (a appDirs) below(fsys fs.FS, dir, filename string, info fs.FileInfo) bool {
	// the rest of the path can come from the config, with slashes on Windows too
	for path := filepath.FromSlash(filename); path != dir; {
		if a.has(fsys, path, info) {
			return true
		}
		// this is what filepath.Dir does, but without cleaning the path again
		i := strings.LastIndex(path, separator)
		if i <= len(filepath.VolumeName(path)) {
			// what remains is a root such as "." or "/"
			break
		}
		path = path[:i]
	}
	return false
}

// has reports whether path leads to one of the directories. The info can be
// that of any file which is reached through path, or nil if none is known.
func (a appDirs) has(fsys fs.FS, path string, info fs.FileInfo) bool {
	if !a.named(path) {
		return false
	}
	// SameFile is false for all that is not from the os package, even compared
	// to itself, so a virtual file system does not have to be asked anything
	if info != nil && !os.SameFile(info, info) {
		return false
	}
	info, err := fs.Stat(fsys, path)
	return err == nil && a.is(path, info)
}

// is reports the same as has, but takes the info of path itself.
func (a appDirs) is(path string, info fs.FileInfo) bool {
	if !a.named(path) || !os.SameFile(info, info) {
		return false
	}
	outdated := func(last *appDirSnapshot) bool {
		// Caddy creates a directory as soon as it needs it, and may put a private
		// key there next, so one that did not exist is always worth another look
		return last.info == nil || time.Since(last.taken) >= appDirsMaxInfoAge
	}
	same := func(d *appDir) bool { return os.SameFile(d.snapshot.Load().info, info) }

	joined := a.refresh(outdated)
	if joined && !slices.ContainsFunc(a, same) {
		// that one may have looked just before the directory was created, but the
		// next one starts after this request did, so it can not
		a.refresh(outdated)
	}
	return slices.ContainsFunc(a, same)
}

// named reports whether path can lead to one of the directories judging by its
// last element, which rules out most others without a system call.
func (a appDirs) named(path string) bool {
	name, ok := nameOf(path)
	// if there is none, then that of the working directory does not help either,
	// because a file system such as os.DirFS has its own root
	return !ok || slices.ContainsFunc(a, func(d *appDir) bool {
		return slices.Contains(d.snapshot.Load().names, name)
	})
}

// appDir is one of the appDirs. Its disk can be another one than that of a site,
// which must not be held up when that disk does not respond. That is why requests
// only use snapshots of it, which are taken by a goroutine of its own, and why
// one directory does not wait for the other.
type appDir struct {
	path     string
	stat     func(name string) (fs.FileInfo, error) // os.Stat, except in tests
	snapshot atomic.Pointer[appDirSnapshot]

	mu         sync.Mutex
	refreshing chan struct{} // what requests wait for if a refresh is going on, or nil
}

// appDirSnapshot is what was known about an appDir at some time.
type appDirSnapshot struct {
	names []string    // folded names of the path and of what it links to
	info  fs.FileInfo // nil if the directory did not exist
	taken time.Time
}

// refresh starts to take a new snapshot, unless that is going on already. There
// is never more than one goroutine for it, no matter how long the disk hangs. The
// channel is closed when the snapshot is there, or appDirsMaxWait after the start.
// So when a disk hangs, only the first requests notice it.
func (d *appDir) refresh() (done <-chan struct{}, started bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.refreshing != nil {
		return d.refreshing, false
	}
	refreshing := make(chan struct{})
	d.refreshing = refreshing
	timeout := time.AfterFunc(appDirsMaxWait, func() { close(refreshing) })
	go func() {
		d.snapshot.Store(d.read())
		d.mu.Lock()
		d.refreshing = nil
		d.mu.Unlock()
		if timeout.Stop() {
			close(refreshing)
		}
	}()
	return refreshing, true
}

// read takes a new snapshot. Nothing else accesses the directory.
func (d *appDir) read() *appDirSnapshot {
	info, err := d.stat(d.path)
	if last := d.snapshot.Load(); err != nil && last != nil && last.info == nil && time.Since(last.taken) < appDirsMaxAge {
		// the directory is still missing, and some sites need to know that for every
		// request, so don't read the links again each time
		return last
	}

	// a directory that was moved and replaced by a link has two names; like
	// Linux, give up after 40 links in case they form a loop
	s := new(appDirSnapshot)
	s.addName(d.path)
	path := d.path
	for range 40 {
		target, err := readLink(path)
		if err != nil {
			break
		}
		s.addName(target)
		path = target
	}

	// Windows reads the identity when it is compared for the first time, which
	// must not be left to a request
	if err == nil && os.SameFile(info, info) {
		s.info = info

		// a link does not tell the name if its target ends with ".."
		if resolved, err := filepath.EvalSymlinks(d.path); err == nil {
			s.addName(resolved)
		}
	}

	// not any earlier, or else the snapshot of a slow disk is outdated from the
	// start
	s.taken = time.Now()
	return s
}

// addName adds the name of the file at path to those of the snapshot.
func (s *appDirSnapshot) addName(path string) {
	if name, ok := nameOf(path); ok && !slices.Contains(s.names, name) {
		s.names = append(s.names, name)
	}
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
		parent, _ := filepath.Split(path)
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parent = resolved + separator
		}
		target = parent + target
	}
	if runtime.GOOS == "windows" {
		// Windows itself cleans a path before it follows any link in it
		return filepath.Clean(target), nil
	}
	// elsewhere, "link/.." is the parent of what the link leads to, so don't clean
	// that away, but only what would keep the target from being read as a link
	for strings.HasSuffix(target, separator) || strings.HasSuffix(target, separator+".") {
		target = target[:strings.LastIndex(target, separator)]
	}
	return target, nil
}

// nameOf returns the folded name of the file at path, or false if the path does
// not tell it, like ".", "..", "/", or a Windows 8.3 short name.
func nameOf(path string) (string, bool) {
	name := filepath.Base(path)
	if name == "." || name == ".." || name == separator {
		return "", false
	}
	if runtime.GOOS == "windows" && caddyhttp.HasWindowsShortName(name) {
		return "", false
	}
	return foldName(name), true
}

// foldName returns name without the differences that some file systems ignore:
// letter case, trailing dots and spaces, and characters without a width. It
// drops all characters outside of ASCII, so names that are not the same can
// become equal; it only tells which ones need a closer look.
func foldName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r >= utf8.RuneSelf {
			return -1
		}
		return r
	}, foldCase(name))
	return strings.TrimRight(name, ". ")
}
