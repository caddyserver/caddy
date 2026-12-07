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

package caddytls

import (
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
)

// certWatchDebounce is how long to wait for certificate file changes
// to settle before reloading, since certificates and keys are often
// written as separate files by external tools.
var certWatchDebounce = 2 * time.Second

// certWatcher reloads a certificate when the files it is loaded from
// change on disk. It watches the directories containing the files,
// and when a change is detected, it waits for all file changes to
// settle before calling reload.
type certWatcher struct {
	mu      sync.Mutex
	watcher *fsnotify.Watcher
	logger  *zap.Logger

	// debounce is how long to wait for file changes to settle
	// before reloading.
	debounce time.Duration

	// reload is called when the watched files have changed.
	reload func() error

	// done is closed when the watch loop exits.
	done chan struct{}
}

// newCertWatcher starts watching dirs for file changes and returns
// the watcher. When files in the watched directories change, reload
// is called once the changes have settled. Duplicate directories are
// watched only once.
func newCertWatcher(dirs []string, debounce time.Duration, reload func() error, logger *zap.Logger) (*certWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	cw := &certWatcher{
		watcher:  w,
		logger:   logger,
		debounce: debounce,
		reload:   reload,
		done:     make(chan struct{}),
	}
	go cw.watch()

	seen := make(map[string]struct{})
	for _, dir := range dirs {
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		err = w.Add(dir)
		if err != nil {
			cw.stop()
			return nil, err
		}
	}
	return cw, nil
}

// watch is the main loop that reacts to file changes. It exits when
// the watcher is closed.
func (cw *certWatcher) watch() {
	defer close(cw.done)
	watcher := cw.watcher
	cw.logger.Info("starting TLS certificate auto-refresh")
	for {
		select {
		case _, ok := <-watcher.Events:
			if !ok {
				return
			}
			if !cw.waitForAllFilesChanges(watcher) {
				return
			}
			cw.logger.Info("TLS certificate files changed, reloading")
			if err := cw.reload(); err != nil {
				// keep watching: the files may be corrected and a
				// subsequent change should retry the reload
				cw.logger.Error("reloading TLS certificate", zap.Error(err))
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			cw.logger.Error("TLS certificate file watcher", zap.Error(err))
		}
	}
}

// waitForAllFilesChanges blocks until file changes have settled, or
// until the watcher is closed. It returns false if the watcher was
// closed.
func (cw *certWatcher) waitForAllFilesChanges(watcher *fsnotify.Watcher) bool {
	cw.logger.Info("TLS certificate files changed, waiting for changes to finish")
	timer := time.NewTimer(cw.debounce)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return true
		case _, ok := <-watcher.Events:
			if !ok {
				return false
			}
		case _, ok := <-watcher.Errors:
			if !ok {
				return false
			}
		}
	}
}

// stop stops watching for file changes. It is safe to call multiple
// times, and blocks until the watch loop has exited.
func (cw *certWatcher) stop() {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.watcher != nil {
		cw.watcher.Close()
		cw.watcher = nil
		<-cw.done
	}
}
