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
	"errors"
	"io"
	"sync"
)

// switchProtocolCopier exists so goroutines proxying data back and
// forth have nice names in stacks.
type switchProtocolCopier struct {
	user, backend io.ReadWriteCloser
	wg            *sync.WaitGroup
	bufferSize    int
	// sent and received accumulate byte counts for each direction.
	// They are written before wg.Done() and read after wg.Wait(), so no
	// additional synchronization is needed beyond the WaitGroup barrier.
	sent     *int64 // bytes copied to backend; must be non-nil
	received *int64 // bytes copied from backend; must be non-nil
}

// errCopyDone is reported by a direction that ended at a clean EOF on a
// connection whose write half cannot be closed, so the end of that direction
// could not be propagated to the peer.
var errCopyDone = errors.New("hijacked connection copy complete")

func (c switchProtocolCopier) copyFromBackend(errc chan<- error) {
	defer c.wg.Done()
	n, err := c.copy(c.user, c.backend)
	*c.received = n
	if err != nil {
		errc <- err
		return
	}

	// backend conn has reached EOF so propagate close write to user conn
	if wc, ok := c.user.(interface{ CloseWrite() error }); ok {
		errc <- wc.CloseWrite()
		return
	}

	errc <- errCopyDone
}

func (c switchProtocolCopier) copyToBackend(errc chan<- error) {
	defer c.wg.Done()
	n, err := c.copy(c.backend, c.user)
	*c.sent = n
	if err != nil {
		errc <- err
		return
	}

	// user conn has reached EOF so propagate close write to backend conn
	if wc, ok := c.backend.(interface{ CloseWrite() error }); ok {
		errc <- wc.CloseWrite()
		return
	}

	errc <- errCopyDone
}

func (c switchProtocolCopier) copy(dst io.Writer, src io.Reader) (int64, error) {
	if c.bufferSize > 0 {
		// Expose only Read and Write so io.CopyBuffer uses the configured buffer.
		return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, make([]byte, c.bufferSize))
	}

	// This is io.Copy, but it doesn't hold on to a large buffer
	// while the connection is quiet.
	buf := newStreamBuffer(false)
	defer buf.release()
	var written int64
	for {
		b := buf.bytes()
		nr, rerr := src.Read(b)
		if nr > 0 {
			nw, werr := dst.Write(b[:nr])
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if rerr == io.EOF {
			return written, nil
		}
		if rerr != nil {
			return written, rerr
		}
		buf.adapt(nr)
	}
}
