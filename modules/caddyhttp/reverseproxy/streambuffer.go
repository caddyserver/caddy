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

import "sync"

const (
	defaultBufferSize = 32 * 1024
	smallBufferSize   = 4 * 1024
)

var streamingBufPool = sync.Pool{
	New: func() any {
		// The Pool's New function should generally only return pointer
		// types, since a pointer can be put into the return interface
		// value without an allocation
		// - (from the package docs)
		b := make([]byte, defaultBufferSize)
		return &b
	},
}

// streamBuffer is a copy buffer for streams that may be quiet for a long
// time. It is small while little data arrives, so that many idle streams
// (WebSockets, server-sent events) don't take much memory, and large while
// reads fill the small one. This only depends on the size of the last
// reads, not on time.
type streamBuffer struct {
	small      []byte
	large      *[]byte // from streamingBufPool; nil while small is in use
	shortReads int     // in a row, with the large buffer
}

func newStreamBuffer(large bool) *streamBuffer {
	b := new(streamBuffer)
	if large {
		b.large = streamingBufPool.Get().(*[]byte)
	}
	return b
}

// bytes returns the buffer for the next read.
func (b *streamBuffer) bytes() []byte {
	if b.large != nil {
		return *b.large
	}
	if b.small == nil {
		b.small = make([]byte, smallBufferSize)
	}
	return b.small
}

// adapt chooses the buffer for the next read by the size of the last one.
// The data of the last read must not be used anymore.
func (b *streamBuffer) adapt(n int) {
	switch {
	case b.large == nil:
		if n == smallBufferSize {
			b.large = streamingBufPool.Get().(*[]byte)
		}
	case n > smallBufferSize:
		b.shortReads = 0
	default:
		// a single short read is common in the middle of large transfers
		b.shortReads++
		if b.shortReads == 2 {
			b.release()
		}
	}
}

// release returns the large buffer, if any, to the pool.
func (b *streamBuffer) release() {
	if b.large != nil {
		streamingBufPool.Put(b.large)
		b.large = nil
	}
	b.shortReads = 0
}
