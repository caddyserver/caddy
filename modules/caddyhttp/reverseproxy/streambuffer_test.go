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
	"bytes"
	"io"
	"slices"
	"testing"

	"go.uber.org/zap"
)

// Without a configured buffer size, a quiet stream must not hold on to a
// large buffer, and a busy one must not be copied in small pieces.
func TestStreamBufferAdaptsToTraffic(t *testing.T) {
	const small, large = smallBufferSize, defaultBufferSize

	// how much each read returns
	reads := []int{small, large, 100, large, 100, 100, 100, 0}

	for _, tc := range []struct {
		name string
		copy func(dst io.Writer, src io.Reader) (int64, error)
		want []int // buffer size of each read
	}{
		{
			name: "upgraded connection",
			copy: switchProtocolCopier{}.copy,
			want: []int{small, large, large, large, large, large, small, small},
		},
		{
			name: "response",
			copy: func(dst io.Writer, src io.Reader) (int64, error) {
				buf := newStreamBuffer(true)
				defer buf.release()
				return new(Handler).copyBuffer(dst, src, buf, zap.NewNop())
			},
			want: []int{large, large, large, large, large, large, small, small},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &scriptedReader{reads: reads}
			var dst bytes.Buffer
			n, err := tc.copy(&dst, src)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(src.bufferSizes, tc.want) {
				t.Errorf("buffer sizes = %v, want %v", src.bufferSizes, tc.want)
			}
			if n != int64(len(src.sent)) || !bytes.Equal(dst.Bytes(), src.sent) {
				t.Errorf("copied %d bytes that differ from the %d bytes sent", n, len(src.sent))
			}
		})
	}
}

// scriptedReader returns the given number of bytes from each read, then EOF.
type scriptedReader struct {
	reads       []int
	bufferSizes []int
	sent        []byte
}

func (r *scriptedReader) Read(p []byte) (int, error) {
	n := min(r.reads[len(r.bufferSizes)], len(p))
	r.bufferSizes = append(r.bufferSizes, len(p))
	if n == 0 {
		return 0, io.EOF
	}
	for i := range p[:n] {
		p[i] = byte(len(r.sent))
		r.sent = append(r.sent, p[i])
	}
	return n, nil
}
