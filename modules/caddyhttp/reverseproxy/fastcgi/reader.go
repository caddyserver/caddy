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

package fastcgi

import (
	"bytes"
	"io"
)

// maxStderr is how many bytes of the responder's stderr are kept for logging.
const maxStderr = 64 << 10

type streamReader struct {
	c      *client
	rec    record
	stderr bytes.Buffer

	stderrDropped int // number of bytes that were removed from stderr
}

func (w *streamReader) Read(p []byte) (n int, err error) {
	for !w.rec.hasMore() {
		err = w.rec.fill(w.c.rwc)
		if err != nil {
			return 0, err
		}

		// standard error output
		if w.rec.h.Type == Stderr {
			if !w.c.stderr {
				if _, err = io.Copy(io.Discard, &w.rec); err != nil {
					return 0, err
				}
				continue
			}
			if _, err = io.Copy(&w.stderr, &w.rec); err != nil {
				return 0, err
			}
			// only keep the end, as a fatal error usually comes last
			if extra := w.stderr.Len() - maxStderr; extra > 0 {
				w.stderr.Next(extra)
				w.stderrDropped += extra
			}
		}
	}

	return w.rec.Read(p)
}
