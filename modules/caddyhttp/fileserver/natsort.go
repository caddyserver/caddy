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

import "strings"

// naturalLess reports whether a sorts before b when runs of ASCII digits
// are compared by numeric value and everything else bytewise. Equal numbers
// with fewer leading zeros sort first.
func naturalLess(a, b string) bool {
	for a != "" && b != "" {
		numA, numB := a[:digitPrefixLen(a)], b[:digitPrefixLen(b)]
		if numA == "" || numB == "" {
			if a[0] != b[0] {
				return a[0] < b[0]
			}
			a, b = a[1:], b[1:]
			continue
		}
		valA, valB := strings.TrimLeft(numA, "0"), strings.TrimLeft(numB, "0")
		if len(valA) != len(valB) {
			return len(valA) < len(valB)
		}
		if valA != valB {
			return valA < valB
		}
		if len(numA) != len(numB) {
			return len(numA) < len(numB)
		}
		a, b = a[len(numA):], b[len(numB):]
	}
	return len(a) < len(b)
}

func digitPrefixLen(s string) int {
	n := 0
	for n < len(s) && '0' <= s[n] && s[n] <= '9' {
		n++
	}
	return n
}
