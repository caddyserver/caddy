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
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
)

// trailerProxy returns the URL of a server that proxies to the backend.
func trailerProxy(t *testing.T, backend http.HandlerFunc, reqOps *headers.HeaderOps) (string, *http.Client) {
	t.Helper()
	upstream := httptest.NewServer(backend)
	t.Cleanup(upstream.Close)

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	transport := &HTTPTransport{}
	var err error
	transport.Transport, err = transport.NewTransport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.Transport.CloseIdleConnections)

	h := minimalHandler(0, &Upstream{Host: new(Host), Dial: upstream.Listener.Addr().String()})
	h.Transport = transport
	if reqOps != nil {
		h.Headers = &headers.Handler{Request: reqOps}
	}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.ServeHTTP(w, prepareTestRequest(r), nil); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
	}))
	t.Cleanup(front.Close)
	client := front.Client()
	client.Timeout = 5 * time.Second
	return front.URL, client
}

func TestRequestTrailersFiltered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		header  http.Header
		ops     *headers.HeaderOps
		trailer http.Header
		want    http.Header
	}{
		{
			name:    "safe fields are kept",
			trailer: http.Header{"Content-Digest": {"a", "b"}, "Grpc-Status": {"0"}, "X-Checksum": {"c"}},
			want:    http.Header{"Content-Digest": {"a", "b"}, "Grpc-Status": {"0"}, "X-Checksum": {"c"}},
		},
		{
			name: "fields that are not allowed in trailers",
			trailer: http.Header{
				"Authorization": {"Basic Zm9v"}, "Cookie": {"a=b"}, "Content-Type": {"text/html"},
				"Upgrade": {"websocket"}, "If-Match": {"x"}, "X-Checksum": {"c"},
			},
			want: http.Header{"X-Checksum": {"c"}},
		},
		{
			name: "fields that identify the client",
			trailer: http.Header{
				"X-Forwarded-For": {"192.0.2.1"}, "X-Forwarded-Proto": {"https"},
				"Forwarded": {"for=192.0.2.1"}, "X-Checksum": {"c"},
			},
			want: http.Header{"X-Checksum": {"c"}},
		},
		{
			name:    "aliases of hyphenated names",
			trailer: http.Header{"X_user": {"admin"}, "X.user": {"admin"}, "X-Checksum": {"c"}},
			want:    http.Header{"X-Checksum": {"c"}},
		},
		{
			name:    "fields in the header section",
			header:  http.Header{"X-User": {"guest"}, "X_role": {"guest"}},
			trailer: http.Header{"X-User": {"admin"}, "X-Role": {"admin"}, "X-Checksum": {"c"}},
			want:    http.Header{"X-Checksum": {"c"}},
		},
		{
			name:    "fields nominated by Connection",
			header:  http.Header{"Connection": {"X-Hop, x-other"}},
			trailer: http.Header{"X-Hop": {"1"}, "X-Other": {"2"}, "X-Checksum": {"c"}},
			want:    http.Header{"X-Checksum": {"c"}},
		},
		{
			name: "fields controlled by header operations",
			ops: &headers.HeaderOps{
				Add:    http.Header{"X-Added": {"1"}},
				Set:    http.Header{"X-Set": {"1"}},
				Delete: []string{"X-Deleted", "X-Internal-*"},
			},
			trailer: http.Header{
				"X-Added": {"2"}, "X-Set": {"2"}, "X-Deleted": {"2"},
				"X-Internal-User": {"2"}, "X-Checksum": {"c"},
			},
			want: http.Header{"X-Checksum": {"c"}},
		},
	} {
		// if any trailer is announced, others can be sent along with it
		for _, announced := range []bool{true, false} {
			name := tc.name + " (announced)"
			if !announced {
				name = tc.name + " (one announced)"
			}
			t.Run(name, func(t *testing.T) {
				got := make(chan http.Header, 1)
				url, client := trailerProxy(t, func(_ http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					got <- r.Trailer
				}, tc.ops)

				trailer := http.Header{"X-Checksum": nil}
				if announced {
					for k := range tc.trailer {
						// the client refuses to announce these
						if k != "Content-Type" {
							trailer[k] = nil
						}
					}
				}
				req, err := http.NewRequest(http.MethodPost, url, nil)
				if err != nil {
					t.Fatal(err)
				}
				for k, vv := range tc.header {
					req.Header[k] = vv
				}
				req.Trailer = trailer
				req.ContentLength = -1
				req.Body = &trailerSettingBody{Reader: strings.NewReader("hello"), dst: trailer, src: tc.trailer}

				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if res.StatusCode != http.StatusOK {
					t.Fatalf("expected status 200, got %d", res.StatusCode)
				}
				if actual := <-got; !reflect.DeepEqual(actual, tc.want) {
					t.Errorf("expected trailers %v, got %v", tc.want, actual)
				}
			})
		}
	}
}

// trailerSettingBody sets the trailers at the end of the body.
type trailerSettingBody struct {
	io.Reader
	dst, src http.Header
}

func (b *trailerSettingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		for k, vv := range b.src {
			b.dst[k] = vv
		}
	}
	return n, err
}

func (*trailerSettingBody) Close() error { return nil }

func TestResponseTrailersFiltered(t *testing.T) {
	for _, announced := range []bool{true, false} {
		url, client := trailerProxy(t, func(w http.ResponseWriter, _ *http.Request) {
			// net/http doesn't let handlers send forbidden trailers, so write it raw
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n")
			if announced {
				_, _ = buf.WriteString("Trailer: Grpc-Status, Set-Cookie, Cache-Control, Upgrade\r\n")
			}
			_, _ = buf.WriteString("\r\n5\r\nhello\r\n0\r\n" +
				"Grpc-Status: 0\r\nSet-Cookie: a=b\r\nCache-Control: public\r\nUpgrade: foo\r\n\r\n")
			_ = buf.Flush()
		}, nil)

		res, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "hello" {
			t.Errorf("announced=%t: unexpected body %q", announced, body)
		}
		if want := (http.Header{"Grpc-Status": {"0"}}); !reflect.DeepEqual(res.Trailer, want) {
			t.Errorf("announced=%t: expected trailers %v, got %v", announced, want, res.Trailer)
		}
	}
}

func TestRequestTrailersFilteredAfterHeadersHandler(t *testing.T) {
	origReq := httptest.NewRequest(http.MethodPost, "/", io.NopCloser(strings.NewReader("hello")))
	origReq.Trailer = http.Header{"X-Checksum": nil}
	req := prepareTestRequest(origReq)
	caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, "192.0.2.1")

	// what forward_auth does for a field that the auth service didn't return
	del := headers.Handler{Request: &headers.HeaderOps{Delete: []string{"Remote-Groups"}}}
	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		out, err := new(Handler).prepareRequest(r, r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer))
		if err != nil {
			return err
		}
		r.Trailer["X-Checksum"] = []string{"c"}
		r.Trailer["Remote-Groups"] = []string{"admins"}
		if _, err := io.Copy(io.Discard, out.Body); err != nil {
			return err
		}
		if want := (http.Header{"X-Checksum": {"c"}}); !reflect.DeepEqual(out.Trailer, want) {
			t.Errorf("expected trailers %v, got %v", want, out.Trailer)
		}
		return nil
	})
	if err := del.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatal(err)
	}
}
