package caddyhttp

import (
	"context"
	"crypto/tls"
	"io"
	"net"

	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

type connectionStater interface {
	ConnectionState() tls.ConnectionState
}

type handshakeContexter interface {
	HandshakeContext(context.Context) error
}

// http2Listener makes sure that net/http handles connections correctly
// that aren't *tls.Conn, either because TLS is disabled or because a
// listener wrapper returned something else:
//   - If the connection has the state of the TLS connection, net/http needs
//     HandshakeContext, too, to complete the handshake before it reads the state.
//   - Otherwise, only the HTTP versions that are enabled for this listener are
//     accepted. HTTP/2 is detected by its preface.
type http2Listener struct {
	useTLS bool
	useH1  bool
	useH2  bool
	net.Listener
	logger *zap.Logger
}

func (h *http2Listener) Accept() (net.Conn, error) {
	conn, err := h.Listener.Accept()
	if err != nil {
		return nil, err
	}

	// *tls.Conn doesn't need to be wrapped because we already removed unwanted alpns
	// and handshake won't succeed without mutually supported alpns
	if tlsConn, ok := conn.(*tls.Conn); ok {
		return tlsConn, nil
	}

	if cs, ok := conn.(connectionStater); ok {
		if _, ok := conn.(handshakeContexter); ok {
			return conn, nil
		}
		return handshakeConn{conn, cs}, nil
	}

	if h.useTLS {
		h.logger.Warn("tls is enabled, but listener wrapper returns a connection that doesn't implement connectionStater")
	}

	// if both h1 and h2 are enabled, we don't need to check the preface
	if h.useH1 && h.useH2 {
		return conn, nil
	}

	// impossible both are false, either useH1 or useH2 must be true,
	// or else the listener wouldn't be created
	return &http2Conn{h2Expected: h.useH2, logger: h.logger, Conn: conn}, nil
}

// handshakeConn adds HandshakeContext to wrapped TLS connections without it.
type handshakeConn struct {
	net.Conn
	connectionStater
}

func (c handshakeConn) HandshakeContext(context.Context) error {
	_, err := c.Conn.Read(nil) // completes the handshake, see tls.Conn.Read
	return err
}

type http2Conn struct {
	// current index where the preface should match,
	// no matching is done if idx is >= len(http2.ClientPreface)
	idx int
	// whether the connection is expected to be h2/h2c
	h2Expected bool
	// log if one such connection is detected
	logger *zap.Logger
	net.Conn
}

func (c *http2Conn) Read(p []byte) (int, error) {
	if c.idx >= len(http2.ClientPreface) {
		return c.Conn.Read(p)
	}
	n, err := c.Conn.Read(p)
	for i := range n {
		// first mismatch
		if p[i] != http2.ClientPreface[c.idx] {
			// close the connection if h2 is expected
			if c.h2Expected {
				c.logger.Debug("h1 connection detected, but h1 is not enabled")
				_ = c.Conn.Close()
				return 0, io.EOF
			}
			// no need to continue matching anymore
			c.idx = len(http2.ClientPreface)
			return n, err
		}
		c.idx++
		// matching complete
		if c.idx == len(http2.ClientPreface) && !c.h2Expected {
			c.logger.Debug("h2/h2c connection detected, but h2/h2c is not enabled")
			_ = c.Conn.Close()
			return 0, io.EOF
		}
	}
	return n, err
}
