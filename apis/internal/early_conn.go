// Copyright (C) 2025  mieru authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package internal

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
)

// earlyConnHandshakeTimeout is the total budget of the lazy handshake that the
// first Write (or CloseWrite) performs.
//
// It is measured from the start of the handshake and covers the response read
// only; the request write still runs under whatever deadline the application
// put on the connection, because this layer cannot read an existing deadline
// back and must not silently replace the application's own bound. In no-wait
// mode the handshake happens inside the application's Write call, so the
// application is the one that owns that write's timer.
const earlyConnHandshakeTimeout = 10 * time.Second

// EarlyConn implements net.Conn interface.
// When the Write() method on the net.Conn is called for the first time,
// it performs the initial handshake and writes
// the request to the peer within the same network packet.
type EarlyConn struct {
	net.Conn
	request      atomic.Pointer[model.Request]
	peerResponse atomic.Pointer[model.Response]

	// handshakeOnce runs the lazy handshake exactly once. handshakeDone closes
	// handshaked exactly once. They are separate because Close must be able to
	// wake a blocked Read even while another goroutine is still performing the
	// handshake: going through handshakeOnce would make Close wait for a peer
	// that may never answer (bounded only by the handshake timeout), which is
	// the opposite of a prompt close.
	handshakeOnce sync.Once
	handshakeDone sync.Once

	// handshakeErr is written by the goroutine that runs the handshake and read
	// by Read when handshaked is closed. Close can close handshaked while the
	// handshake is still unwinding, so the field is mutex-protected instead of
	// relying on the channel close as the only happens-before edge.
	errMu        sync.Mutex
	handshakeErr error

	handshaked chan struct{}
}

// NewEarlyConn creates a new EarlyConn.
func NewEarlyConn(conn net.Conn) *EarlyConn {
	return &EarlyConn{
		Conn:       conn,
		handshaked: make(chan struct{}),
	}
}

// SetRequest sets the lazy request to be sent to the peer.
func (c *EarlyConn) SetRequest(request *model.Request) {
	select {
	case <-c.handshaked:
		panic("can't set request when handshake already done")
	default:
		c.request.Store(request)
	}
}

// Read will block until a message is received or an error occurs.
// It waits for the handshake to complete.
func (c *EarlyConn) Read(b []byte) (n int, err error) {
	<-c.handshaked
	if err = c.getHandshakeError(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

// Write will block until the message is sent or an error occurs.
// It triggers the initial handshake if it has not been performed yet,
// and sends the data in the same packet as the handshake request.
func (c *EarlyConn) Write(b []byte) (n int, err error) {
	var writtenDuringHandshake bool
	c.handshakeOnce.Do(func() {
		c.setHandshakeError(c.doHandshakeAndWrite(b))
		c.finishHandshake()
		writtenDuringHandshake = true
	})

	if err = c.getHandshakeError(); err != nil {
		return 0, err
	}
	if writtenDuringHandshake {
		return len(b), nil
	}

	return c.Conn.Write(b)
}

// Close closes the connection.
//
// It closes the underlying connection first: that is what unblocks a pending
// request write or response read, so Close returns promptly even when the peer
// never answers. Closing the handshaked channel afterwards wakes Read without
// waiting for the goroutine that is still unwinding the failed handshake.
func (c *EarlyConn) Close() error {
	err := c.Conn.Close()
	c.finishHandshake()
	return err
}

// CloseWrite ends the write direction of the underlying connection. It
// performs the deferred handshake first if the application never wrote
// anything, so the peer still learns the request and the connection is left
// in a state it can understand.
func (c *EarlyConn) CloseWrite() error {
	c.handshakeOnce.Do(func() {
		c.setHandshakeError(c.doHandshakeAndWrite(nil))
		c.finishHandshake()
	})
	if err := c.getHandshakeError(); err != nil {
		return err
	}
	writeCloser, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return fmt.Errorf("underlying connection does not support CloseWrite")
	}
	return writeCloser.CloseWrite()
}

// NeedHandshake returns true if the handshake has not been performed yet.
func (c *EarlyConn) NeedHandshake() bool {
	select {
	case <-c.handshaked:
		return false
	default:
		return true
	}
}

// PeerResponse returns the response from the peer.
// It is used by client application.
// It returns nil if the handshake has not been performed yet.
func (c *EarlyConn) PeerResponse() *model.Response {
	if c.request.Load() == nil {
		panic("can't get peer response when request is not set")
	}
	return c.peerResponse.Load()
}

func (c *EarlyConn) finishHandshake() {
	c.handshakeDone.Do(func() {
		close(c.handshaked)
	})
}

func (c *EarlyConn) setHandshakeError(err error) {
	if err == nil {
		return
	}
	c.errMu.Lock()
	c.handshakeErr = err
	c.errMu.Unlock()
}

func (c *EarlyConn) getHandshakeError() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.handshakeErr
}

func (c *EarlyConn) doHandshakeAndWrite(b []byte) error {
	var buf bytes.Buffer
	request := c.request.Load()
	if request != nil {
		if err := request.WriteToSocks5(&buf); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("request is not set")
	}
	if len(b) > 0 {
		buf.Write(b)
	}
	if _, err := c.Conn.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("failed to write socks5 object to the connection: %w", err)
	}

	// Read the response. The budget starts when the handshake started, not when
	// the write returned: a write that spent most of the budget must shorten
	// the response wait instead of extending the handshake.
	c.Conn.SetReadDeadline(time.Now().Add(earlyConnHandshakeTimeout))
	defer c.Conn.SetReadDeadline(time.Time{})

	var resp model.Response
	if err := resp.ReadFromSocks5(c.Conn); err != nil {
		return fmt.Errorf("failed to read socks5 response from the server: %w", err)
	}
	if resp.Reply != constant.Socks5ReplySuccess {
		return fmt.Errorf("server returned socks5 error code %d", resp.Reply)
	}
	c.peerResponse.Store(&resp)
	return nil
}
