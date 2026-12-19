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
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
)

// handshakeTimeout is the total budget of one post-dial SOCKS5 handshake when
// the caller's context does not name an earlier instant.
//
// It covers the request write and the response read TOGETHER. The previous
// implementation started the 10 s clock only after the write returned, so a
// request write that could not make progress (a full send queue, a peer that
// stopped reading) was bounded by nothing at all.
const handshakeTimeout = 10 * time.Second

// PostDialHandshake completes the handshake after API client is connected to a server.
//
// The whole exchange is bounded by ctx and by handshakeTimeout, whichever is
// earlier: the caller's cancellation or deadline must be able to end a
// handshake that is still waiting for the peer, and the budget must cover the
// request write as well as the response read. A cancel does not close conn -
// the connection (and the Mux/Underlay that may carry other sessions) belongs
// to the caller; it only pushes the session deadline to "now", which is the
// wake-up path Session.Read/Write already honour.
func PostDialHandshake(ctx context.Context, conn net.Conn, destination model.NetAddrSpec) (*model.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req := &model.Request{
		DstAddr: destination.AddrSpec,
	}
	isTCP := strings.HasPrefix(destination.Network(), "tcp")
	isUDP := strings.HasPrefix(destination.Network(), "udp")
	if isTCP {
		req.Command = constant.Socks5ConnectCmd
	} else if isUDP {
		req.Command = constant.Socks5UDPAssociateCmd
	} else {
		return nil, fmt.Errorf("unsupported network type %s", destination.Network())
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(handshakeTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	// Arm the cancellation watch BEFORE the first I/O. It is stopped when this
	// function returns, so a completed handshake leaves no callback and no
	// goroutine behind; see deadlineOnCancel.
	cancelWatch := armDeadlineOnCancel(ctx, conn)
	defer cancelWatch.release()

	if err := conn.SetWriteDeadline(deadline); err != nil {
		return nil, fmt.Errorf("failed to set the socks5 request write deadline: %w", err)
	}
	if err := req.WriteToSocks5(conn); err != nil {
		return nil, withContextError(fmt.Errorf("failed to write socks5 connection request to the server: %w", err), ctx)
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("failed to clear the socks5 request write deadline: %w", err)
	}
	// The same instant, not "now + handshakeTimeout": the write time is charged
	// to the handshake budget instead of extending it.
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, fmt.Errorf("failed to set the socks5 response read deadline: %w", err)
	}
	resp := &model.Response{}
	if err := resp.ReadFromSocks5(conn); err != nil {
		return nil, withContextError(fmt.Errorf("failed to read socks5 connection response from the server: %w", err), ctx)
	}
	if resp.Reply != 0 {
		return nil, fmt.Errorf("server returned socks5 error code %d", resp.Reply)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return resp, nil
}

// withContextError adds the caller's own reason to a failed handshake. The I/O
// error stays in the chain, so the timeout/EOF classification of the caller is
// unchanged; the context error is joined rather than formatted, so
// errors.Is(err, context.Canceled) and errors.Is(err, context.DeadlineExceeded)
// keep working for callers that ask who withdrew.
func withContextError(err error, ctx context.Context) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return errors.Join(err, ctxErr)
	}
	// A standard Context arms its deadline timer asynchronously: the socket
	// deadline we installed from Deadline() can expire a few microseconds
	// before Err() starts reporting context.DeadlineExceeded. The deadline
	// itself is already reached, so attribute the failure to the caller here
	// instead of returning a bare i/o timeout.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return errors.Join(err, context.DeadlineExceeded)
	}
	return err
}

// deadlineOnCancel makes a context cancellation end the handshake I/O.
//
// It uses context.AfterFunc instead of a goroutine: the callback exists only
// while the handshake runs and is stopped when PostDialHandshake returns, so a
// connection that completed its handshake cannot be woken later by a context
// that outlives it. The mutex closes the race between a callback that was
// already scheduled and the release: a callback that sees done never arms a
// deadline, and a deadline armed just before done was set is cleared by
// release under the same mutex.
type deadlineOnCancel struct {
	conn net.Conn
	mu   sync.Mutex
	done bool
	stop func() bool
}

func armDeadlineOnCancel(ctx context.Context, conn net.Conn) *deadlineOnCancel {
	watch := &deadlineOnCancel{conn: conn}
	watch.stop = context.AfterFunc(ctx, func() {
		watch.mu.Lock()
		defer watch.mu.Unlock()
		if watch.done {
			return
		}
		// A deadline in the past wakes a blocked Read or Write on this session
		// with its own timeout error. It does not close the connection, and the
		// underlay that carries it keeps serving every other session.
		_ = watch.conn.SetDeadline(time.Now())
	})
	return watch
}

func (watch *deadlineOnCancel) release() {
	watch.mu.Lock()
	watch.done = true
	_ = watch.conn.SetDeadline(time.Time{})
	watch.mu.Unlock()
	watch.stop()
}
