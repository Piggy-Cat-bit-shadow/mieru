// Copyright (C) 2024  mieru authors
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

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/internal"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/log"
	"github.com/enfein/mieru/v3/pkg/protocol"
)

// This package should not depends on github.com/enfein/mieru/v3/pkg/appctl,
// which introduces gRPC dependency.

// mieruClient is the official implementation of mieru client APIs.
type mieruClient struct {
	initTask sync.Once
	mu       sync.Mutex
	running  atomic.Bool

	config *ClientConfig
	mux    *protocol.Mux
	// started is set after the first successful Start. Stop keeps it set:
	// a stopped client cannot be reused or reconfigured with Store.
	started bool
}

var _ Client = &mieruClient{}

// initOnce should be called when constructing the mieru client.
func (mc *mieruClient) initOnce() {
	mc.initTask.Do(func() {
		// Disable log.
		log.SetFormatter(&log.NilFormatter{})
	})
}

func (mc *mieruClient) Load() (*ClientConfig, error) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.config == nil {
		return nil, ErrNoClientConfig
	}
	return mc.config, nil
}

func (mc *mieruClient) Store(config *ClientConfig) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if config == nil {
		return fmt.Errorf("%w: client config is nil", ErrInvalidClientConfig)
	}
	if config.Profile == nil {
		return fmt.Errorf("%w: client config profile is nil", ErrInvalidClientConfig)
	}
	if mc.running.Load() || mc.started {
		return ErrStoreClientConfigAfterStart
	}
	if config.Profile.GetDialer() != nil {
		return fmt.Errorf("%w: client profile dialer is not supported by client API", ErrInvalidClientConfig)
	}
	if err := appctlcommon.ValidateClientConfigSingleProfile(config.Profile); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidClientConfig, err.Error())
	}
	if quota := config.ReceiveByteQuota; quota < 0 || (quota > 0 && quota < protocol.MinReceiveByteQuota) {
		return fmt.Errorf("%w: receive byte quota %d is invalid: 0 disables it, otherwise it must be at least %d", ErrInvalidClientConfig, quota, protocol.MinReceiveByteQuota)
	}
	if config.ReceiveByteQuota > 0 && config.Profile.GetMultiplexing().GetLevel() != appctlpb.MultiplexingLevel_MULTIPLEXING_OFF {
		return fmt.Errorf("%w: receive byte quota requires multiplexing off, because only an exclusive stream underlay can pause its reader without stalling other sessions", ErrInvalidClientConfig)
	}
	mc.config = config
	return nil
}

func (mc *mieruClient) Start() error {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.config == nil {
		return ErrNoClientConfig
	}

	mux, err := appctlcommon.NewClientMuxFromProfile(mc.config.Profile, mc.config.Dialer, mc.config.PacketDialer, mc.config.Resolver, mc.config.DNSConfig)
	if err != nil {
		return err
	}
	mux.SetAllowInsecureLegacyPacketNonce(mc.config.AllowInsecureLegacyPacketNonce)
	mux.SetReceiveByteQuota(mc.config.ReceiveByteQuota)
	mc.mux = mux
	mc.running.Store(true)
	mc.started = true
	return nil
}

func (mc *mieruClient) Stop() error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	mc.running.Store(false)
	if mc.mux != nil {
		mc.mux.Close()
	}
	return nil
}

func (mc *mieruClient) IsRunning() bool {
	return mc.running.Load()
}

// CloseIdleUnderlays closes the underlays of the running client that carry no
// session and have none being scheduled onto them. It returns how many it
// closed.
//
// This is the entry point a consuming application's reuse policy needs: the
// client owns the Mux, and the Mux is the only object that holds the underlay
// sockets. It never touches a session, and it never dials: an underlay is
// closed only when no session on it is live (a session that finalized its
// close is gone even before the underlay prunes it), and a concurrent dial
// that already picked it is refused by the scheduler and opens a fresh
// underlay.
//
// It is safe to call at any time, including before Start and after Stop, and
// it does nothing in those states.
func (mc *mieruClient) CloseIdleUnderlays() int {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if !mc.running.Load() || mc.mux == nil {
		return 0
	}
	return mc.mux.CloseIdleUnderlays()
}

func (mc *mieruClient) DialContext(ctx context.Context, addr net.Addr) (net.Conn, error) {
	mc.mu.Lock()
	if !mc.running.Load() || mc.mux == nil || mc.config == nil || mc.config.Profile == nil {
		mc.mu.Unlock()
		return nil, ErrClientIsNotRunning
	}
	// Snapshot the current generation while holding the lifecycle lock. Stop
	// may close this Mux concurrently: the Mux then refuses or tears down every
	// dial that had not completed its publication before done was closed, and
	// this call must not keep reading fields that Start/Stop/Store can replace.
	mux := mc.mux
	profile := mc.config.Profile
	mc.mu.Unlock()

	// Check destination address.
	var netAddrSpec model.NetAddrSpec
	if err := netAddrSpec.From(addr); err != nil {
		return nil, fmt.Errorf("invalid destination address: %w", err)
	}
	if !strings.HasPrefix(netAddrSpec.Network(), "tcp") && !strings.HasPrefix(netAddrSpec.Network(), "udp") {
		return nil, fmt.Errorf("unsupported network type %s", netAddrSpec.Network())
	}

	conn, err := mux.DialContext(ctx)
	if err != nil {
		if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
			// A closed pipe can also come from a stale underlay whose session is
			// being pruned asynchronously while this client is still running.
			// Report ErrClientIsNotRunning only when this exact Mux generation
			// has actually been stopped or replaced.
			mc.mu.Lock()
			generationStopped := !mc.running.Load() || mc.mux != mux
			mc.mu.Unlock()
			if generationStopped {
				return nil, ErrClientIsNotRunning
			}
		}
		return nil, err
	}
	if profile.GetHandshakeMode() == appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT {
		req := &model.Request{}
		if strings.HasPrefix(netAddrSpec.Network(), "tcp") {
			req.Command = constant.Socks5ConnectCmd
		} else if strings.HasPrefix(netAddrSpec.Network(), "udp") {
			req.Command = constant.Socks5UDPAssociateCmd
		} else {
			return nil, fmt.Errorf("unsupported network type %s", netAddrSpec.Network())
		}
		req.DstAddr = netAddrSpec.AddrSpec
		earlyConn := internal.NewEarlyConn(conn)
		earlyConn.SetRequest(req)
		return earlyConn, nil
	}
	if _, err = internal.PostDialHandshake(ctx, conn, netAddrSpec); err != nil {
		// The session was created by this call and the handshake failed, so the
		// session is this function's to terminate. Closing it here releases the
		// session from the Mux (and from any Underlay it shares with healthy
		// sessions) instead of leaving a half-open session to the caller. The
		// caller receives no connection together with an error.
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
