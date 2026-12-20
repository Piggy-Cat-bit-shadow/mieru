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
	"net"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

var (
	ErrNoClientConfig              = errors.New("no client config")
	ErrInvalidClientConfig         = errors.New("invalid client config")
	ErrClientIsNotRunning          = errors.New("client is not running")
	ErrStoreClientConfigAfterStart = errors.New("can't store client config after start")
)

// Client contains methods supported by a proxy client.
type Client interface {
	ClientConfigurationService
	ClientLifecycleService
	ClientNetworkService
}

// ClientConfigurationService contains methods to manage proxy client configuration.
type ClientConfigurationService interface {
	// Load returns the client config.
	// It returns ErrNoClientConfig if client config is never stored.
	Load() (*ClientConfig, error)

	// Store saves the client config.
	// It returns wrapped ErrInvalidConfigConfig error
	// if the provided client config is invalid.
	// It returns ErrStoreClientConfigAfterStart error
	// if it is called after start.
	Store(*ClientConfig) error
}

// ClientLifecycleService contains methods to manage proxy client lifecycle.
type ClientLifecycleService interface {
	// Start activates the client with the stored configuration.
	// Calling Start function more than once has undefined behavior.
	Start() error

	// Stop deactivates the client.
	// Established network connections are NOT terminated.
	// After stop, the client can't be reused.
	Stop() error

	// IsRunning returns true if the client has been started
	// and has not been stopped.
	IsRunning() bool
}

// ClientNetworkService contains methods to establish connections
// to destinations using proxy servers.
type ClientNetworkService interface {
	// DialContext returns a new proxy connection to reach the destination.
	// It uses the dialer in ClientConfig to connect to a proxy server endpoint.
	//
	// If HandshakeMode in ClientConfig is HANDSHAKE_NO_WAIT, handshake is performed
	// upon the first write to the network connection. Otherwise, handshake is
	// performed before this method returns.
	//
	// This is a streaming based proxy connection. If the destination is a packet
	// endpoint, packets need to be encapsulated in the streaming connection.
	// UDPAssociateWrapper and PacketOverStreamTunnel can be used for this purpose.
	//
	// It returns an error if the client has not been started,
	// or has been stopped.
	DialContext(context.Context, net.Addr) (net.Conn, error)
}

// ClientConfig stores proxy client configuration.
type ClientConfig struct {
	// Main configuration.
	Profile *appctlpb.ClientProfile

	// A dialer to connect to proxy server via stream oriented network connections.
	//
	// If this field is not set, a default dialer is used.
	Dialer apicommon.Dialer

	// A dialer to connect to proxy server via packet oriented network connections.
	//
	// If this field is not set, a default dialer is used.
	PacketDialer apicommon.PacketDialer

	// If set, the resolver translates proxy server domain name into IP addresses.
	//
	// This field is not required if proxy server endpoints are IP addresses
	// rather than domain names. Otherwise, the proxy server may not be reachable.
	Resolver apicommon.DNSResolver

	// Optional DNS configurations.
	DNSConfig *apicommon.ClientDNSConfig

	// ReceiveByteQuota is the maximum number of unread plaintext payload
	// bytes the protocol may buffer for one session. When the quota is
	// reached the client stops reading from the server until the application
	// reads the buffered data, which bounds the memory held by the receive
	// path and applies TCP back pressure to the peer.
	//
	// The quota is enforced on exclusive stream underlays only, so it
	// requires MultiplexingLevel_MULTIPLEXING_OFF. A value of 0 disables it.
	// A positive value must be at least protocol.MinReceiveByteQuota, which
	// guarantees that a single maximum-size segment can always be admitted.
	// protocol.DefaultReceiveByteQuota is the value recommended for a
	// memory-bounded client.
	ReceiveByteQuota int64

	// AllowInsecureLegacyPacketNonce opts into the legacy UDP packet
	// metadata/payload AEAD nonce reuse when the server does not advertise
	// the separate-payload-nonce capability.
	//
	// The default is false: a new client rejects such a legacy UDP peer
	// rather than using the vulnerable shared nonce. Enabling this is
	// insecure (it exposes payload keystream and authenticator key reuse)
	// and exists only for explicit compatibility with an unupgraded peer.
	AllowInsecureLegacyPacketNonce bool
}

// NewClient creates a blank mieru client with no client config.
func NewClient() Client {
	mc := &mieruClient{}
	mc.initOnce()
	return mc
}

// IdleUnderlayReleaser is the OPTIONAL capability a client provides when it can
// drop the underlays that carry no session.
//
// It is deliberately not part of Client: adding a method to Client would break
// every external implementation of the interface, and a client that cannot
// release idle underlays is still a valid client. A consumer that owns a reuse
// policy (drop what nobody is using) asserts this interface on the value
// returned by NewClient.
type IdleUnderlayReleaser interface {
	// CloseIdleUnderlays closes the underlays that currently carry no session
	// and have no session being scheduled onto them, and returns how many it
	// closed. It must not terminate a session and must not dial.
	CloseIdleUnderlays() int
}
