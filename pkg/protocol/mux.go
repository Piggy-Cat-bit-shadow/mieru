// Copyright (C) 2023  mieru authors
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

package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"reflect"
	"sync"
	"time"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/log"
	"github.com/enfein/mieru/v3/pkg/mathext"
	"github.com/enfein/mieru/v3/pkg/protocol/serveruser"
	"github.com/enfein/mieru/v3/pkg/sockopts"
	"github.com/enfein/mieru/v3/pkg/stderror"
)

const (
	underlayCleanInterval      = 5 * time.Second
	minUnderlayCapacityReclaim = 16
)

// Mux manages the sessions and underlays.
type Mux struct {
	// ---- common fields ----
	isClient              bool
	endpoints             []UnderlayProperties
	underlays             []Underlay
	dialer                apicommon.Dialer
	packetDialer          apicommon.PacketDialer
	resolver              apicommon.DNSResolver
	clientDNSConfig       *apicommon.ClientDNSConfig
	streamListenerFactory apicommon.StreamListenerFactory
	packetListenerFactory apicommon.PacketListenerFactory
	trafficPattern        *trafficpattern.Config
	// allowLegacyPacketNonce opts into the insecure shared metadata/payload
	// UDP AEAD nonce for peers without the payload-nonce capability. The
	// default is fail-closed; this may only be changed before the mux starts.
	allowLegacyPacketNonce bool
	chAccept               chan net.Conn
	acceptErr              *muxAcceptErr
	used                   bool
	done                   chan struct{}
	closeDone              chan struct{}
	maintenanceDone        chan struct{}
	ctx                    context.Context    // mux master context
	ctxCancelFunc          context.CancelFunc // function to cancel master context when mux is closed
	mu                     sync.Mutex
	underlayLoopWG         sync.WaitGroup
	cleaner                *time.Ticker

	// ---- client only fields ----
	username        string
	password        []byte
	multiplexFactor int
	// receiveByteQuota is the per-session payload byte receive quota applied
	// to exclusive stream underlays. Protected by mu.
	receiveByteQuota int64

	// ---- server only fields ----
	serverUsers          serveruser.Registry
	serverTCPIdleTimeout time.Duration // protected by mu
}

var _ net.Listener = &Mux{}

// NewMux creates a new mieru v2 multiplex controller.
func NewMux(isClinet bool) *Mux {
	if isClinet {
		log.Infof("Initializing client multiplexer")
	} else {
		log.Infof("Initializing server multiplexer")
	}
	mux := &Mux{
		isClient:              isClinet,
		underlays:             make([]Underlay, 0),
		dialer:                &net.Dialer{Timeout: 10 * time.Second, Control: sockopts.DefaultDialerControl()},
		packetDialer:          common.UDPDialer{Control: sockopts.DefaultDialerControl()},
		resolver:              &net.Resolver{},
		clientDNSConfig:       &apicommon.ClientDNSConfig{},
		streamListenerFactory: &net.ListenConfig{Control: sockopts.DefaultListenerControl()},
		packetListenerFactory: &net.ListenConfig{Control: sockopts.DefaultListenerControl()},
		chAccept:              make(chan net.Conn, sessionChanCapacity),
		acceptErr:             newMuxAcceptErr(),
		done:                  make(chan struct{}),
		closeDone:             make(chan struct{}),
		maintenanceDone:       make(chan struct{}),
		cleaner:               time.NewTicker(underlayCleanInterval),
	}
	mux.ctx, mux.ctxCancelFunc = context.WithCancel(context.Background())

	// Run maintenance tasks in the background.
	go func() {
		defer close(mux.maintenanceDone)
		for {
			select {
			case <-mux.cleaner.C:
				mux.mu.Lock()
				if isClinet {
					mux.cleanUnderlay(true)
				} else {
					mux.cleanUnderlay(false)
				}
				mux.mu.Unlock()
				if !isClinet {
					mux.flushServerUserCacheMetrics()
				}
			case <-mux.done:
				mux.cleaner.Stop()
				return
			}
		}
	}()
	return mux
}

func (m *Mux) flushServerUserCacheMetrics() {
	m.serverUsers.FlushMetrics()
}

// SetEndpoints updates the endpoints that mux is listening to.
// If mux is started and new endpoints are added, mux also starts
// to listen to those new endpoints. In that case, old endpoints
// are not impacted.
// Listener failures are logged. Use UpdateEndpoints to receive the errors.
func (m *Mux) SetEndpoints(endpoints []UnderlayProperties) *Mux {
	if err := m.UpdateEndpoints(endpoints); err != nil {
		log.Errorf("Update mux endpoints failed: %v", err)
	}
	return m
}

// UpdateEndpoints updates the configured endpoints before startup or on a client.
// On a running server, it adds listeners while retaining all existing endpoints.
// It returns listener errors without stopping the mux. Successful additions remain
// active even if another endpoint fails; failed endpoints can be retried.
func (m *Mux) UpdateEndpoints(endpoints []UnderlayProperties) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.done:
		return io.ErrClosedPipe
	default:
	}
	if m.isClient || !m.used {
		m.endpoints = endpoints
		return nil
	}
	new := m.newEndpoints(m.endpoints, endpoints)
	var skipped []error
	if !m.allowLegacyPacketNonce {
		allowed := make([]UnderlayProperties, 0, len(new))
		for _, p := range new {
			if p.TransportProtocol() == common.PacketTransport {
				skipped = append(skipped, fmt.Errorf("Mieru UDP packet transport is disabled by default; use TCP or explicitly enable insecure legacy packet transport"))
				continue
			}
			allowed = append(allowed, p)
		}
		new = allowed
	}
	var wg sync.WaitGroup
	results := make([]*muxAcceptErr, len(new))
	for i, p := range new {
		results[i] = newMuxAcceptErr()
		wg.Add(1)
		go m.acceptUnderlayLoop(m.ctx, p, &wg, results[i])
	}
	wg.Wait()
	errs := skipped
	for i, result := range results {
		if err := result.get(); err != nil {
			errs = append(errs, err)
		} else {
			m.endpoints = append(m.endpoints, new[i])
		}
	}
	log.Infof("Mux now has %d endpoints", len(m.endpoints))
	return errors.Join(errs...)
}

// SetDialer updates the dialer used by the mux.
func (m *Mux) SetDialer(dialer apicommon.Dialer) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialer = dialer
	log.Infof("Mux dialer has been updated")
	return m
}

// SetPacketDialer updates the packet dialer used by the mux.
func (m *Mux) SetPacketDialer(packetDialer apicommon.PacketDialer) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.packetDialer = packetDialer
	log.Infof("Mux packet dialer has been updated")
	return m
}

// SetResolver updates the DNS resolver used by the mux.
func (m *Mux) SetResolver(resolver apicommon.DNSResolver) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolver = resolver
	log.Infof("Mux DNS resolver has been updated")
	return m
}

// SetClientDNSConfig updates the client DNS configuration used by the mux.
func (m *Mux) SetClientDNSConfig(clientDNSConfig *apicommon.ClientDNSConfig) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clientDNSConfig = clientDNSConfig
	log.Infof("Mux client DNS configuration has been updated")
	return m
}

// SetStreamListenerFactory updates the stream oriented network listener factory used by the mux.
func (m *Mux) SetStreamListenerFactory(listenerFactory apicommon.StreamListenerFactory) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.streamListenerFactory = listenerFactory
	log.Infof("Mux stream listener factory has been updated")
	return m
}

// SetPacketListenerFactory updates the packet oriented network listener factory used by the mux.
func (m *Mux) SetPacketListenerFactory(listenerFactory apicommon.PacketListenerFactory) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.packetListenerFactory = listenerFactory
	log.Infof("Mux packet listener factory has been updated")
	return m
}

// SetTrafficPattern updates the traffic pattern configuration used by the mux.
func (m *Mux) SetTrafficPattern(trafficPattern *trafficpattern.Config) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.trafficPattern = trafficPattern
	log.Infof("Mux traffic pattern has been updated")
	return m
}

// SetAllowInsecureLegacyPacketNonce opts a packet transport into the legacy
// shared metadata/payload AEAD nonce when the peer does not advertise the
// payload-nonce capability.
//
// The legacy form reuses one AEAD key and nonce for two seals in each UDP
// datagram, leaking the payload keystream and enabling Poly1305 key recovery.
// This option exists only for explicit compatibility with peers that have not
// been upgraded. It must be set before the mux is used and logs a warning.
func (m *Mux) SetAllowInsecureLegacyPacketNonce(allow bool) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.used {
		panic("Can't set legacy packet nonce compatibility after mux is used")
	}
	m.allowLegacyPacketNonce = allow
	if allow {
		log.Warnf("Mux is configured to allow INSECURE legacy packet metadata/payload AEAD nonce reuse; upgrade the peer to avoid payload keystream leakage")
	} else {
		log.Infof("Mux packet payload-nonce compatibility is secure (legacy peers are rejected)")
	}
	return m
}

// SetClientUserNamePassword panics if the mux is already started.
func (m *Mux) SetClientUserNamePassword(username string, password []byte) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isClient {
		panic("Can't set client password in server mux")
	}
	if m.used {
		panic("Can't set client password after mux is used")
	}
	m.username = username
	m.password = password
	return m
}

// SetClientMultiplexFactor panics if the mux is already started.
func (m *Mux) SetClientMultiplexFactor(n int) *Mux {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isClient {
		panic("Can't set multiplex factor in server mux")
	}
	if m.used {
		panic("Can't set multiplex factor after mux is used")
	}
	m.multiplexFactor = mathext.Max(n, 0)
	log.Infof("Mux multiplexing factor is set to %d", m.multiplexFactor)
	return m
}

// SetReceiveByteQuota sets the maximum number of unread plaintext payload
// bytes per session. Zero disables the quota.
//
// The quota is enforced only on exclusive stream underlays, that is, when
// client multiplexing is disabled: pausing a shared stream reader would stall
// every other session multiplexed on the same connection. It applies to
// underlays created after this call and to the sessions already attached to
// existing underlays, so a resource-pressure policy can tighten or relax it at
// runtime.
func (m *Mux) SetReceiveByteQuota(bytes int64) *Mux {
	if !m.isClient {
		panic("Can't set receive byte quota in server mux")
	}
	if bytes < 0 || (bytes > 0 && bytes < MinReceiveByteQuota) {
		panic(fmt.Sprintf("Receive byte quota %d is invalid: 0 disables it, otherwise it must be at least %d", bytes, MinReceiveByteQuota))
	}
	m.mu.Lock()
	m.receiveByteQuota = bytes
	underlays := make([]Underlay, len(m.underlays))
	copy(underlays, m.underlays)
	m.mu.Unlock()

	for _, underlay := range underlays {
		if setter, ok := underlay.(receiveQuotaSetter); ok {
			setter.setReceiveByteQuota(bytes)
		}
	}
	log.Infof("Mux receive byte quota is set to %d", bytes)
	return m
}

// SetServerUsers builds and atomically updates the registered users.
func (m *Mux) SetServerUsers(users map[string]*appctlpb.User) *Mux {
	if m.isClient {
		panic("Can't set server users in client mux")
	}
	m.serverUsers.SetUsers(users)
	return m
}

// SetServerTCPIdleTimeout sets how long a server TCP underlay can be idle in
// both directions before it is closed. Zero disables the timeout. Changes apply
// to existing and new underlays at the next maintenance cycle.
func (m *Mux) SetServerTCPIdleTimeout(timeout time.Duration) *Mux {
	if m.isClient {
		panic("Can't set server TCP idle timeout in client mux")
	}
	if timeout < 0 {
		panic("Server TCP idle timeout can't be negative")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serverTCPIdleTimeout = timeout
	log.Infof("Mux server TCP idle timeout is set to %v", timeout)
	return m
}

func (m *Mux) Accept() (net.Conn, error) {
	select {
	case <-m.acceptErr.done:
		return nil, io.ErrClosedPipe
	case conn := <-m.chAccept:
		return conn, nil
	case <-m.done:
		return nil, io.EOF
	}
}

func (m *Mux) Close() error {
	m.mu.Lock()
	select {
	case <-m.done:
		closeDone := m.closeDone
		m.mu.Unlock()
		<-closeDone
		return nil
	default:
	}

	if m.isClient {
		log.Infof("Closing client multiplexer")
	} else {
		log.Infof("Closing server multiplexer")
	}
	// Signal shutdown while holding mu. Server underlay event loops are
	// registered under the same lock, so no writer can be added after this
	// point.
	close(m.done)
	m.ctxCancelFunc()
	for _, underlay := range m.underlays {
		underlay.Close()
	}
	m.underlays = make([]Underlay, 0)
	m.mu.Unlock()

	// Stop periodic publishing, then wait for all underlay event loops that can
	// update the cache counters. The synchronous flush below is therefore the
	// final publication for this Mux and is complete before Close returns.
	<-m.maintenanceDone
	m.underlayLoopWG.Wait()
	if !m.isClient {
		m.flushServerUserCacheMetrics()
	}
	close(m.closeDone)
	return nil
}

// Addr is not supported by Mux.
func (m *Mux) Addr() net.Addr {
	return common.NilNetAddr()
}

// Start listens on all the server addresses for incoming connections.
// Call this method in client results in an error.
// Mux is automatically closed when accept underlay fails.
func (m *Mux) Start() error {
	if m.isClient {
		return stderror.ErrInvalidOperation
	}
	if !m.serverUsers.HasUsers() {
		return fmt.Errorf("no user found")
	}
	if len(m.endpoints) == 0 {
		return fmt.Errorf("no server listening endpoint found")
	}
	enabledEndpoints := make([]UnderlayProperties, 0, len(m.endpoints))
	for _, p := range m.endpoints {
		if p.TransportProtocol() == common.PacketTransport && !m.allowLegacyPacketNonce {
			log.Warnf("Skipping Mieru UDP packet listening endpoint %v: packet transport is disabled by default (TCP remains available; explicit insecure legacy opt-in is required for UDP)", p)
			continue
		}
		if common.IsNilNetAddr(p.LocalAddr()) {
			return fmt.Errorf("endpoint local address is not set")
		}
		enabledEndpoints = append(enabledEndpoints, p)
	}
	if len(enabledEndpoints) == 0 {
		return fmt.Errorf("no enabled server listening endpoint found: Mieru UDP packet transport is disabled by default; use TCP or explicitly enable insecure legacy packet transport")
	}

	m.mu.Lock()
	select {
	case <-m.done:
		m.mu.Unlock()
		return io.ErrClosedPipe
	default:
	}
	m.used = true
	var wg sync.WaitGroup
	for _, p := range enabledEndpoints {
		wg.Add(1)
		go m.acceptUnderlayLoop(m.ctx, p, &wg, m.acceptErr)
	}
	wg.Wait()
	acceptErr := m.acceptErr.get()
	m.mu.Unlock()
	if acceptErr != nil {
		if err := m.Close(); err != nil {
			log.Warnf("mux Close() failed: %v", err)
		}
		return fmt.Errorf("mux server listener failed: %w", acceptErr)
	}
	return nil
}

// DialContext returns a network connection for the client to consume.
// The connection may be a session established from an existing underlay.
func (m *Mux) DialContext(ctx context.Context) (net.Conn, error) {
	if !m.isClient {
		return nil, stderror.ErrInvalidOperation
	}
	if len(m.password) == 0 {
		return nil, fmt.Errorf("client password is not set")
	}
	if len(m.endpoints) == 0 {
		return nil, fmt.Errorf("no server listening endpoint found")
	}
	for _, p := range m.endpoints {
		if common.IsNilNetAddr(p.RemoteAddr()) {
			return nil, fmt.Errorf("endpoint remote address is not set")
		}
	}

	var underlay Underlay
	for {
		m.mu.Lock()
		select {
		case <-m.done:
			m.mu.Unlock()
			return nil, io.ErrClosedPipe
		default:
		}
		m.used = true
		m.cleanUnderlay(true)
		underlay = m.maybePickExistingUnderlay() // try to find a underlay for the session
		m.mu.Unlock()
		if underlay == nil {
			break
		}
		if underlay.Scheduler().IncPending() {
			log.Debugf("Reusing existing underlay %v", underlay)
			break
		}
		// This underlay was sealed or became disabled between the pick and the
		// reservation. Look again against the current mux state instead of
		// attaching to an underlay that refuses new sessions.
		underlay = nil
	}
	if underlay == nil {
		var err error
		underlay, err = m.newUnderlay(ctx)
		if err != nil {
			return nil, err
		}
		log.Debugf("Created new underlay %v", underlay)
	}
	// Both paths leave exactly one pending reservation held for this dial.
	defer underlay.Scheduler().DecPending()
	var trafficPattern *appctlpb.TrafficPattern
	if m.trafficPattern != nil {
		trafficPattern = m.trafficPattern.Effective()
	}
	session := NewSession(mrand.Uint32(), true, underlay.MTU(), nil, trafficPattern)
	if err := underlay.AddSession(session, nil); err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("AddSession() failed: %w", err)
	}
	return session, nil
}

func (m *Mux) ExportSessionInfoList() *appctlpb.SessionInfoList {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]*appctlpb.SessionInfo, 0)
	for _, underlay := range m.underlays {
		items = append(items, underlay.SessionInfos()...)
	}
	return &appctlpb.SessionInfoList{Items: items}
}

func (m *Mux) newEndpoints(old, new []UnderlayProperties) []UnderlayProperties {
	newEndpoints := []UnderlayProperties{}

	for _, n := range new {
		found := false
		for _, o := range old {
			if reflect.DeepEqual(n, o) {
				found = true
				break
			}
		}
		if !found {
			newEndpoints = append(newEndpoints, n)
		}
	}

	return newEndpoints
}

func (m *Mux) acceptUnderlayLoop(ctx context.Context, properties UnderlayProperties, wg *sync.WaitGroup, acceptErr *muxAcceptErr) {
	laddr := properties.LocalAddr().String()
	if laddr == "" {
		err := fmt.Errorf("underlay local address is empty")
		log.Errorf("%v", err)
		acceptErr.set(err)
		wg.Done()
		return
	}

	network := properties.LocalAddr().Network()
	switch network {
	case "tcp", "tcp4", "tcp6":
		tcpAddr, err := apicommon.ResolveTCPAddr(ctx, m.resolver, "tcp", laddr)
		if err != nil {
			err = fmt.Errorf("resolve TCP address %q failed: %w", laddr, err)
			log.Errorf("%v", err)
			acceptErr.set(err)
			wg.Done()
			return
		}
		rawListener, err := m.streamListenerFactory.Listen(ctx, tcpAddr.Network(), tcpAddr.String())
		if err != nil {
			err = fmt.Errorf("listen %s %s failed: %w", tcpAddr.Network(), tcpAddr.String(), err)
			log.Errorf("%v", err)
			acceptErr.set(err)
			wg.Done()
			return
		}
		wg.Done()
		log.Infof("Mux is listening to endpoint %s %s", network, laddr)

		// Close the rawListener if the master context is canceled.
		// This can break the forever loop below.
		go func(ctx context.Context, l net.Listener) {
			<-ctx.Done()
			log.Infof("Closing TCPListener %v", rawListener.Addr())
			rawListener.Close()
		}(ctx, rawListener)

		for {
			// A new underlay should be established.
			underlay, err := m.acceptTCPUnderlay(rawListener, properties)
			if err != nil {
				if ctx.Err() == nil && !stderror.IsEOF(err) && !stderror.IsClosed(err) {
					log.Debugf("%v", err)
				}
				break
			}
			log.Debugf("Created new server underlay %v", underlay)
			UnderlayPassiveOpens.Add(1)
			currEst := UnderlayCurrEstablished.Add(1)
			maxConn := UnderlayMaxConn.Load()
			if currEst > maxConn {
				UnderlayMaxConn.Store(currEst)
			}
			m.mu.Lock()
			select {
			case <-m.done:
				m.mu.Unlock()
				discardUnderlay(underlay)
				return
			default:
			}
			m.underlays = append(m.underlays, underlay)
			m.cleanUnderlay(false)
			m.startServerUnderlayEventLoop(ctx, underlay)
			m.mu.Unlock()

			// Accept sessions from the underlay.
			go func(ctx context.Context, underlay Underlay) {
				for {
					conn, err := underlay.Accept()
					if err != nil {
						if !stderror.IsEOF(err) && !stderror.IsClosed(err) {
							log.Debugf("%v Accept(): %v", underlay, err)
						}
						break
					}
					select {
					case m.chAccept <- conn:
					case <-ctx.Done():
						return
					}
				}
			}(ctx, underlay)
		}
	case "udp", "udp4", "udp6":
		udpAddr, err := apicommon.ResolveUDPAddr(ctx, m.resolver, "udp", laddr)
		if err != nil {
			err = fmt.Errorf("resolve UDP address %q failed: %w", laddr, err)
			log.Errorf("%v", err)
			acceptErr.set(err)
			wg.Done()
			return
		}
		conn, err := m.packetListenerFactory.ListenPacket(ctx, udpAddr.Network(), udpAddr.String())
		if err != nil {
			err = fmt.Errorf("listen %s %s failed: %w", udpAddr.Network(), udpAddr.String(), err)
			log.Errorf("%v", err)
			acceptErr.set(err)
			wg.Done()
			return
		}
		wg.Done()
		log.Infof("Mux is listening to endpoint %s %s", network, laddr)

		var trafficPattern *appctlpb.TrafficPattern
		if m.trafficPattern != nil {
			trafficPattern = m.trafficPattern.Effective()
		}
		underlay := &PacketUnderlay{
			baseUnderlay:       *newBaseUnderlay(false, properties.MTU(), trafficPattern),
			conn:               conn,
			sessionCleanTicker: time.NewTicker(sessionCleanInterval),
			serverUsers:        &m.serverUsers,
		}
		underlay.allowLegacyPacketNonce = m.allowLegacyPacketNonce
		log.Infof("Created new server underlay %v", underlay)
		UnderlayPassiveOpens.Add(1)
		currEst := UnderlayCurrEstablished.Add(1)
		maxConn := UnderlayMaxConn.Load()
		if currEst > maxConn {
			UnderlayMaxConn.Store(currEst)
		}
		m.mu.Lock()
		select {
		case <-m.done:
			m.mu.Unlock()
			discardUnderlay(underlay)
			return
		default:
		}
		m.underlays = append(m.underlays, underlay)
		m.cleanUnderlay(false)
		m.startServerUnderlayEventLoop(ctx, underlay)
		m.mu.Unlock()

		// Accept sessions from the underlay.
		go func(ctx context.Context, underlay Underlay) {
			for {
				conn, err := underlay.Accept()
				if err != nil {
					if !stderror.IsEOF(err) && !stderror.IsClosed(err) {
						log.Debugf("%v Accept(): %v", underlay, err)
					}
					break
				}
				select {
				case m.chAccept <- conn:
				case <-ctx.Done():
					return
				}
			}
		}(ctx, underlay)
	default:
		err := fmt.Errorf("unsupported underlay network type %q", network)
		log.Errorf("%v", err)
		acceptErr.set(err)
		wg.Done()
	}
}

func (m *Mux) acceptTCPUnderlay(rawListener net.Listener, properties UnderlayProperties) (Underlay, error) {
	rawConn, err := rawListener.Accept()
	if err != nil {
		return nil, fmt.Errorf("Accept() underlay failed: %w", err)
	}
	var trafficPattern *appctlpb.TrafficPattern
	if m.trafficPattern != nil {
		trafficPattern = m.trafficPattern.Effective()
	}
	return m.serverWrapTCPConn(rawConn, properties.MTU(), trafficPattern), nil
}

func (m *Mux) serverWrapTCPConn(rawConn net.Conn, mtu int, trafficPattern *appctlpb.TrafficPattern) Underlay {
	var remote net.Addr
	var source serveruser.Source
	if rawConn != nil {
		remote = rawConn.RemoteAddr()
		source = serveruser.SourceFromAddr(remote)
		rawConn = common.NewIdleTrackingConn(rawConn)
	}
	underlay := &StreamUnderlay{
		baseUnderlay:       *newBaseUnderlay(false, mtu, trafficPattern),
		conn:               rawConn,
		sessionCleanTicker: time.NewTicker(sessionCleanInterval),
		serverUsers:        &m.serverUsers,
		serverUserSource:   source,
	}
	if remote != nil {
		underlay.clientAddrString = remote.String()
	}
	return underlay
}

// newUnderlay creates, publishes and reserves a new underlay for the calling
// dial. The dial and its setup run without holding mu so Close never waits for
// an in-flight dial. Publication re-checks done under the lock: a dial that
// finishes after Close is discarded instead of being appended to a dead mux.
// On success one pending reservation is held for the caller.
// This method MUST be called when NOT holding the mu lock.
func (m *Mux) newUnderlay(ctx context.Context) (Underlay, error) {
	var underlay Underlay
	var trafficPattern *appctlpb.TrafficPattern
	var streamOptions StreamUnderlayOptions

	m.mu.Lock()
	select {
	case <-m.done:
		m.mu.Unlock()
		return nil, io.ErrClosedPipe
	default:
	}
	endpoints := m.endpoints
	if !m.allowLegacyPacketNonce {
		enabled := make([]UnderlayProperties, 0, len(endpoints))
		for _, ep := range endpoints {
			if ep.TransportProtocol() != common.PacketTransport {
				enabled = append(enabled, ep)
			}
		}
		if len(enabled) == 0 {
			m.mu.Unlock()
			return nil, fmt.Errorf("no enabled Mieru endpoint: UDP packet transport is disabled by default; use TCP or explicitly enable insecure legacy packet transport")
		}
		endpoints = enabled
	}
	i := mrand.Intn(len(endpoints))
	p := endpoints[i]
	if m.trafficPattern != nil {
		trafficPattern = m.trafficPattern.Effective()
	}
	// With multiplexing disabled every session gets its own underlay, so the
	// reader may pause for that session's receive byte quota. A shared
	// underlay must never take that pause.
	if m.multiplexFactor == 0 {
		streamOptions.Exclusive = true
		streamOptions.ReceiveByteQuota = m.receiveByteQuota
	}
	username := m.username
	password := m.password
	allowLegacyPacketNonce := m.allowLegacyPacketNonce
	dialer := m.dialer
	packetDialer := m.packetDialer
	resolver := m.resolver
	clientDNSConfig := m.clientDNSConfig
	m.mu.Unlock()

	switch p.TransportProtocol() {
	case common.StreamTransport:
		block, err := cipher.BlockCipherFromPassword(password, false)
		if err != nil {
			return nil, fmt.Errorf("cipher.BlockCipherFromPassword() failed: %v", err)
		}
		block.SetBlockContext(cipher.BlockContext{
			UserName: username,
		})
		if trafficPattern != nil {
			block.SetNoncePattern(trafficPattern.GetNonce())
		}
		underlay, err = NewStreamUnderlay(ctx, dialer, resolver, clientDNSConfig, p.RemoteAddr().Network(), p.RemoteAddr().String(), p.MTU(), block, trafficPattern, streamOptions)
		if err != nil {
			return nil, fmt.Errorf("NewTCPUnderlay() failed: %v", err)
		}
	case common.PacketTransport:
		block, err := cipher.BlockCipherFromPassword(password, true)
		if err != nil {
			return nil, fmt.Errorf("cipher.BlockCipherFromPassword() failed: %v", err)
		}
		block.SetBlockContext(cipher.BlockContext{
			UserName: username,
		})
		if trafficPattern != nil {
			block.SetNoncePattern(trafficPattern.GetNonce())
		}
		underlay, err = NewPacketUnderlay(ctx, packetDialer, resolver, p.RemoteAddr().Network(), p.RemoteAddr().String(), p.MTU(), block, trafficPattern)
		if err != nil {
			return nil, fmt.Errorf("NewUDPUnderlay() failed: %v", err)
		}
		if pu, ok := underlay.(*PacketUnderlay); ok {
			pu.allowLegacyPacketNonce = allowLegacyPacketNonce
		}
	default:
		return nil, fmt.Errorf("unsupport transport protocol %v", p.TransportProtocol())
	}

	// Count the attempt before publication so a rejected (closed) underlay's
	// Close balances UnderlayCurrEstablished like an active one.
	UnderlayActiveOpens.Add(1)
	currEst := UnderlayCurrEstablished.Add(1)
	maxConn := UnderlayMaxConn.Load()
	if currEst > maxConn {
		UnderlayMaxConn.Store(currEst)
	}

	m.mu.Lock()
	select {
	case <-m.done:
		m.mu.Unlock()
		discardUnderlay(underlay)
		return nil, io.ErrClosedPipe
	default:
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		discardUnderlay(underlay)
		return nil, err
	}
	// Reserve while still holding mu: the periodic cleaner and
	// CloseIdleUnderlays take the same lock, so neither can see this fresh
	// underlay as idle and seal it before this dial owns a pending slot.
	if !underlay.Scheduler().IncPending() {
		m.mu.Unlock()
		discardUnderlay(underlay)
		return nil, fmt.Errorf("new underlay scheduler is disabled")
	}
	m.underlays = append(m.underlays, underlay)
	m.startClientUnderlayEventLoop(underlay)
	m.mu.Unlock()
	return underlay, nil
}

// startClientUnderlayEventLoop registers and starts a client underlay event
// loop. The caller must hold m.mu and must have verified that m.done is still
// open, so WaitGroup.Add is ordered before Close's Wait.
func (m *Mux) startClientUnderlayEventLoop(underlay Underlay) {
	m.underlayLoopWG.Add(1)
	go func() {
		defer m.underlayLoopWG.Done()
		// This is a long running loop, detach from client dial context.
		err := underlay.RunEventLoop(context.Background())
		if err != nil && !stderror.IsEOF(err) && !stderror.IsClosed(err) {
			log.Debugf("%v RunEventLoop(): %v", underlay, err)
		}
		underlay.Close()
	}()
}

// discardUnderlay releases an underlay that was created but never published,
// or whose registration lost a race with shutdown.
//
// Underlay.Close alone only wakes a running event loop; the raw transport is
// closed by RunEventLoop's deferred close. A fresh underlay has no loop yet,
// so running it once after Close (which immediately observes done) reaches the
// transport close without touching the Mux.
func discardUnderlay(underlay Underlay) {
	if underlay == nil {
		return
	}
	_ = underlay.Close()
	_ = underlay.RunEventLoop(context.Background())
	_ = underlay.Close()
}

// startServerUnderlayEventLoop registers and starts a server underlay event
// loop. The caller must hold m.mu and must verify that m.done is still open
// first. This keeps WaitGroup.Add ordered before the shutdown Wait.
func (m *Mux) startServerUnderlayEventLoop(ctx context.Context, underlay Underlay) {
	m.underlayLoopWG.Add(1)
	go func() {
		defer m.underlayLoopWG.Done()
		err := underlay.RunEventLoop(ctx)
		if err != nil && !stderror.IsEOF(err) && !stderror.IsClosed(err) {
			log.Debugf("%v RunEventLoop(): %v", underlay, err)
		}
		underlay.Close()
	}()
}

// maybePickExistingUnderlay returns either an existing underlay that
// can be used by a session, or nil. In the later case a new underlay
// should be created.
// This method MUST be called only when holding the mu lock.
func (m *Mux) maybePickExistingUnderlay() Underlay {
	active := make([]Underlay, 0)
	for _, underlay := range m.underlays {
		select {
		case <-underlay.Done():
		default:
			if !underlay.Scheduler().IsDisabled() {
				active = append(active, underlay)
			}
		}
	}

	if m.multiplexFactor > 0 {
		reuseUnderlayFactor := len(active) * m.multiplexFactor
		n := mrand.Intn(reuseUnderlayFactor + 1)
		if n < reuseUnderlayFactor {
			return active[n/m.multiplexFactor]
		}
	}
	return nil
}

// cleanUnderlay removes closed underlays.
// This method MUST be called only when holding the mu lock.
func (m *Mux) cleanUnderlay(alsoDisableIdleOrOverloadUnderlay bool) {
	disable := 0
	close := 0
	n := 0
	for _, underlay := range m.underlays {
		select {
		case <-underlay.Done():
		default:
			if !m.isClient && m.serverTCPIdleTimeout > 0 {
				if stream, ok := underlay.(*StreamUnderlay); ok && stream.closeIfIdle(m.serverTCPIdleTimeout) {
					close++
					continue
				}
			}
			if underlay.SessionCount() == 0 && underlay.Scheduler().Idle() {
				underlay.Close()
				close++
			} else {
				m.underlays[n] = underlay
				n++
			}

			if alsoDisableIdleOrOverloadUnderlay {
				// Try disable scheduling in idle underlay.
				if underlay.SessionCount() == 0 {
					if underlay.Scheduler().TryDisableIdle() {
						disable++
					}
				}

				// Disable scheduling in overloaded underlay.
				// If multiplexFactor is 1, the limit is 1 GiB.
				var trafficVolumeLimit int64 = 512 * 1024 * 1024 << m.multiplexFactor
				if underlay.Scheduler().DisableTime().IsZero() && (underlay.InBytes() > trafficVolumeLimit || underlay.OutBytes() > trafficVolumeLimit) {
					underlay.Scheduler().SetRemainingTime(0)
					disable++
				}
			}
		}
	}

	for i := n; i < len(m.underlays); i++ {
		m.underlays[i] = nil
	}
	m.underlays = m.underlays[:n]

	// Reclaim the backing array only when the slice capacity is large and most slots are empty.
	if cap(m.underlays) > minUnderlayCapacityReclaim && len(m.underlays)*4 <= cap(m.underlays) {
		reclaimed := make([]Underlay, len(m.underlays))
		copy(reclaimed, m.underlays)
		m.underlays = reclaimed
	}

	if close > 0 {
		log.Debugf("Mux cleaned %d underlays", close)
	}
	if disable > 0 {
		log.Debugf("Mux disabled scheduling from %d underlays", disable)
	}
}

// CloseIdleUnderlays closes the client underlays that carry no session and
// have no session being scheduled onto them, and returns how many it closed.
//
// It is the same decision the periodic cleaner makes, minus the idle window.
// The caller has already decided that reusable state should go now - a
// DEEP_IDLE release, a memory-pressure pass, a reuse boundary - and waiting
// for ScheduleController.Idle() would leave the sockets for two more minutes.
//
// Only an underlay with no live session AND a successful TrySealIdle() is
// closed. "Live" means a session that has not finalized its close: a session
// the application closed stays in sessionMap until the underlay's
// cleanSessions pass runs between blocking reads, so SessionCount() alone
// would keep a dead underlay for up to readOneSegmentTimeout. The seal is what
// makes the liveness check and the close one decision: a session that
// IncPending()ed before the seal keeps the underlay alive, and a session that
// tries afterwards is refused and creates its own underlay, so the transport
// of a live session is never closed here.
func (m *Mux) CloseIdleUnderlays() int {
	if m == nil || !m.isClient {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.done:
		return 0
	default:
	}

	closed := 0
	n := 0
	for _, underlay := range m.underlays {
		select {
		case <-underlay.Done():
			continue
		default:
		}
		// A session that has finalized its close is no longer traffic, even
		// while it is still waiting for the underlay's cleanSessions pass to
		// remove it from the map.
		live := underlay.SessionCount()
		if counter, ok := underlay.(liveSessionCounter); ok {
			live = counter.liveSessionCount()
		}
		if live != 0 {
			m.underlays[n] = underlay
			n++
			continue
		}
		if !underlay.Scheduler().TrySealIdle() {
			m.underlays[n] = underlay
			n++
			continue
		}
		underlay.Close()
		closed++
	}

	for i := n; i < len(m.underlays); i++ {
		m.underlays[i] = nil
	}
	m.underlays = m.underlays[:n]
	// Reclaim the backing array under the same rule as cleanUnderlay.
	if cap(m.underlays) > minUnderlayCapacityReclaim && len(m.underlays)*4 <= cap(m.underlays) {
		reclaimed := make([]Underlay, len(m.underlays))
		copy(reclaimed, m.underlays)
		m.underlays = reclaimed
	}
	if closed > 0 {
		log.Debugf("Mux closed %d idle underlays on request", closed)
	}
	return closed
}

// liveSessionCounter is the optional capability an underlay provides when it
// can distinguish a completed session from one that is still in the map.
type liveSessionCounter interface {
	liveSessionCount() int
}

type muxAcceptErr struct {
	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	err  error
}

func newMuxAcceptErr() *muxAcceptErr {
	return &muxAcceptErr{
		done: make(chan struct{}),
	}
}

func (e *muxAcceptErr) set(err error) {
	e.once.Do(func() {
		e.mu.Lock()
		e.err = err
		e.mu.Unlock()
		close(e.done)
	})
}

func (e *muxAcceptErr) get() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}
