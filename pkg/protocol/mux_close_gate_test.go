package protocol

// Deterministic gate-dialer regressions for the Mux creation and shutdown
// boundary (P3-M01).
//
// newUnderlay performs its dial outside m.mu. These tests park that dial,
// complete Mux.Close, and only then let the dial succeed. The result belongs
// to a generation that is already over: it must not be appended, must not get
// an event loop, must not hand out a session, and its real socket must be
// closed. TCP and UDP have separate dial paths and both are covered.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/internal/testtool"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
)

type m01StreamGateDialer struct {
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
	allowOnce sync.Once
	ignoreCtx bool
	result    func() (net.Conn, error)
}

func newM01StreamGateDialer(result func() (net.Conn, error)) *m01StreamGateDialer {
	return &m01StreamGateDialer{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		result:  result,
	}
}

func (d *m01StreamGateDialer) allow() {
	d.allowOnce.Do(func() { close(d.release) })
}

func (d *m01StreamGateDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.enterOnce.Do(func() { close(d.entered) })
	if d.ignoreCtx {
		<-d.release
		return d.result()
	}
	select {
	case <-d.release:
		return d.result()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type m01PacketGateDialer struct {
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
	allowOnce sync.Once
	ignoreCtx bool
	result    func() (net.PacketConn, error)
}

func newM01PacketGateDialer(result func() (net.PacketConn, error)) *m01PacketGateDialer {
	return &m01PacketGateDialer{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		result:  result,
	}
}

func (d *m01PacketGateDialer) allow() {
	d.allowOnce.Do(func() { close(d.release) })
}

func (d *m01PacketGateDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	d.enterOnce.Do(func() { close(d.entered) })
	if d.ignoreCtx {
		<-d.release
		return d.result()
	}
	select {
	case <-d.release:
		return d.result()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type m01TrackedConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *m01TrackedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type m01TrackedPacketConn struct {
	net.PacketConn
	closed chan struct{}
	once   sync.Once
}

func (c *m01TrackedPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

func m01NewClientMux(transport common.TransportProtocol, dialer apicommon.Dialer, packetDialer apicommon.PacketDialer) *Mux {
	username := "xiaochitang"
	password := []byte("kuiranbudong")
	var properties UnderlayProperties
	if transport == common.StreamTransport {
		properties = NewUnderlayProperties(1400, transport, nil, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1})
	} else {
		properties = NewUnderlayProperties(1400, transport, nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1})
	}
	mux := newInsecureLegacyPacketMuxForTest(true).
		SetClientUserNamePassword(username, cipher.HashPassword(password, []byte(username))).
		SetEndpoints([]UnderlayProperties{properties})
	if dialer != nil {
		mux.SetDialer(dialer)
	}
	if packetDialer != nil {
		mux.SetPacketDialer(packetDialer)
	}
	return mux
}

func m01NewClientMuxAt(transport common.TransportProtocol, dialer apicommon.Dialer, packetDialer apicommon.PacketDialer, address string) *Mux {
	mux := m01NewClientMux(transport, dialer, packetDialer)
	var remote net.Addr
	if transport == common.StreamTransport {
		remote, _ = net.ResolveTCPAddr("tcp", address)
	} else {
		remote, _ = net.ResolveUDPAddr("udp", address)
	}
	return mux.SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, transport, nil, remote)})
}

type m01DialResult struct {
	conn net.Conn
	err  error
}

func m01StartDial(mux *Mux, ctx context.Context) <-chan m01DialResult {
	result := make(chan m01DialResult, 1)
	go func() {
		conn, err := mux.DialContext(ctx)
		result <- m01DialResult{conn: conn, err: err}
	}()
	return result
}

func m01WaitDial(t *testing.T, result <-chan m01DialResult) m01DialResult {
	t.Helper()
	select {
	case r := <-result:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("DialContext did not return")
		return m01DialResult{}
	}
}

func m01WaitGateEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the gate dialer was never entered")
	}
}

func m01WaitClosed(t *testing.T, closed <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s was not closed after Mux.Close rejected the late dial", what)
	}
}

func m01CloseQuickly(t *testing.T, mux *Mux) {
	t.Helper()
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- mux.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Mux.Close() failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Mux.Close blocked on an in-flight dial")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("Mux.Close took %v while a dial was blocked; Close must not wait for dial IO", elapsed)
	}
}

func m01UnderlayCount(mux *Mux) int {
	mux.mu.Lock()
	defer mux.mu.Unlock()
	return len(mux.underlays)
}

func m01WaitGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baseline+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline+2 {
		t.Fatalf("goroutines after the rejected late dial = %d, baseline = %d", got, baseline)
	}
}

func TestMuxCloseRejectsLateGateTCPDial(t *testing.T) {
	baseline := runtime.NumGoroutine()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	closed := make(chan struct{})
	gate := newM01StreamGateDialer(func() (net.Conn, error) {
		raw, dialErr := net.Dial("tcp", listener.Addr().String())
		if dialErr != nil {
			return nil, dialErr
		}
		return &m01TrackedConn{Conn: raw, closed: closed}, nil
	})
	defer gate.allow()

	mux := m01NewClientMux(common.StreamTransport, gate, nil)
	result := m01StartDial(mux, context.Background())
	m01WaitGateEntered(t, gate.entered)

	m01CloseQuickly(t, mux)
	gate.allow()
	r := m01WaitDial(t, result)
	if r.err == nil {
		if r.conn != nil {
			_ = r.conn.Close()
		}
		t.Fatal("DialContext returned success after Mux.Close completed")
	}
	if r.conn != nil {
		_ = r.conn.Close()
		t.Fatal("DialContext returned a connection together with an error")
	}
	m01WaitClosed(t, closed, "the late TCP connection")
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux published %d underlays after Close", got)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("second Mux.Close() failed: %v", err)
	}

	select {
	case peer := <-accepted:
		_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		var b [1]byte
		if _, err := peer.Read(b[:]); err == nil {
			_ = peer.Close()
			t.Fatal("the peer still had a readable connection after Close")
		} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			_ = peer.Close()
			t.Fatal("the peer did not observe the late TCP connection closing")
		}
		_ = peer.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("the TCP peer was never accepted")
	}
	_ = listener.Close()
	m01WaitGoroutines(t, baseline)
}

func TestMuxCloseRejectsLateGateUDPDial(t *testing.T) {
	baseline := runtime.NumGoroutine()
	closed := make(chan struct{})
	gate := newM01PacketGateDialer(func() (net.PacketConn, error) {
		raw, listenErr := net.ListenPacket("udp", "127.0.0.1:0")
		if listenErr != nil {
			return nil, listenErr
		}
		return &m01TrackedPacketConn{PacketConn: raw, closed: closed}, nil
	})
	defer gate.allow()

	mux := m01NewClientMux(common.PacketTransport, nil, gate)
	result := m01StartDial(mux, context.Background())
	m01WaitGateEntered(t, gate.entered)

	m01CloseQuickly(t, mux)
	gate.allow()
	r := m01WaitDial(t, result)
	if r.err == nil {
		if r.conn != nil {
			_ = r.conn.Close()
		}
		t.Fatal("DialContext returned success after Mux.Close completed")
	}
	if r.conn != nil {
		_ = r.conn.Close()
		t.Fatal("DialContext returned a connection together with an error")
	}
	m01WaitClosed(t, closed, "the late UDP socket")
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux published %d underlays after Close", got)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("second Mux.Close() failed: %v", err)
	}
	m01WaitGoroutines(t, baseline)
}

func TestMuxCloseReentryWithGateDial(t *testing.T) {
	closed := make(chan struct{})
	gate := newM01StreamGateDialer(func() (net.Conn, error) {
		server, client := net.Pipe()
		_ = server.Close()
		return &m01TrackedConn{Conn: client, closed: closed}, nil
	})
	defer gate.allow()

	mux := m01NewClientMux(common.StreamTransport, gate, nil)
	result := m01StartDial(mux, context.Background())
	m01WaitGateEntered(t, gate.entered)

	const callers = 8
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- mux.Close()
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent Mux.Close calls did not return while a dial was blocked")
	}
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Mux.Close() failed: %v", err)
		}
	}

	gate.allow()
	r := m01WaitDial(t, result)
	if r.err == nil {
		if r.conn != nil {
			_ = r.conn.Close()
		}
		t.Fatal("DialContext returned success after concurrent Mux.Close calls completed")
	}
	m01WaitClosed(t, closed, "the late pipe connection")
	if err := mux.Close(); err != nil {
		t.Fatalf("Mux.Close() after reentry failed: %v", err)
	}
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux published %d underlays after Close", got)
	}
}

func TestMuxCloseGateDialFailure(t *testing.T) {
	injected := errors.New("m01 injected dial failure")
	gate := newM01StreamGateDialer(func() (net.Conn, error) {
		return nil, injected
	})
	defer gate.allow()

	mux := m01NewClientMux(common.StreamTransport, gate, nil)
	result := m01StartDial(mux, context.Background())
	m01WaitGateEntered(t, gate.entered)

	m01CloseQuickly(t, mux)
	gate.allow()
	r := m01WaitDial(t, result)
	if r.err == nil || !strings.Contains(r.err.Error(), injected.Error()) {
		t.Fatalf("DialContext error = %v, want the injected dial failure", r.err)
	}
	if r.conn != nil {
		_ = r.conn.Close()
		t.Fatal("failed dial returned a connection")
	}
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("failed dial published %d underlays", got)
	}
}

func TestMuxStartAfterCloseRefused(t *testing.T) {
	mux := newInsecureLegacyPacketMuxForTest(false).SetServerUsers(users).SetEndpoints([]UnderlayProperties{
		NewUnderlayProperties(1400, common.StreamTransport, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}, nil),
	})
	if err := mux.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	if err := mux.Start(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Start() after Close error = %v, want io.ErrClosedPipe", err)
	}
}

func TestMuxCanceledGateDialDoesNotPublish(t *testing.T) {
	gate := newM01StreamGateDialer(func() (net.Conn, error) {
		t.Fatal("a canceled gate dial must not reach the result")
		return nil, nil
	})
	defer gate.allow()

	mux := m01NewClientMux(common.StreamTransport, gate, nil)
	ctx, cancel := context.WithCancel(context.Background())
	result := m01StartDial(mux, ctx)
	m01WaitGateEntered(t, gate.entered)
	cancel()
	r := m01WaitDial(t, result)
	if r.err == nil {
		if r.conn != nil {
			_ = r.conn.Close()
		}
		t.Fatal("a canceled dial returned success")
	}
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("canceled dial published %d underlays", got)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("Mux.Close() failed: %v", err)
	}
}

func TestMuxCanceledGateDialDiscardsLateSuccess(t *testing.T) {
	closed := make(chan struct{})
	gate := newM01StreamGateDialer(func() (net.Conn, error) {
		// A dialer is allowed to win the race against the caller's cancel and
		// still return a connection. The Mux must not publish it for a caller
		// that already withdrew.
		server, client := net.Pipe()
		_ = server.Close()
		return &m01TrackedConn{Conn: client, closed: closed}, nil
	})
	gate.ignoreCtx = true
	defer gate.allow()

	mux := m01NewClientMux(common.StreamTransport, gate, nil)
	ctx, cancel := context.WithCancel(context.Background())
	result := m01StartDial(mux, ctx)
	m01WaitGateEntered(t, gate.entered)
	cancel()
	gate.allow()
	r := m01WaitDial(t, result)
	if r.err == nil {
		if r.conn != nil {
			_ = r.conn.Close()
		}
		t.Fatal("a dial whose caller canceled before publication returned success")
	}
	m01WaitClosed(t, closed, "the canceled dial's late connection")
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("canceled dial published %d underlays", got)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("Mux.Close() failed: %v", err)
	}
}

func m01EchoRoundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	for round := 0; round < 3; round++ {
		payload := testtool.TestHelperGenRot13Input(900 + round)
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write() failed: %v", err)
		}
		response := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, response); err != nil {
			t.Fatalf("ReadFull() failed: %v", err)
		}
		decoded, err := testtool.TestHelperRot13(response)
		if err != nil {
			t.Fatalf("TestHelperRot13() failed: %v", err)
		}
		if !bytes.Equal(payload, decoded) {
			t.Fatal("echo payload differs")
		}
	}
}

func m01StartEchoServer(t *testing.T, transport common.TransportProtocol) string {
	t.Helper()
	var properties UnderlayProperties
	var address string
	if transport == common.StreamTransport {
		port, err := common.UnusedTCPPort()
		if err != nil {
			t.Fatal(err)
		}
		properties = NewUnderlayProperties(1400, transport, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}, nil)
		address = fmt.Sprintf("127.0.0.1:%d", port)
	} else {
		port, err := common.UnusedUDPPort()
		if err != nil {
			t.Fatal(err)
		}
		properties = NewUnderlayProperties(1400, transport, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}, nil)
		address = fmt.Sprintf("127.0.0.1:%d", port)
	}
	serverMux := newInsecureLegacyPacketMuxForTest(false).SetServerUsers(users).SetEndpoints([]UnderlayProperties{properties})
	if err := serverMux.Start(); err != nil {
		t.Fatal(err)
	}
	testServer := testtool.NewTestHelperServer()
	go func() {
		_ = testServer.Serve(serverMux)
	}()
	t.Cleanup(func() {
		_ = testServer.Close()
		_ = serverMux.Close()
	})
	return address
}

func TestMuxGateDialerNormalBusinessTCP(t *testing.T) {
	address := m01StartEchoServer(t, common.StreamTransport)
	closed := make(chan struct{})
	gate := newM01StreamGateDialer(func() (net.Conn, error) {
		raw, err := net.Dial("tcp", address)
		if err != nil {
			return nil, err
		}
		return &m01TrackedConn{Conn: raw, closed: closed}, nil
	})
	gate.allow()

	mux := m01NewClientMuxAt(common.StreamTransport, gate, nil, address)
	result := m01StartDial(mux, context.Background())
	r := m01WaitDial(t, result)
	if r.err != nil {
		t.Fatalf("DialContext() failed: %v", r.err)
	}
	defer r.conn.Close()
	if got := m01UnderlayCount(mux); got != 1 {
		t.Fatalf("normal dial published %d underlays, want 1", got)
	}
	m01EchoRoundTrip(t, r.conn)
	if err := r.conn.Close(); err != nil {
		t.Fatalf("session Close() failed: %v", err)
	}
	m01CloseQuickly(t, mux)
	m01WaitClosed(t, closed, "the normal TCP underlay socket")
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux still holds %d underlays after Close", got)
	}
}

func TestMuxGateDialerNormalBusinessUDP(t *testing.T) {
	address := m01StartEchoServer(t, common.PacketTransport)
	closed := make(chan struct{})
	gate := newM01PacketGateDialer(func() (net.PacketConn, error) {
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return &m01TrackedPacketConn{PacketConn: raw, closed: closed}, nil
	})
	gate.allow()

	mux := m01NewClientMuxAt(common.PacketTransport, nil, gate, address)
	result := m01StartDial(mux, context.Background())
	r := m01WaitDial(t, result)
	if r.err != nil {
		t.Fatalf("DialContext() failed: %v", r.err)
	}
	defer r.conn.Close()
	if got := m01UnderlayCount(mux); got != 1 {
		t.Fatalf("normal dial published %d underlays, want 1", got)
	}
	m01EchoRoundTrip(t, r.conn)
	if err := r.conn.Close(); err != nil {
		t.Fatalf("session Close() failed: %v", err)
	}
	m01CloseQuickly(t, mux)
	m01WaitClosed(t, closed, "the normal UDP underlay socket")
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux still holds %d underlays after Close", got)
	}
}

// The server side already checked m.done before registering an accepted
// underlay, but its rejection branch called Underlay.Close without ever
// running the event loop that owns conn.Close. The transport therefore stayed
// open. These two tests park an accept before that registration lock and let
// Close finish first.

type m01BlockingRemoteAddrConn struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *m01BlockingRemoteAddrConn) RemoteAddr() net.Addr {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.RemoteAddr()
}

type m01GateStreamListenerFactory struct {
	listener net.Listener
	entered  chan struct{}
	release  chan struct{}
}

func (f *m01GateStreamListenerFactory) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return &m01GateAcceptListener{Listener: f.listener, entered: f.entered, release: f.release}, nil
}

type m01GateAcceptListener struct {
	net.Listener
	entered chan struct{}
	release chan struct{}
}

func (l *m01GateAcceptListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &m01BlockingRemoteAddrConn{Conn: conn, entered: l.entered, release: l.release}, nil
}

func TestMuxServerTCPAcceptAfterCloseClosesTransport(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	mux := newInsecureLegacyPacketMuxForTest(false).SetServerUsers(users)
	mux.SetStreamListenerFactory(&m01GateStreamListenerFactory{listener: listener, entered: entered, release: release})
	properties := NewUnderlayProperties(1400, common.StreamTransport, listener.Addr(), nil)
	var wg sync.WaitGroup
	acceptErr := newMuxAcceptErr()
	loopDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer close(loopDone)
		mux.acceptUnderlayLoop(mux.ctx, properties, &wg, acceptErr)
	}()
	wg.Wait()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	m01WaitGateEntered(t, entered)
	if err := mux.Close(); err != nil {
		t.Fatalf("Mux.Close() failed: %v", err)
	}
	close(release)
	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server accept loop did not return")
	}
	if err := acceptErr.get(); err != nil {
		t.Fatalf("accept loop reported an unexpected error: %v", err)
	}
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux published %d server underlays after Close", got)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if _, err := client.Read(b[:]); err == nil {
		t.Fatal("accepted TCP peer is still readable after the server rejection")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("the rejected server TCP connection was not closed")
	}
}

type m01GatePacketListenerFactory struct {
	conn    net.PacketConn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (f *m01GatePacketListenerFactory) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	f.once.Do(func() { close(f.entered) })
	<-f.release
	return f.conn, nil
}

func TestMuxServerUDPAcceptAfterCloseClosesTransport(t *testing.T) {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	conn := &m01TrackedPacketConn{PacketConn: raw, closed: closed}
	entered := make(chan struct{})
	release := make(chan struct{})
	mux := newInsecureLegacyPacketMuxForTest(false).SetServerUsers(users)
	mux.SetPacketListenerFactory(&m01GatePacketListenerFactory{conn: conn, entered: entered, release: release})
	properties := NewUnderlayProperties(1400, common.PacketTransport, raw.LocalAddr(), nil)
	var wg sync.WaitGroup
	acceptErr := newMuxAcceptErr()
	loopDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer close(loopDone)
		mux.acceptUnderlayLoop(mux.ctx, properties, &wg, acceptErr)
	}()
	m01WaitGateEntered(t, entered)
	if err := mux.Close(); err != nil {
		t.Fatalf("Mux.Close() failed: %v", err)
	}
	close(release)
	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server accept loop did not return")
	}
	if err := acceptErr.get(); err != nil {
		t.Fatalf("accept loop reported an unexpected error: %v", err)
	}
	if got := m01UnderlayCount(mux); got != 0 {
		t.Fatalf("mux published %d server underlays after Close", got)
	}
	m01WaitClosed(t, closed, "the rejected server UDP socket")
}
