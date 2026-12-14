package protocol

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/common"
)

// closeIdleTestUnderlay is a minimal Underlay whose session count and scheduler
// are directly controllable, so the reclaim decision can be tested without a
// real transport.
type closeIdleTestUnderlay struct {
	done     chan struct{}
	sched    *ScheduleController
	sessions int
	// live is what liveSessionCount reports; it is the number of sessions
	// that have not finalized their close.
	live   int
	closed bool
	mu     sync.Mutex
}

func newCloseIdleTestUnderlay() *closeIdleTestUnderlay {
	return &closeIdleTestUnderlay{done: make(chan struct{}), sched: &ScheduleController{}}
}

func (u *closeIdleTestUnderlay) Accept() (net.Conn, error) { return nil, io.EOF }
func (u *closeIdleTestUnderlay) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.closed {
		u.closed = true
		close(u.done)
	}
	return nil
}
func (u *closeIdleTestUnderlay) isClosed() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.closed
}
func (u *closeIdleTestUnderlay) Addr() net.Addr { return common.NilNetAddr() }
func (u *closeIdleTestUnderlay) MTU() int       { return 1280 }
func (u *closeIdleTestUnderlay) TransportProtocol() common.TransportProtocol {
	return common.StreamTransport
}
func (u *closeIdleTestUnderlay) LocalAddr() net.Addr  { return common.NilNetAddr() }
func (u *closeIdleTestUnderlay) RemoteAddr() net.Addr { return common.NilNetAddr() }
func (u *closeIdleTestUnderlay) AddSession(*Session, net.Addr) error {
	return nil
}
func (u *closeIdleTestUnderlay) RemoveSession(*Session) error { return nil }
func (u *closeIdleTestUnderlay) SessionCount() int            { return u.sessions }
func (u *closeIdleTestUnderlay) liveSessionCount() int        { return u.live }
func (u *closeIdleTestUnderlay) SessionInfos() []*appctlpb.SessionInfo {
	return nil
}
func (u *closeIdleTestUnderlay) InBytes() int64                     { return 0 }
func (u *closeIdleTestUnderlay) OutBytes() int64                    { return 0 }
func (u *closeIdleTestUnderlay) RunEventLoop(context.Context) error { return nil }
func (u *closeIdleTestUnderlay) Scheduler() *ScheduleController     { return u.sched }
func (u *closeIdleTestUnderlay) Done() chan struct{}                { return u.done }

// TestMuxCloseIdleUnderlaysClosesOnlyIdleOnes pins the four states the task
// names: idle (closed), active (kept), pending/in-flight scheduling (kept), and
// the close race (a sealed underlay refuses a later schedule, so the dial
// creates its own underlay instead of attaching to a closed one).
func TestMuxCloseIdleUnderlaysClosesOnlyIdleOnes(t *testing.T) {
	idle := newCloseIdleTestUnderlay()
	active := newCloseIdleTestUnderlay()
	active.sessions = 1
	active.live = 1
	pending := newCloseIdleTestUnderlay()
	if !pending.sched.IncPending() {
		t.Fatal("the pending underlay refused to schedule a session")
	}
	mux := &Mux{isClient: true, underlays: []Underlay{idle, active, pending}, done: make(chan struct{})}

	if got := mux.CloseIdleUnderlays(); got != 1 {
		t.Fatalf("first pass closed %d underlays, want 1", got)
	}
	if !idle.isClosed() {
		t.Fatal("the idle underlay was not closed")
	}
	if active.isClosed() {
		t.Fatal("the underlay carrying a session was closed")
	}
	if pending.isClosed() {
		t.Fatal("the underlay with a session being scheduled was closed")
	}
	if got := mux.CloseIdleUnderlays(); got != 0 {
		t.Fatalf("second pass closed %d underlays, want 0", got)
	}

	// The seal is the close race: a dial that lost the race is refused and
	// creates a new underlay, so no session is ever attached to a closed one.
	if idle.sched.IncPending() {
		t.Fatal("a sealed (closed) underlay accepted a new session")
	}
	if !idle.sched.IsDisabled() {
		t.Fatal("a sealed underlay must report itself as not schedulable")
	}

	// Once the in-flight session is attached (pending released), the same
	// underlay becomes reclaimable - and the active one still is not.
	pending.sched.DecPending()
	if got := mux.CloseIdleUnderlays(); got != 1 {
		t.Fatalf("third pass closed %d underlays, want 1 (the released one)", got)
	}
	if pending.isClosed() == false {
		// pending was released with 0 sessions, so it is idle and must close.
		t.Fatal("the released underlay was not closed")
	}
	if active.isClosed() {
		t.Fatal("the underlay carrying a session was closed")
	}
}

func TestMuxCloseIdleUnderlaysAfterClose(t *testing.T) {
	mux := &Mux{isClient: true, underlays: []Underlay{newCloseIdleTestUnderlay()}, done: make(chan struct{})}
	close(mux.done)
	if got := mux.CloseIdleUnderlays(); got != 0 {
		t.Fatalf("a closed mux closed %d underlays, want 0", got)
	}
}

// A session that finalized its close is still in sessionMap until the
// underlay's cleanSessions pass observes closedChan, and that pass runs between
// blocking reads. SessionCount() therefore overstates what is alive, sometimes
// for up to readOneSegmentTimeout. The reclaim must use the finalized state,
// not the map size.
func TestMuxCloseIdleUnderlaysTreatsFinalizedSessionsAsGone(t *testing.T) {
	finalized := newCloseIdleTestUnderlay()
	finalized.sessions = 1 // still in the map
	finalized.live = 0     // but already terminated
	active := newCloseIdleTestUnderlay()
	active.sessions = 1
	active.live = 1
	mux := &Mux{isClient: true, underlays: []Underlay{finalized, active}, done: make(chan struct{})}

	if got := mux.CloseIdleUnderlays(); got != 1 {
		t.Fatalf("closed %d underlays, want 1", got)
	}
	if !finalized.isClosed() {
		t.Fatal("an underlay whose only session already terminated was not closed")
	}
	if active.isClosed() {
		t.Fatal("an underlay with a live session was closed")
	}
}

func TestMuxCloseIdleUnderlaysServerIsInert(t *testing.T) {
	u := newCloseIdleTestUnderlay()
	mux := &Mux{isClient: false, underlays: []Underlay{u}, done: make(chan struct{})}
	if got := mux.CloseIdleUnderlays(); got != 0 {
		t.Fatalf("a server mux closed %d underlays, want 0", got)
	}
	if u.isClosed() {
		t.Fatal("a server underlay must never be closed by the client entry point")
	}
}
