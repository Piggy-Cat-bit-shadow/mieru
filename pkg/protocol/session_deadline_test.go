// Copyright (C) 2026  mieru authors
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
	"errors"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/stderror"
)

// net.Conn requires SetReadDeadline to affect a currently-blocked Read. The API
// layer depends on that: a caller's context cancellation moves the session
// deadline to "now" to abort a handshake response read.
func TestSetReadDeadlineWakesABlockedRead(t *testing.T) {
	session := NewSession(1, true, 1400, nil, nil)
	readDone := make(chan error, 1)
	go func() {
		_, err := session.Read(make([]byte, 1))
		readDone <- err
	}()
	// Give the reader time to enter the wait.
	time.Sleep(50 * time.Millisecond)
	session.SetReadDeadline(time.Now())
	select {
	case err := <-readDone:
		if !errors.Is(err, stderror.ErrTimeout) {
			t.Fatalf("Read() error = %v, want ErrTimeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a blocked Read was not woken by SetReadDeadline")
	}
	_ = session.Close()
}

// Moving the deadline to a later instant must replace the timer, not wait for
// the one armed at entry.
func TestMovingTheReadDeadlineReArmsTheTimer(t *testing.T) {
	session := NewSession(2, true, 1400, nil, nil)
	session.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	readDone := make(chan error, 1)
	go func() {
		_, err := session.Read(make([]byte, 1))
		readDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	session.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	select {
	case err := <-readDone:
		if !errors.Is(err, stderror.ErrTimeout) {
			t.Fatalf("Read() error = %v, want ErrTimeout", err)
		}
		elapsed := time.Since(start)
		if elapsed < 200*time.Millisecond {
			t.Fatalf("Read() returned after %s; the extension was ignored", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read() did not return")
	}
	_ = session.Close()
}
