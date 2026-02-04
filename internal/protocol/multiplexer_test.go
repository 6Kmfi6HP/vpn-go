package protocol

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// testListener creates a TCP listener for testing.
func testListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to create test listener: %v", err)
	}
	return ln
}

func TestSessionCreate(t *testing.T) {
	ln := testListener(t)
	defer ln.Close()

	// Accept connections in background
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	mux := NewMultiplexer()

	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  addr.IP.String(),
		Port:     uint16(addr.Port),
	}

	session, err := mux.CreateSession(1, req)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if session == nil {
		t.Fatal("Expected non-nil session")
	}
	if session.ID != 1 {
		t.Errorf("Expected ID=1, got %d", session.ID)
	}
	if session.ConnType != ConnTypeTCP {
		t.Errorf("Expected ConnType=TCP, got %d", session.ConnType)
	}
	if session.Port != uint16(addr.Port) {
		t.Errorf("Expected Port=%d, got %d", addr.Port, session.Port)
	}
	if session.Conn == nil {
		t.Error("Expected non-nil Conn")
	}
	if session.Done == nil {
		t.Error("Expected non-nil Done channel")
	}

	// Cleanup
	mux.CloseAll()
}

func TestSessionGet(t *testing.T) {
	ln := testListener(t)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	mux := NewMultiplexer()
	defer mux.CloseAll()

	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  addr.IP.String(),
		Port:     uint16(addr.Port),
	}

	created, err := mux.CreateSession(42, req)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	// Get existing session
	session, ok := mux.GetSession(42)
	if !ok {
		t.Fatal("Expected to find session")
	}
	if session != created {
		t.Error("Retrieved session doesn't match created session")
	}
}

func TestSessionGetNotFound(t *testing.T) {
	mux := NewMultiplexer()

	session, ok := mux.GetSession(999)
	if ok {
		t.Error("Expected ok=false for non-existent session")
	}
	if session != nil {
		t.Error("Expected nil session for non-existent ID")
	}
}

func TestSessionDuplicate(t *testing.T) {
	ln := testListener(t)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	mux := NewMultiplexer()
	defer mux.CloseAll()

	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  addr.IP.String(),
		Port:     uint16(addr.Port),
	}

	// Create first session
	_, err := mux.CreateSession(1, req)
	if err != nil {
		t.Fatalf("First CreateSession failed: %v", err)
	}

	// Try to create duplicate
	_, err = mux.CreateSession(1, req)
	if err == nil {
		t.Fatal("Expected error for duplicate session ID")
	}
	if !errors.Is(err, ErrSessionExists) {
		t.Errorf("Expected ErrSessionExists, got: %v", err)
	}
}

func TestSessionClose(t *testing.T) {
	ln := testListener(t)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Keep connection open until test closes it
			time.Sleep(time.Second)
			conn.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	mux := NewMultiplexer()

	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  addr.IP.String(),
		Port:     uint16(addr.Port),
	}

	session, err := mux.CreateSession(1, req)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	// Keep reference to Done channel to verify it gets closed
	done := session.Done

	// Close session
	mux.CloseSession(1)

	// Verify session is removed
	_, ok := mux.GetSession(1)
	if ok {
		t.Error("Session should be removed after CloseSession")
	}

	// Verify Done channel is closed
	select {
	case <-done:
		// Good, channel is closed
	default:
		t.Error("Done channel should be closed after CloseSession")
	}

	// CloseSession on non-existent session should be a no-op
	mux.CloseSession(999) // Should not panic
}

func TestSessionCloseAll(t *testing.T) {
	ln := testListener(t)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			time.Sleep(time.Second)
			conn.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	mux := NewMultiplexer()

	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  addr.IP.String(),
		Port:     uint16(addr.Port),
	}

	// Create multiple sessions
	var doneChans []chan struct{}
	for i := uint16(1); i <= 5; i++ {
		session, err := mux.CreateSession(i, req)
		if err != nil {
			t.Fatalf("CreateSession(%d) failed: %v", i, err)
		}
		doneChans = append(doneChans, session.Done)
	}

	// Close all sessions
	mux.CloseAll()

	// Verify all sessions are removed
	for i := uint16(1); i <= 5; i++ {
		_, ok := mux.GetSession(i)
		if ok {
			t.Errorf("Session %d should be removed after CloseAll", i)
		}
	}

	// Verify all Done channels are closed
	for i, done := range doneChans {
		select {
		case <-done:
			// Good
		default:
			t.Errorf("Done channel %d should be closed after CloseAll", i+1)
		}
	}
}

func TestSessionConcurrency(t *testing.T) {
	ln := testListener(t)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				time.Sleep(100 * time.Millisecond)
				c.Close()
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	mux := NewMultiplexer()
	defer mux.CloseAll()

	var wg sync.WaitGroup
	numGoroutines := 50
	sessionsPerGoroutine := 10

	// Concurrent creates
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(goroutineID int) {
			defer wg.Done()
			for i := 0; i < sessionsPerGoroutine; i++ {
				id := uint16(goroutineID*sessionsPerGoroutine + i)
				req := &NewRequest{
					ConnType: ConnTypeTCP,
					AddrType: AddrTypeIPv4,
					Address:  addr.IP.String(),
					Port:     uint16(addr.Port),
				}
				_, _ = mux.CreateSession(id, req)
			}
		}(g)
	}
	wg.Wait()

	// Concurrent gets
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(goroutineID int) {
			defer wg.Done()
			for i := 0; i < sessionsPerGoroutine; i++ {
				id := uint16(goroutineID*sessionsPerGoroutine + i)
				mux.GetSession(id)
			}
		}(g)
	}
	wg.Wait()

	// Concurrent closes
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(goroutineID int) {
			defer wg.Done()
			for i := 0; i < sessionsPerGoroutine; i++ {
				id := uint16(goroutineID*sessionsPerGoroutine + i)
				mux.CloseSession(id)
			}
		}(g)
	}
	wg.Wait()

	// All sessions should be closed
	for g := 0; g < numGoroutines; g++ {
		for i := 0; i < sessionsPerGoroutine; i++ {
			id := uint16(g*sessionsPerGoroutine + i)
			if _, ok := mux.GetSession(id); ok {
				t.Errorf("Session %d should be closed", id)
			}
		}
	}
}

func TestSessionConnectionFailure(t *testing.T) {
	mux := NewMultiplexer()
	defer mux.CloseAll()

	// Try to connect to an address that will definitely fail
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  "192.0.2.1", // TEST-NET-1, reserved and unreachable
		Port:     65535,
	}

	// Set a short timeout for the test
	_, err := mux.CreateSession(1, req)
	if err == nil {
		t.Fatal("Expected error for connection failure")
	}
	if !errors.Is(err, ErrConnectionFailed) {
		t.Errorf("Expected ErrConnectionFailed, got: %v", err)
	}

	// Session should not be stored
	_, ok := mux.GetSession(1)
	if ok {
		t.Error("Session should not exist after connection failure")
	}
}

func TestSessionInvalidConnType(t *testing.T) {
	mux := NewMultiplexer()
	defer mux.CloseAll()

	req := &NewRequest{
		ConnType: 99, // Invalid type
		AddrType: AddrTypeIPv4,
		Address:  "127.0.0.1",
		Port:     8080,
	}

	_, err := mux.CreateSession(1, req)
	if err == nil {
		t.Fatal("Expected error for invalid connection type")
	}
	if !errors.Is(err, ErrConnectionFailed) {
		t.Errorf("Expected ErrConnectionFailed, got: %v", err)
	}
}
