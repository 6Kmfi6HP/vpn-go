package protocol

import (
	"errors"
	"fmt"
	"net"
	"sync"
)

// Multiplexer errors
var (
	// ErrSessionExists indicates a session with the given ID already exists.
	ErrSessionExists = errors.New("session already exists")
	// ErrConnectionFailed indicates a connection to the target failed.
	ErrConnectionFailed = errors.New("connection failed")
)

// Session represents a multiplexed connection session.
type Session struct {
	ID       uint16
	ConnType byte   // TCP=1, UDP=2
	Target   string // Target address (IP or hostname)
	Port     uint16
	Conn     net.Conn // Connection to target server
	Done     chan struct{}
}

// Multiplexer manages multiple concurrent sessions with SocketID mapping.
type Multiplexer struct {
	sessions sync.Map   // map[uint16]*Session
	mu       sync.Mutex // Protects session creation to prevent duplicates
}

// NewMultiplexer creates a new Multiplexer instance.
func NewMultiplexer() *Multiplexer {
	return &Multiplexer{}
}

// CreateSession creates a new session based on the NewRequest and stores it.
// Returns an error if a session with the same ID already exists or if
// the connection to the target fails.
func (m *Multiplexer) CreateSession(id uint16, req *NewRequest) (*Session, error) {
	// Use mutex to prevent race condition in check-then-set
	m.mu.Lock()
	defer m.mu.Unlock()

	// Check if session already exists
	if _, exists := m.sessions.Load(id); exists {
		return nil, fmt.Errorf("%w: id=%d", ErrSessionExists, id)
	}

	// Determine network type
	var network string
	switch req.ConnType {
	case ConnTypeTCP:
		network = "tcp"
	case ConnTypeUDP:
		network = "udp"
	default:
		return nil, fmt.Errorf("%w: invalid connection type %d", ErrConnectionFailed, req.ConnType)
	}

	// Build target address
	target := fmt.Sprintf("%s:%d", req.Address, req.Port)

	// Establish connection
	conn, err := net.Dial(network, target)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrConnectionFailed, target, err)
	}

	// Create session
	session := &Session{
		ID:       id,
		ConnType: req.ConnType,
		Target:   req.Address,
		Port:     req.Port,
		Conn:     conn,
		Done:     make(chan struct{}),
	}

	// Store session
	m.sessions.Store(id, session)

	return session, nil
}

// GetSession retrieves a session by its ID.
// Returns the session and true if found, nil and false otherwise.
func (m *Multiplexer) GetSession(id uint16) (*Session, bool) {
	value, ok := m.sessions.Load(id)
	if !ok {
		return nil, false
	}
	return value.(*Session), true
}

// CloseSession closes and removes a session by its ID.
// If the session doesn't exist, this is a no-op.
func (m *Multiplexer) CloseSession(id uint16) {
	value, ok := m.sessions.LoadAndDelete(id)
	if !ok {
		return
	}

	session := value.(*Session)

	// Close the connection
	if session.Conn != nil {
		session.Conn.Close()
	}

	// Close the Done channel to signal termination
	select {
	case <-session.Done:
		// Already closed
	default:
		close(session.Done)
	}
}

// CloseAll closes all sessions and clears the session map.
func (m *Multiplexer) CloseAll() {
	m.sessions.Range(func(key, value interface{}) bool {
		id := key.(uint16)
		m.CloseSession(id)
		return true
	})
}
