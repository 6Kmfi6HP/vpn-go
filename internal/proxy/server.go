package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"

	"github.com/startvpn/vpn-go/internal/crypto"
	"github.com/startvpn/vpn-go/internal/protocol"
	"github.com/startvpn/vpn-go/internal/token"
)

// Server represents a VPN proxy server
type Server struct {
	listenAddr     string
	sKey           []byte
	tokenValidator *token.Validator
	multiplexer    *protocol.Multiplexer
	mu             sync.Mutex
}

// ClientSession represents an active client session
type ClientSession struct {
	Conn        net.Conn
	FrameReader *protocol.FrameReader
	FrameWriter *protocol.FrameWriter
	Cipher      crypto.Cipher
	Multiplexer *protocol.Multiplexer
	Done        chan struct{}
}

// NewServer creates a new VPN proxy server
func NewServer(listenAddr string, sKey []byte, tokenValidator *token.Validator) *Server {
	return &Server{
		listenAddr:     listenAddr,
		sKey:           sKey,
		tokenValidator: tokenValidator,
		multiplexer:    &protocol.Multiplexer{},
	}
}

// Start starts the server and listens for connections
func (s *Server) Start(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.listenAddr, err)
	}
	defer listener.Close()

	log.Printf("Server listening on %s", s.listenAddr)

	// Accept connections in a loop
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Failed to accept connection: %v", err)
			continue
		}

		// Handle connection in a goroutine
		go s.handleConnection(conn)
	}
}

// handleConnection handles a single client connection
func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	// Handle handshake
	sess, err := s.handleHandshake(conn)
	if err != nil {
		log.Printf("Handshake failed: %v", err)
		return
	}
	defer close(sess.Done)

	// Message loop
	for {
		select {
		case <-sess.Done:
			return
		default:
		}

		// Read frame
		plaintext, err := sess.FrameReader.ReadFrame()
		if err != nil {
			if err != io.EOF {
				log.Printf("Failed to read frame: %v", err)
			}
			return
		}

		// Parse message
		if len(plaintext) < 3 {
			log.Printf("Message too short: %d bytes", len(plaintext))
			continue
		}

		socketID := binary.BigEndian.Uint16(plaintext[:2])
		msgType := plaintext[2]
		payload := plaintext[3:]

		msg := &protocol.Message{
			SocketID: socketID,
			Type:     msgType,
			Payload:  payload,
		}

		// Route message
		s.handleMessage(sess, msg)
	}
}

// handleHandshake handles the initial handshake with the client
func (s *Server) handleHandshake(conn net.Conn) (*ClientSession, error) {
	// Read handshake packet
	// Format: [Version(1B)][TokenLen(2B BE)][EncryptedToken(var)][CryptoType(1B)][KeyLen(2B BE)][RSAEncryptedKey(var)]

	// Read version
	versionBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, versionBuf); err != nil {
		return nil, fmt.Errorf("failed to read version: %w", err)
	}

	// Read token length
	tokenLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, tokenLenBuf); err != nil {
		return nil, fmt.Errorf("failed to read token length: %w", err)
	}
	tokenLen := binary.BigEndian.Uint16(tokenLenBuf)

	// Read encrypted token
	encryptedToken := make([]byte, tokenLen)
	if _, err := io.ReadFull(conn, encryptedToken); err != nil {
		return nil, fmt.Errorf("failed to read encrypted token: %w", err)
	}

	// Validate token and get RSA private key
	rsaPrivateKey, err := s.tokenValidator.ValidateToken(encryptedToken)
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	log.Printf("Token validated successfully")

	// Read crypto type
	cryptoTypeBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, cryptoTypeBuf); err != nil {
		return nil, fmt.Errorf("failed to read crypto type: %w", err)
	}
	cryptoType := cryptoTypeBuf[0]

	// Read session key length
	keyLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, keyLenBuf); err != nil {
		return nil, fmt.Errorf("failed to read key length: %w", err)
	}
	keyLen := binary.BigEndian.Uint16(keyLenBuf)

	// Read RSA-encrypted session key
	encryptedKey := make([]byte, keyLen)
	if _, err := io.ReadFull(conn, encryptedKey); err != nil {
		return nil, fmt.Errorf("failed to read encrypted key: %w", err)
	}

	// Decrypt session key using RSA private key from token
	sessionKey, err := crypto.DecryptSessionKey(encryptedKey, rsaPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt session key: %w", err)
	}

	log.Printf("Session key decrypted successfully: %d bytes", len(sessionKey))

	sessionCipher, err := crypto.NewCipher(cryptoType, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create session cipher: %w", err)
	}

	// Create frame reader/writer
	frameReader := protocol.NewFrameReader(conn, sessionCipher)
	frameWriter := protocol.NewFrameWriter(conn, sessionCipher)

	sess := &ClientSession{
		Conn:        conn,
		FrameReader: frameReader,
		FrameWriter: frameWriter,
		Cipher:      sessionCipher,
		Multiplexer: s.multiplexer,
		Done:        make(chan struct{}),
	}

	log.Printf("Handshake completed successfully")
	return sess, nil
}

// handleMessage handles a protocol message
func (s *Server) handleMessage(sess *ClientSession, msg *protocol.Message) {
	switch msg.Type {
	case protocol.MsgTypeNew:
		s.handleNewMessage(sess, msg)
	case protocol.MsgTypeKeep:
		s.handleKeepMessage(sess, msg)
	case protocol.MsgTypeClose:
		s.handleCloseMessage(sess, msg)
	default:
		log.Printf("Unknown message type: %d", msg.Type)
	}
}

// handleNewMessage handles a NEW_TYPE message (new connection)
func (s *Server) handleNewMessage(sess *ClientSession, msg *protocol.Message) {
	// Decode NEW_TYPE message
	newReq, err := protocol.DecodeNewRequest(msg.Payload)
	if err != nil {
		log.Printf("Failed to decode NEW_TYPE message: %v", err)
		return
	}

	log.Printf("NEW connection: %s:%d (type=%d)", newReq.Address, newReq.Port, newReq.ConnType)

	// Create session
	session, err := sess.Multiplexer.CreateSession(msg.SocketID, newReq)
	if err != nil {
		log.Printf("Failed to create session: %v", err)
		return
	}

	// Forward initial data if present
	if len(newReq.Data) > 0 {
		if _, err := session.Conn.Write(newReq.Data); err != nil {
			log.Printf("Failed to write initial data: %v", err)
			sess.Multiplexer.CloseSession(msg.SocketID)
			return
		}
	}

	// Start forwarding data from target to client
	go s.forwardFromTarget(sess, session, msg.SocketID)
}

// handleKeepMessage handles a KEEP_TYPE message (data transfer)
func (s *Server) handleKeepMessage(sess *ClientSession, msg *protocol.Message) {
	// Get session
	session, ok := sess.Multiplexer.GetSession(msg.SocketID)
	if !ok {
		log.Printf("Session not found: %d", msg.SocketID)
		return
	}

	// Forward data to target
	keepReq := protocol.DecodeKeepRequest(msg.Payload)
	if len(keepReq.Data) > 0 {
		if _, err := session.Conn.Write(keepReq.Data); err != nil {
			log.Printf("Failed to write data to target: %v", err)
			sess.Multiplexer.CloseSession(msg.SocketID)
			return
		}
	}
}

// handleCloseMessage handles a CLOSE_TYPE message (close connection)
func (s *Server) handleCloseMessage(sess *ClientSession, msg *protocol.Message) {
	closeReq, err := protocol.DecodeCloseRequest(msg.Payload)
	if err != nil {
		log.Printf("Failed to decode CLOSE_TYPE message: %v", err)
		return
	}

	log.Printf("CLOSE connection: %d (flag=%d)", msg.SocketID, closeReq.Flag)
	sess.Multiplexer.CloseSession(msg.SocketID)
}

// forwardFromTarget forwards data from target server back to client
func (s *Server) forwardFromTarget(sess *ClientSession, session *protocol.Session, socketID uint16) {
	defer sess.Multiplexer.CloseSession(socketID)

	buf := make([]byte, 4096)
	for {
		select {
		case <-sess.Done:
			return
		default:
		}

		n, err := session.Conn.Read(buf)
		if err != nil {
			if err != io.EOF {
				log.Printf("Failed to read from target: %v", err)
			}
			return
		}

		if n > 0 {
			// Create KEEP_TYPE message
			keepReq := &protocol.KeepRequest{Data: buf[:n]}
			payload := protocol.EncodeKeepRequest(keepReq)

			// Create message with SocketID and Type
			msgBuf := make([]byte, 3+len(payload))
			binary.BigEndian.PutUint16(msgBuf[:2], socketID)
			msgBuf[2] = protocol.MsgTypeKeep
			copy(msgBuf[3:], payload)

			// Send frame
			if err := sess.FrameWriter.WriteFrame(msgBuf); err != nil {
				log.Printf("Failed to write frame: %v", err)
				return
			}
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
