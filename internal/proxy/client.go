package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"

	"github.com/startvpn/vpn-go/internal/crypto"
	"github.com/startvpn/vpn-go/internal/protocol"
)

// Client represents a VPN proxy client
type Client struct {
	serverAddr string
	localAddr  string
	token      []byte
	cryptoType byte
	sessionKey []byte
	publicKey  *rsa.PublicKey
	mu         sync.Mutex
}

// NewClient creates a new VPN proxy client
func NewClient(serverAddr, localAddr string, token []byte, cryptoType byte, publicKey *rsa.PublicKey) (*Client, error) {
	// Generate random 32-byte session key
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		return nil, fmt.Errorf("failed to generate session key: %w", err)
	}

	return &Client{
		serverAddr: serverAddr,
		localAddr:  localAddr,
		token:      token,
		cryptoType: cryptoType,
		sessionKey: sessionKey,
		publicKey:  publicKey,
	}, nil
}

// Start starts the client and listens for SOCKS5 connections
func (c *Client) Start(ctx context.Context) error {
	listener, err := net.Listen("tcp", c.localAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", c.localAddr, err)
	}
	defer listener.Close()

	log.Printf("Client listening on %s", c.localAddr)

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

		// Handle SOCKS5 connection in a goroutine
		go c.handleSOCKS5(conn)
	}
}

// handleSOCKS5 handles a SOCKS5 connection
func (c *Client) handleSOCKS5(localConn net.Conn) {
	defer localConn.Close()

	// Read SOCKS5 greeting
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(localConn, greeting); err != nil {
		log.Printf("Failed to read SOCKS5 greeting: %v", err)
		return
	}

	if greeting[0] != 5 {
		log.Printf("Invalid SOCKS version: %d", greeting[0])
		return
	}

	nmethods := greeting[1]
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(localConn, methods); err != nil {
		log.Printf("Failed to read SOCKS5 methods: %v", err)
		return
	}

	// Send no authentication required
	if _, err := localConn.Write([]byte{5, 0}); err != nil {
		log.Printf("Failed to send SOCKS5 response: %v", err)
		return
	}

	// Read SOCKS5 request
	request := make([]byte, 4)
	if _, err := io.ReadFull(localConn, request); err != nil {
		log.Printf("Failed to read SOCKS5 request: %v", err)
		return
	}

	if request[0] != 5 {
		log.Printf("Invalid SOCKS version in request: %d", request[0])
		return
	}

	cmd := request[1]
	atyp := request[3]

	var address string
	var port uint16

	var addrType byte

	switch atyp {
	case 1: // IPv4
		ipv4 := make([]byte, 4)
		if _, err := io.ReadFull(localConn, ipv4); err != nil {
			log.Printf("Failed to read IPv4 address: %v", err)
			return
		}
		address = net.IPv4(ipv4[0], ipv4[1], ipv4[2], ipv4[3]).String()
		addrType = protocol.AddrTypeIPv4

		portBuf := make([]byte, 2)
		if _, err := io.ReadFull(localConn, portBuf); err != nil {
			log.Printf("Failed to read port: %v", err)
			return
		}
		port = binary.BigEndian.Uint16(portBuf)

	case 3: // Domain name
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(localConn, lenBuf); err != nil {
			log.Printf("Failed to read domain length: %v", err)
			return
		}
		len := lenBuf[0]

		domainBuf := make([]byte, len)
		if _, err := io.ReadFull(localConn, domainBuf); err != nil {
			log.Printf("Failed to read domain: %v", err)
			return
		}
		address = string(domainBuf)
		addrType = protocol.AddrTypeDomain

		portBuf := make([]byte, 2)
		if _, err := io.ReadFull(localConn, portBuf); err != nil {
			log.Printf("Failed to read port: %v", err)
			return
		}
		port = binary.BigEndian.Uint16(portBuf)

	case 4: // IPv6
		ipv6 := make([]byte, 16)
		if _, err := io.ReadFull(localConn, ipv6); err != nil {
			log.Printf("Failed to read IPv6 address: %v", err)
			return
		}
		address = net.IP(ipv6).String()
		addrType = protocol.AddrTypeIPv6

		portBuf := make([]byte, 2)
		if _, err := io.ReadFull(localConn, portBuf); err != nil {
			log.Printf("Failed to read port: %v", err)
			return
		}
		port = binary.BigEndian.Uint16(portBuf)

	default:
		log.Printf("Unsupported address type: %d", atyp)
		return
	}

	log.Printf("SOCKS5 request: cmd=%d, address=%s, port=%d", cmd, address, port)

	if cmd != 1 { // Only support CONNECT
		log.Printf("Unsupported SOCKS5 command: %d", cmd)
		return
	}

	// Send success response
	response := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := localConn.Write(response); err != nil {
		log.Printf("Failed to send SOCKS5 success response: %v", err)
		return
	}

	// Connect to VPN server
	serverConn, err := net.Dial("tcp", c.serverAddr)
	if err != nil {
		log.Printf("Failed to connect to VPN server: %v", err)
		return
	}
	defer serverConn.Close()

	// Send handshake
	if err := c.sendHandshake(serverConn); err != nil {
		log.Printf("Failed to send handshake: %v", err)
		return
	}

	// Create cipher for session
	sessionCipher, err := crypto.NewCipher(c.cryptoType, c.sessionKey)
	if err != nil {
		log.Printf("Failed to create session cipher: %v", err)
		return
	}

	// Create frame reader/writer
	frameReader := protocol.NewFrameReader(serverConn, sessionCipher)
	frameWriter := protocol.NewFrameWriter(serverConn, sessionCipher)

	// Create NEW_TYPE message
	newReq := &protocol.NewRequest{
		ConnType: protocol.ConnTypeTCP,
		AddrType: addrType,
		Address:  address,
		Port:     port,
		Data:     []byte{},
	}

	payload, err := protocol.EncodeNewRequest(newReq)
	if err != nil {
		log.Printf("Failed to encode NEW_TYPE message: %v", err)
		return
	}

	// Create message with SocketID=1
	msgBuf := make([]byte, 3+len(payload))
	binary.BigEndian.PutUint16(msgBuf[:2], 1)
	msgBuf[2] = protocol.MsgTypeNew
	copy(msgBuf[3:], payload)

	// Send frame
	if err := frameWriter.WriteFrame(msgBuf); err != nil {
		log.Printf("Failed to write NEW_TYPE frame: %v", err)
		return
	}

	// Proxy data between local and server
	var wg sync.WaitGroup
	wg.Add(2)

	// Local to server
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, err := localConn.Read(buf)
			if err != nil {
				if err != io.EOF {
					log.Printf("Failed to read from local: %v", err)
				}
				return
			}

			if n > 0 {
				// Create KEEP_TYPE message
				keepReq := &protocol.KeepRequest{Data: buf[:n]}
				keepPayload := protocol.EncodeKeepRequest(keepReq)

				// Create message
				msgBuf := make([]byte, 3+len(keepPayload))
				binary.BigEndian.PutUint16(msgBuf[:2], 1)
				msgBuf[2] = protocol.MsgTypeKeep
				copy(msgBuf[3:], keepPayload)

				// Send frame
				if err := frameWriter.WriteFrame(msgBuf); err != nil {
					log.Printf("Failed to write KEEP_TYPE frame: %v", err)
					return
				}
			}
		}
	}()

	// Server to local
	go func() {
		defer wg.Done()
		for {
			plaintext, err := frameReader.ReadFrame()
			if err != nil {
				if err != io.EOF {
					log.Printf("Failed to read frame: %v", err)
				}
				return
			}

			if len(plaintext) > 3 {
				// Extract payload (skip SocketID and Type)
				payload := plaintext[3:]
				if _, err := localConn.Write(payload); err != nil {
					log.Printf("Failed to write to local: %v", err)
					return
				}
			}
		}
	}()

	wg.Wait()
}

// sendHandshake sends the initial handshake to the VPN server
func (c *Client) sendHandshake(conn net.Conn) error {
	// For now, send a minimal handshake
	// In production, this would include proper token encryption and RSA key exchange

	// Version
	if _, err := conn.Write([]byte{1}); err != nil {
		return err
	}

	// Token length (2 bytes BE)
	tokenLen := make([]byte, 2)
	binary.BigEndian.PutUint16(tokenLen, uint16(len(c.token)))
	if _, err := conn.Write(tokenLen); err != nil {
		return err
	}

	// Encrypted token
	if _, err := conn.Write(c.token); err != nil {
		return err
	}

	// Crypto type
	if _, err := conn.Write([]byte{c.cryptoType}); err != nil {
		return err
	}

	// RSA encrypt session key
	encryptedSessionKey, err := crypto.EncryptSessionKey(c.sessionKey, c.publicKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt session key: %w", err)
	}

	// Session key length (2 bytes BE)
	keyLen := make([]byte, 2)
	binary.BigEndian.PutUint16(keyLen, uint16(len(encryptedSessionKey)))
	if _, err := conn.Write(keyLen); err != nil {
		return err
	}

	// RSA-encrypted session key
	if _, err := conn.Write(encryptedSessionKey); err != nil {
		return err
	}

	return nil
}
