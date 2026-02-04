package crypto

import "encoding/base64"

const (
	// CryptoTypeChaCha20 represents ChaCha20-Poly1305 encryption
	CryptoTypeChaCha20 byte = 1

	// CryptoTypeAES represents AES-256-GCM encryption
	CryptoTypeAES byte = 2

	// NonceSize is the size of nonce for both ChaCha20 and AES-GCM
	NonceSize = 12

	// TagSize is the size of authentication tag
	TagSize = 16

	// MaxFrameSize is the maximum frame size
	MaxFrameSize = 67584

	// FrameHeaderSize is the size of frame length header
	FrameHeaderSize = 4
)

var (
	// S_KEY is the hardcoded server key for token decryption
	// Base64: "e9d2AFLqvTXTETWQjVX0M58vP2Q4nZw4uqCMU74w0go="
	S_KEY = func() []byte {
		key, _ := base64.StdEncoding.DecodeString("e9d2AFLqvTXTETWQjVX0M58vP2Q4nZw4uqCMU74w0go=")
		return key
	}()
)
