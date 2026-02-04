package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
)

// ChaCha20Poly1305 implements the Cipher interface using ChaCha20-Poly1305
type ChaCha20Poly1305 struct {
	cipher cipher.AEAD
}

// NewChaCha20 creates a new ChaCha20-Poly1305 cipher
func NewChaCha20(key []byte) (Cipher, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeySize
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	return &ChaCha20Poly1305{cipher: aead}, nil
}

// Encrypt encrypts plaintext and returns nonce + ciphertext + tag
func (c *ChaCha20Poly1305) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// Seal returns ciphertext + tag (16 bytes)
	ciphertext := c.cipher.Seal(nil, nonce, plaintext, nil)

	// Return nonce + ciphertext + tag
	result := make([]byte, NonceSize+len(ciphertext))
	copy(result, nonce)
	copy(result[NonceSize:], ciphertext)

	return result, nil
}

// Decrypt decrypts ciphertext (nonce + ciphertext + tag) and returns plaintext
func (c *ChaCha20Poly1305) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < NonceSize+TagSize {
		return nil, ErrInvalidFrameSize
	}

	nonce := ciphertext[:NonceSize]
	encryptedData := ciphertext[NonceSize:]

	plaintext, err := c.cipher.Open(nil, nonce, encryptedData, nil)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plaintext, nil
}

// NonceSize returns the nonce size in bytes
func (c *ChaCha20Poly1305) NonceSize() int {
	return NonceSize
}

// Overhead returns the authentication tag size in bytes
func (c *ChaCha20Poly1305) Overhead() int {
	return TagSize
}

// EncryptWithLength encrypts plaintext and returns length (4B BE) + nonce + ciphertext + tag
func EncryptWithLength(cipher Cipher, plaintext []byte) ([]byte, error) {
	encrypted, err := cipher.Encrypt(plaintext)
	if err != nil {
		return nil, err
	}

	// Prepend 4-byte length (Big Endian)
	// Length includes nonce + ciphertext + tag
	result := make([]byte, 4+len(encrypted))
	binary.BigEndian.PutUint32(result, uint32(len(encrypted)))
	copy(result[4:], encrypted)

	return result, nil
}

// DecryptWithLength reads length (4B BE) + nonce + ciphertext + tag and decrypts
func DecryptWithLength(data []byte, cipher Cipher) ([]byte, error) {
	if len(data) < 4+NonceSize+TagSize {
		return nil, ErrInvalidFrameSize
	}

	length := binary.BigEndian.Uint32(data[:4])
	if len(data) < 4+int(length) {
		return nil, ErrInvalidFrameSize
	}

	return cipher.Decrypt(data[4 : 4+length])
}
