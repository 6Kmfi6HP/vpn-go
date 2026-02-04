package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
)

// AESGCM implements the Cipher interface using AES-256-GCM
type AESGCM struct {
	cipher cipher.Block
}

// NewAESGCM creates a new AES-256-GCM cipher
func NewAESGCM(key []byte) (Cipher, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeySize
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return &AESGCM{cipher: block}, nil
}

// Encrypt encrypts plaintext and returns nonce + ciphertext + tag
func (a *AESGCM) Encrypt(plaintext []byte) ([]byte, error) {
	gcm, err := cipher.NewGCM(a.cipher)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// Seal returns ciphertext + tag (16 bytes)
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// Return nonce + ciphertext + tag
	result := make([]byte, NonceSize+len(ciphertext))
	copy(result, nonce)
	copy(result[NonceSize:], ciphertext)

	return result, nil
}

// Decrypt decrypts ciphertext (nonce + ciphertext + tag) and returns plaintext
func (a *AESGCM) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < NonceSize+TagSize {
		return nil, ErrInvalidFrameSize
	}

	gcm, err := cipher.NewGCM(a.cipher)
	if err != nil {
		return nil, err
	}

	nonce := ciphertext[:NonceSize]
	encryptedData := ciphertext[NonceSize:]

	plaintext, err := gcm.Open(nil, nonce, encryptedData, nil)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plaintext, nil
}

// NonceSize returns the nonce size in bytes
func (a *AESGCM) NonceSize() int {
	return NonceSize
}

// Overhead returns the authentication tag size in bytes
func (a *AESGCM) Overhead() int {
	return TagSize
}
