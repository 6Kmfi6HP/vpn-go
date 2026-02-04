package crypto

import "io"

// Cipher represents an AEAD cipher interface
type Cipher interface {
	// Encrypt encrypts plaintext and returns nonce + ciphertext + tag
	Encrypt(plaintext []byte) ([]byte, error)

	// Decrypt decrypts ciphertext (nonce + ciphertext + tag) and returns plaintext
	Decrypt(ciphertext []byte) ([]byte, error)

	// NonceSize returns the nonce size in bytes
	NonceSize() int

	// Overhead returns the authentication tag size in bytes
	Overhead() int
}

// NewCipher creates a new cipher based on crypto type
func NewCipher(cryptoType byte, key []byte) (Cipher, error) {
	switch cryptoType {
	case CryptoTypeChaCha20:
		return NewChaCha20(key)
	case CryptoTypeAES:
		return NewAESGCM(key)
	default:
		return nil, ErrInvalidCryptoType
	}
}

// EncryptFrame encrypts plaintext using the cipher and writes to writer
func EncryptFrame(w io.Writer, cipher Cipher, plaintext []byte) error {
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		return err
	}
	_, err = w.Write(ciphertext)
	return err
}

// DecryptFrame reads from reader and decrypts using the cipher
func DecryptFrame(r io.Reader, cipher Cipher, maxSize int) ([]byte, error) {
	// Read frame: nonce + ciphertext + tag
	// Minimum size: 12 (nonce) + 16 (tag) = 28 bytes
	buf := make([]byte, maxSize)
	n, err := r.Read(buf)
	if err != nil && err != io.EOF {
		return nil, err
	}

	if n < NonceSize+TagSize {
		return nil, ErrInvalidFrameSize
	}

	return cipher.Decrypt(buf[:n])
}
