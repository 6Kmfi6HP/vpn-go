package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestChaCha20RoundTrip tests ChaCha20-Poly1305 encryption and decryption
func TestChaCha20RoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewChaCha20(key)
	if err != nil {
		t.Fatalf("Failed to create ChaCha20 cipher: %v", err)
	}

	plaintext := []byte("Hello, World! This is a test message.")

	// Encrypt
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Verify ciphertext format: nonce (12) + ciphertext + tag (16)
	if len(ciphertext) < NonceSize+TagSize {
		t.Fatalf("Ciphertext too short: %d bytes", len(ciphertext))
	}

	// Decrypt
	decrypted, err := cipher.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify plaintext matches
	if !bytes.Equal(plaintext, decrypted) {
		t.Fatalf("Decrypted text doesn't match original.\nExpected: %s\nGot: %s", plaintext, decrypted)
	}
}

// TestAESGCMRoundTrip tests AES-256-GCM encryption and decryption
func TestAESGCMRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("Failed to create AES-GCM cipher: %v", err)
	}

	plaintext := []byte("Hello, World! This is a test message.")

	// Encrypt
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Verify ciphertext format: nonce (12) + ciphertext + tag (16)
	if len(ciphertext) < NonceSize+TagSize {
		t.Fatalf("Ciphertext too short: %d bytes", len(ciphertext))
	}

	// Decrypt
	decrypted, err := cipher.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify plaintext matches
	if !bytes.Equal(plaintext, decrypted) {
		t.Fatalf("Decrypted text doesn't match original.\nExpected: %s\nGot: %s", plaintext, decrypted)
	}
}

// TestChaCha20InvalidKeySize tests error handling for invalid key size
func TestChaCha20InvalidKeySize(t *testing.T) {
	invalidKey := make([]byte, 16) // Wrong size
	_, err := NewChaCha20(invalidKey)
	if err != ErrInvalidKeySize {
		t.Fatalf("Expected ErrInvalidKeySize, got: %v", err)
	}
}

// TestAESGCMInvalidKeySize tests error handling for invalid key size
func TestAESGCMInvalidKeySize(t *testing.T) {
	invalidKey := make([]byte, 16) // Wrong size
	_, err := NewAESGCM(invalidKey)
	if err != ErrInvalidKeySize {
		t.Fatalf("Expected ErrInvalidKeySize, got: %v", err)
	}
}

// TestChaCha20DecryptInvalidCiphertext tests error handling for corrupted ciphertext
func TestChaCha20DecryptInvalidCiphertext(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewChaCha20(key)
	if err != nil {
		t.Fatalf("Failed to create ChaCha20 cipher: %v", err)
	}

	// Create invalid ciphertext (too short)
	invalidCiphertext := make([]byte, 10)
	_, err = cipher.Decrypt(invalidCiphertext)
	if err != ErrInvalidFrameSize {
		t.Fatalf("Expected ErrInvalidFrameSize, got: %v", err)
	}
}

// TestAESGCMDecryptInvalidCiphertext tests error handling for corrupted ciphertext
func TestAESGCMDecryptInvalidCiphertext(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("Failed to create AES-GCM cipher: %v", err)
	}

	// Create invalid ciphertext (too short)
	invalidCiphertext := make([]byte, 10)
	_, err = cipher.Decrypt(invalidCiphertext)
	if err != ErrInvalidFrameSize {
		t.Fatalf("Expected ErrInvalidFrameSize, got: %v", err)
	}
}

// TestChaCha20DecryptCorruptedTag tests error handling for corrupted authentication tag
func TestChaCha20DecryptCorruptedTag(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewChaCha20(key)
	if err != nil {
		t.Fatalf("Failed to create ChaCha20 cipher: %v", err)
	}

	plaintext := []byte("Test message")

	// Encrypt
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Corrupt the last byte (part of the tag)
	ciphertext[len(ciphertext)-1] ^= 0xFF

	// Decryption should fail
	_, err = cipher.Decrypt(ciphertext)
	if err != ErrDecryptionFailed {
		t.Fatalf("Expected ErrDecryptionFailed for corrupted tag, got: %v", err)
	}
}

// TestAESGCMDecryptCorruptedTag tests error handling for corrupted authentication tag
func TestAESGCMDecryptCorruptedTag(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("Failed to create AES-GCM cipher: %v", err)
	}

	plaintext := []byte("Test message")

	// Encrypt
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Corrupt the last byte (part of the tag)
	ciphertext[len(ciphertext)-1] ^= 0xFF

	// Decryption should fail
	_, err = cipher.Decrypt(ciphertext)
	if err != ErrDecryptionFailed {
		t.Fatalf("Expected ErrDecryptionFailed for corrupted tag, got: %v", err)
	}
}

// TestNewCipherFactory tests the cipher factory function
func TestNewCipherFactory(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	// Test ChaCha20 factory
	cipher1, err := NewCipher(CryptoTypeChaCha20, key)
	if err != nil {
		t.Fatalf("Failed to create ChaCha20 via factory: %v", err)
	}
	if cipher1.NonceSize() != NonceSize {
		t.Fatalf("ChaCha20 nonce size mismatch: %d", cipher1.NonceSize())
	}
	if cipher1.Overhead() != TagSize {
		t.Fatalf("ChaCha20 overhead mismatch: %d", cipher1.Overhead())
	}

	// Test AES factory
	cipher2, err := NewCipher(CryptoTypeAES, key)
	if err != nil {
		t.Fatalf("Failed to create AES via factory: %v", err)
	}
	if cipher2.NonceSize() != NonceSize {
		t.Fatalf("AES nonce size mismatch: %d", cipher2.NonceSize())
	}
	if cipher2.Overhead() != TagSize {
		t.Fatalf("AES overhead mismatch: %d", cipher2.Overhead())
	}

	// Test invalid crypto type
	_, err = NewCipher(99, key)
	if err != ErrInvalidCryptoType {
		t.Fatalf("Expected ErrInvalidCryptoType, got: %v", err)
	}
}

// TestLargePayload tests encryption/decryption of large payloads
func TestLargePayload(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewChaCha20(key)
	if err != nil {
		t.Fatalf("Failed to create ChaCha20 cipher: %v", err)
	}

	// Create a large payload (60KB)
	plaintext := make([]byte, 60*1024)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("Failed to generate random plaintext: %v", err)
	}

	// Encrypt
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Verify size is reasonable (plaintext + nonce + tag)
	expectedMinSize := len(plaintext) + NonceSize + TagSize
	if len(ciphertext) < expectedMinSize {
		t.Fatalf("Ciphertext too small: %d < %d", len(ciphertext), expectedMinSize)
	}

	// Decrypt
	decrypted, err := cipher.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify plaintext matches
	if !bytes.Equal(plaintext, decrypted) {
		t.Fatalf("Decrypted text doesn't match original (large payload)")
	}
}

// TestEmptyPayload tests encryption/decryption of empty payload
func TestEmptyPayload(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("Failed to generate random key: %v", err)
	}

	cipher, err := NewChaCha20(key)
	if err != nil {
		t.Fatalf("Failed to create ChaCha20 cipher: %v", err)
	}

	plaintext := []byte{}

	// Encrypt
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Decrypt
	decrypted, err := cipher.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify plaintext matches
	if !bytes.Equal(plaintext, decrypted) {
		t.Fatalf("Decrypted text doesn't match original (empty payload)")
	}
}
