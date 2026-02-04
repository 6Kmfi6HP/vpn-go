package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/startvpn/vpn-go/internal/crypto"
)

// newTestCipher creates a cipher for testing
func newTestCipher() crypto.Cipher {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	cipher, err := crypto.NewCipher(crypto.CryptoTypeChaCha20, key)
	if err != nil {
		panic(err)
	}
	return cipher
}

func TestFrameRoundTrip(t *testing.T) {
	cipher := newTestCipher()
	plaintext := []byte("Hello, this is a test message for frame round-trip!")

	// Write frame
	var buf bytes.Buffer
	writer := NewFrameWriter(&buf, cipher)
	if err := writer.WriteFrame(plaintext); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	// Read frame
	reader := NewFrameReader(&buf, cipher)
	result, err := reader.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}

	// Verify
	if !bytes.Equal(plaintext, result) {
		t.Errorf("plaintext mismatch: got %q, want %q", result, plaintext)
	}
}

func TestFrameRoundTripLarge(t *testing.T) {
	cipher := newTestCipher()

	// 60KB payload
	plaintext := make([]byte, 60*1024)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	// Write frame
	var buf bytes.Buffer
	writer := NewFrameWriter(&buf, cipher)
	if err := writer.WriteFrame(plaintext); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	// Read frame
	reader := NewFrameReader(&buf, cipher)
	result, err := reader.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}

	// Verify
	if !bytes.Equal(plaintext, result) {
		t.Errorf("large plaintext mismatch: lengths got %d, want %d", len(result), len(plaintext))
	}
}

func TestFrameRoundTripEmpty(t *testing.T) {
	cipher := newTestCipher()
	plaintext := []byte{}

	// Write frame
	var buf bytes.Buffer
	writer := NewFrameWriter(&buf, cipher)
	if err := writer.WriteFrame(plaintext); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	// Read frame
	reader := NewFrameReader(&buf, cipher)
	result, err := reader.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}

	// Verify
	if !bytes.Equal(plaintext, result) {
		t.Errorf("empty plaintext mismatch: got %v, want %v", result, plaintext)
	}
}

func TestFrameTooLarge(t *testing.T) {
	cipher := newTestCipher()

	// Create a buffer with a length field exceeding MaxFrameSize
	var buf bytes.Buffer
	lengthBuf := make([]byte, LengthFieldSize)
	binary.BigEndian.PutUint32(lengthBuf, uint32(crypto.MaxFrameSize+1))
	buf.Write(lengthBuf)

	// Try to read - should fail with ErrFrameTooLarge
	reader := NewFrameReader(&buf, cipher)
	_, err := reader.ReadFrame()
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestFrameTooSmall(t *testing.T) {
	cipher := newTestCipher()

	// Create a buffer with a length field less than minimum size
	var buf bytes.Buffer
	lengthBuf := make([]byte, LengthFieldSize)
	// MinFrameSize = NonceSize + TagSize = 12 + 16 = 28
	binary.BigEndian.PutUint32(lengthBuf, uint32(MinFrameSize-1))
	buf.Write(lengthBuf)

	// Try to read - should fail with ErrFrameTooSmall
	reader := NewFrameReader(&buf, cipher)
	_, err := reader.ReadFrame()
	if !errors.Is(err, ErrFrameTooSmall) {
		t.Errorf("expected ErrFrameTooSmall, got %v", err)
	}
}

func TestFrameZeroLength(t *testing.T) {
	cipher := newTestCipher()

	// Create a buffer with zero length
	var buf bytes.Buffer
	lengthBuf := make([]byte, LengthFieldSize)
	binary.BigEndian.PutUint32(lengthBuf, 0)
	buf.Write(lengthBuf)

	// Try to read - should fail with ErrInvalidLength
	reader := NewFrameReader(&buf, cipher)
	_, err := reader.ReadFrame()
	if !errors.Is(err, ErrInvalidLength) {
		t.Errorf("expected ErrInvalidLength, got %v", err)
	}
}

func TestFramePartialRead(t *testing.T) {
	cipher := newTestCipher()

	// Write a valid frame first
	plaintext := []byte("test message")
	var validBuf bytes.Buffer
	writer := NewFrameWriter(&validBuf, cipher)
	if err := writer.WriteFrame(plaintext); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	// Create a truncated buffer (only partial data)
	fullData := validBuf.Bytes()
	truncatedData := fullData[:len(fullData)/2] // Truncate halfway

	// Try to read partial frame - should fail with io.ErrUnexpectedEOF
	truncatedBuf := bytes.NewReader(truncatedData)
	reader := NewFrameReader(truncatedBuf, cipher)
	_, err := reader.ReadFrame()
	if err == nil {
		t.Error("expected error for partial read, got nil")
	}
	// Could be io.ErrUnexpectedEOF or io.EOF depending on where truncation occurs
	if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		// If we truncated after the length field but before full data
		// io.ReadFull returns io.ErrUnexpectedEOF
		t.Logf("partial read returned: %v", err)
	}
}

func TestFrameMultiple(t *testing.T) {
	cipher := newTestCipher()

	messages := [][]byte{
		[]byte("First message"),
		[]byte("Second message with more content"),
		[]byte("Third message"),
		[]byte("Fourth message - testing multiple frames in sequence"),
		{}, // Empty message
	}

	// Write all frames
	var buf bytes.Buffer
	writer := NewFrameWriter(&buf, cipher)
	for i, msg := range messages {
		if err := writer.WriteFrame(msg); err != nil {
			t.Fatalf("WriteFrame %d failed: %v", i, err)
		}
	}

	// Read all frames
	reader := NewFrameReader(&buf, cipher)
	for i, expected := range messages {
		result, err := reader.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame %d failed: %v", i, err)
		}
		if !bytes.Equal(expected, result) {
			t.Errorf("message %d mismatch: got %q, want %q", i, result, expected)
		}
	}

	// Verify no more frames (should get EOF)
	_, err := reader.ReadFrame()
	if err != io.EOF {
		t.Errorf("expected io.EOF after all frames, got %v", err)
	}
}

func TestFrameFormat(t *testing.T) {
	cipher := newTestCipher()
	plaintext := []byte("test")

	var buf bytes.Buffer
	writer := NewFrameWriter(&buf, cipher)
	if err := writer.WriteFrame(plaintext); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	data := buf.Bytes()

	// First 4 bytes should be length (Big Endian)
	if len(data) < LengthFieldSize {
		t.Fatalf("frame too short: %d bytes", len(data))
	}

	length := binary.BigEndian.Uint32(data[:LengthFieldSize])

	// Length should match remaining data
	expectedLen := uint32(len(data) - LengthFieldSize)
	if length != expectedLen {
		t.Errorf("length field mismatch: got %d, want %d", length, expectedLen)
	}

	// Length should include nonce + ciphertext + tag
	// For ChaCha20: nonce=12, tag=16, so minimum is 28 + plaintext length
	minExpected := uint32(crypto.NonceSize + len(plaintext) + crypto.TagSize)
	if length != minExpected {
		t.Errorf("unexpected length: got %d, want %d", length, minExpected)
	}
}
