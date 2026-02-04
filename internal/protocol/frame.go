package protocol

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/startvpn/vpn-go/internal/crypto"
)

// Frame constants
const (
	// LengthFieldSize is the size of the length prefix (4 bytes, Big Endian)
	LengthFieldSize = 4

	// MinFrameSize is the minimum valid frame size (nonce + tag)
	MinFrameSize = crypto.NonceSize + crypto.TagSize
)

// Frame errors
var (
	// ErrFrameTooLarge indicates the frame exceeds MaxFrameSize
	ErrFrameTooLarge = errors.New("frame too large")
	// ErrFrameTooSmall indicates the frame is smaller than minimum size
	ErrFrameTooSmall = errors.New("frame too small")
	// ErrInvalidLength indicates a zero-length frame
	ErrInvalidLength = errors.New("invalid frame length")
)

// FrameReader reads and decrypts length-prefixed encrypted frames.
// Frame format: [4B length (BE)][12B nonce][ciphertext][16B tag]
// Length = len(nonce) + len(ciphertext) + len(tag)
type FrameReader struct {
	reader io.Reader
	cipher crypto.Cipher
}

// NewFrameReader creates a new FrameReader.
func NewFrameReader(reader io.Reader, cipher crypto.Cipher) *FrameReader {
	return &FrameReader{
		reader: reader,
		cipher: cipher,
	}
}

// ReadFrame reads a length-prefixed encrypted frame and returns decrypted plaintext.
// Returns io.EOF when the stream ends.
func (fr *FrameReader) ReadFrame() ([]byte, error) {
	// 1. Read 4 bytes for length (Big Endian)
	lengthBuf := make([]byte, LengthFieldSize)
	if _, err := io.ReadFull(fr.reader, lengthBuf); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(lengthBuf)

	// 2. Validate length
	if length == 0 {
		return nil, ErrInvalidLength
	}
	if length < uint32(MinFrameSize) {
		return nil, ErrFrameTooSmall
	}
	if length > uint32(crypto.MaxFrameSize) {
		return nil, ErrFrameTooLarge
	}

	// 3. Read encrypted data (nonce + ciphertext + tag)
	encrypted := make([]byte, length)
	if _, err := io.ReadFull(fr.reader, encrypted); err != nil {
		return nil, err
	}

	// 4. Decrypt using cipher
	plaintext, err := fr.cipher.Decrypt(encrypted)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// FrameWriter encrypts and writes length-prefixed encrypted frames.
// Frame format: [4B length (BE)][12B nonce][ciphertext][16B tag]
// Length = len(nonce) + len(ciphertext) + len(tag)
type FrameWriter struct {
	writer io.Writer
	cipher crypto.Cipher
}

// NewFrameWriter creates a new FrameWriter.
func NewFrameWriter(writer io.Writer, cipher crypto.Cipher) *FrameWriter {
	return &FrameWriter{
		writer: writer,
		cipher: cipher,
	}
}

// WriteFrame encrypts plaintext and writes as a length-prefixed frame.
func (fw *FrameWriter) WriteFrame(plaintext []byte) error {
	// 1. Encrypt plaintext: returns nonce + ciphertext + tag
	encrypted, err := fw.cipher.Encrypt(plaintext)
	if err != nil {
		return err
	}

	// 2. Calculate length
	length := uint32(len(encrypted))

	// 3. Write 4-byte length (Big Endian)
	lengthBuf := make([]byte, LengthFieldSize)
	binary.BigEndian.PutUint32(lengthBuf, length)
	if _, err := fw.writer.Write(lengthBuf); err != nil {
		return err
	}

	// 4. Write encrypted data
	if _, err := fw.writer.Write(encrypted); err != nil {
		return err
	}

	return nil
}
