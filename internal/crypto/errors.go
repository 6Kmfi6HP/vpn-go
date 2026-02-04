package crypto

import "errors"

var (
	// ErrInvalidCryptoType is returned when an invalid crypto type is provided
	ErrInvalidCryptoType = errors.New("invalid crypto type")

	// ErrInvalidFrameSize is returned when frame size is too small
	ErrInvalidFrameSize = errors.New("invalid frame size")

	// ErrInvalidKeySize is returned when key size is incorrect
	ErrInvalidKeySize = errors.New("invalid key size")

	// ErrDecryptionFailed is returned when decryption fails
	ErrDecryptionFailed = errors.New("decryption failed")

	// ErrInvalidNonceSize is returned when nonce size is incorrect
	ErrInvalidNonceSize = errors.New("invalid nonce size")
)
