package token

import (
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/startvpn/vpn-go/internal/crypto"
	"github.com/startvpn/vpn-go/internal/protocol/pb"
	"google.golang.org/protobuf/proto"
)

var (
	ErrTokenExpired    = errors.New("token expired")
	ErrVipExpired      = errors.New("vip expired")
	ErrInvalidToken    = errors.New("invalid token")
	ErrTokenDecrypt    = errors.New("failed to decrypt token")
	ErrInvalidKey      = errors.New("invalid key in token")
)

// TokenInfo holds parsed token information and RSA private key
type TokenInfo struct {
	Token     *pb.Token
	SecretKey *rsa.PrivateKey
	CacheTime time.Time
}

// Validator validates and caches tokens
type Validator struct {
	sKey     []byte
	cache    sync.Map // hash -> *TokenInfo
	cacheTTL time.Duration
}

// NewValidator creates a new token validator
func NewValidator(sKey []byte, cacheTTL time.Duration) *Validator {
	return &Validator{
		sKey:     sKey,
		cacheTTL: cacheTTL,
	}
}

// ValidateToken decrypts, parses, and validates a token
// Returns the RSA private key from the token if valid
func (v *Validator) ValidateToken(encryptedToken []byte) (*rsa.PrivateKey, error) {
	// Check cache first
	hash := sha256.Sum256(encryptedToken)
	if cached, ok := v.cache.Load(hash); ok {
		info := cached.(*TokenInfo)
		if time.Since(info.CacheTime) < v.cacheTTL {
			// Re-validate timestamps
			if err := v.validateTimestamps(info.Token); err != nil {
				v.cache.Delete(hash)
				return nil, err
			}
			return info.SecretKey, nil
		}
		v.cache.Delete(hash)
	}

	// Decrypt token using S_KEY with ChaCha20
	tokenCipher, err := crypto.NewChaCha20(v.sKey)
	if err != nil {
		return nil, ErrTokenDecrypt
	}

	tokenPlaintext, err := tokenCipher.Decrypt(encryptedToken)
	if err != nil {
		return nil, ErrTokenDecrypt
	}

	// Parse protobuf Token
	token := &pb.Token{}
	if err := proto.Unmarshal(tokenPlaintext, token); err != nil {
		return nil, ErrInvalidToken
	}

	// Validate timestamps
	if err := v.validateTimestamps(token); err != nil {
		return nil, err
	}

	// Extract RSA private key from token
	if len(token.Key) == 0 {
		return nil, ErrInvalidKey
	}

	rsaPrivateKey, err := crypto.LoadPrivateKey(token.Key)
	if err != nil {
		return nil, ErrInvalidKey
	}

	// Cache the result
	info := &TokenInfo{
		Token:     token,
		SecretKey: rsaPrivateKey,
		CacheTime: time.Now(),
	}
	v.cache.Store(hash, info)

	return rsaPrivateKey, nil
}

// validateTimestamps checks if the token and VIP are still valid
func (v *Validator) validateTimestamps(token *pb.Token) error {
	now := time.Now().UnixMilli()

	// Check token validity
	if token.TokenValid > 0 && now > token.TokenValid {
		return ErrTokenExpired
	}

	// Check VIP validity
	if token.VipValidTime > 0 && now > token.VipValidTime {
		return ErrVipExpired
	}

	return nil
}

// GetTokenInfo returns cached token info for debugging/logging
func (v *Validator) GetTokenInfo(encryptedToken []byte) (*TokenInfo, bool) {
	hash := sha256.Sum256(encryptedToken)
	if cached, ok := v.cache.Load(hash); ok {
		return cached.(*TokenInfo), true
	}
	return nil, false
}

// ClearCache clears all cached tokens
func (v *Validator) ClearCache() {
	v.cache.Range(func(key, value interface{}) bool {
		v.cache.Delete(key)
		return true
	})
}
