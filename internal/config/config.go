package config

import (
	"encoding/base64"
	"os"

	"gopkg.in/yaml.v3"
)

// ServerConfig holds server configuration
type ServerConfig struct {
	Listen        string `yaml:"listen"`
	SKeyBase64    string `yaml:"s_key"`
	TokenCacheTTL int    `yaml:"token_cache_ttl"`
}

// ClientConfig holds client configuration
type ClientConfig struct {
	Server        string `yaml:"server"`
	Local         string `yaml:"local"`
	TokenPath     string `yaml:"token_path"`
	PublicKeyPath string `yaml:"public_key_path"`
	CryptoType    int    `yaml:"crypto_type"`
}

// LoadServerConfig loads server configuration from a YAML file
func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg ServerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	// Set defaults
	if cfg.Listen == "" {
		cfg.Listen = ":45777"
	}
	if cfg.TokenCacheTTL <= 0 {
		cfg.TokenCacheTTL = 3600
	}

	return &cfg, nil
}

// LoadClientConfig loads client configuration from a YAML file
func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg ClientConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	// Set defaults
	if cfg.Server == "" {
		cfg.Server = "localhost:45777"
	}
	if cfg.Local == "" {
		cfg.Local = ":1080"
	}
	if cfg.CryptoType <= 0 {
		cfg.CryptoType = 1 // ChaCha20
	}

	return &cfg, nil
}

// GetSKey decodes the base64-encoded S_KEY
func (c *ServerConfig) GetSKey() ([]byte, error) {
	return base64.StdEncoding.DecodeString(c.SKeyBase64)
}

// LoadToken loads and returns the token bytes from the configured path
func (c *ClientConfig) LoadToken() ([]byte, error) {
	return os.ReadFile(c.TokenPath)
}

// LoadPublicKey loads and returns the public key bytes from the configured path
func (c *ClientConfig) LoadPublicKey() ([]byte, error) {
	return os.ReadFile(c.PublicKeyPath)
}
