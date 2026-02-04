# VPN-Go

A high-performance VPN proxy implementation in Go, fully compatible with the Java version protocol.

## Features

- **Encryption**: ChaCha20-Poly1305 and AES-256-GCM with AEAD
- **Key Exchange**: RSA-1024 PKCS1v15
- **Protocol**: Custom binary protocol with session multiplexing
- **Proxy**: SOCKS5 support for client-side connections
- **DNS**: Remote DNS resolution (bypasses DNS pollution)

## Architecture

```
┌─────────────┐     Encrypted Tunnel    ┌─────────────┐     Plain TCP     ┌─────────────┐
│   Client    │ ═══════════════════════►│   Server    │ ═════════════════►│   Target    │
│  (SOCKS5)   │   ChaCha20/AES-GCM      │   (Proxy)   │                   │  (Internet) │
└─────────────┘                         └─────────────┘                   └─────────────┘
```

## Project Structure

```
vpn-go/
├── cmd/
│   ├── server/          # VPN server entry point
│   ├── client/          # VPN client entry point
│   └── gentoken/        # Token generator utility
├── internal/
│   ├── crypto/          # Encryption implementations
│   │   ├── aead.go      # AEAD cipher interface
│   │   ├── chacha20.go  # ChaCha20-Poly1305
│   │   ├── aes.go       # AES-256-GCM
│   │   └── rsa.go       # RSA key operations
│   ├── protocol/        # Wire protocol
│   │   ├── frame.go     # Frame encoding/decoding
│   │   ├── message.go   # Message types
│   │   ├── multiplexer.go # Session management
│   │   └── pb/          # Protobuf generated code
│   ├── proxy/           # Proxy implementations
│   │   ├── server.go    # VPN server
│   │   └── client.go    # VPN client with SOCKS5
│   ├── token/           # Token validation
│   └── config/          # Configuration handling
├── proto/               # Protobuf definitions
├── configs/             # Configuration files
├── Makefile
└── README.md
```

## Quick Start

### Build

```bash
# Build all binaries
make build

# Or build individually
make build-server
make build-client
```

### Run Server

```bash
./bin/server -config configs/server.yaml
```

### Run Client

```bash
./bin/client -config configs/client.yaml
```

### Configuration

**Server (`configs/server.yaml`)**:
```yaml
listen: ":45777"
log_level: "info"
```

**Client (`configs/client.yaml`)**:
```yaml
server: "your-server:45777"
local: ":1080"
token_file: "token.bin"
public_key_file: "server_pub.der"
crypto_type: 1  # 1=ChaCha20, 2=AES-GCM
```

## Protocol Specification

### Frame Format

```
┌─────────────┬──────────────┬────────────────────────────────┐
│ Length      │ Nonce        │ Ciphertext + AuthTag (16B)     │
│ (4B, BE)    │ (12B)        │                                │
└─────────────┴──────────────┴────────────────────────────────┘
```

### Message Types

| Type | Name | Description |
|------|------|-------------|
| 1 | NEW | New connection request |
| 2 | KEEP | Data transfer |
| 3 | CLOSE | Connection termination |

### Handshake

```
┌─────────┬────────────┬──────────────┬───────────┬────────────┬────────────────────┐
│ Version │ TokenLen   │ EncToken     │ CryptoType│ KeyLen     │ RSA-EncryptedKey   │
│ (1B)    │ (2B, BE)   │ (variable)   │ (1B)      │ (2B, BE)   │ (variable)         │
└─────────┴────────────┴──────────────┴───────────┴────────────┴────────────────────┘
```

## Encryption

| Type | Algorithm | Nonce | Tag |
|------|-----------|-------|-----|
| 1 | ChaCha20-Poly1305 | 12 bytes | 16 bytes |
| 2 | AES-256-GCM | 12 bytes | 16 bytes |

All multi-byte integers use **Big Endian** byte order.

## Testing

```bash
# Run all tests
make test

# Run with race detection
make test-race
```

## Cross-Platform Build

```bash
# Windows
make build-windows

# Linux
make build-linux

# macOS
make build-darwin
```

## Dependencies

- Go 1.21+
- `golang.org/x/crypto` - ChaCha20-Poly1305
- `google.golang.org/protobuf` - Protocol Buffers

## Security Notes

1. **S_KEY**: The token decryption key is hardcoded for compatibility
2. **RSA-1024**: Key size matches Java implementation (consider upgrading for new deployments)
3. **Remote DNS**: Domain names are resolved on the server side, bypassing local DNS pollution

## License

MIT License

## Compatibility

This implementation is **100% wire-compatible** with the Java version:
- Same encryption algorithms and parameters
- Same protocol frame format
- Same message encoding
- Interoperable client/server
