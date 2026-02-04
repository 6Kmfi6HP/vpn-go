package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/startvpn/vpn-go/internal/crypto"
	"github.com/startvpn/vpn-go/internal/protocol/pb"
	"google.golang.org/protobuf/proto"
)

func main() {
	outputDir := flag.String("out", ".", "Output directory for generated files")
	username := flag.String("user", "testuser", "Username for the token")
	validDays := flag.Int("days", 30, "Token validity in days")
	flag.Parse()

	// Generate RSA key pair
	log.Println("Generating RSA key pair...")
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("Failed to generate RSA key: %v", err)
	}

	// Encode private key to PKCS8
	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		log.Fatalf("Failed to marshal private key: %v", err)
	}

	// Encode public key to PKIX
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		log.Fatalf("Failed to marshal public key: %v", err)
	}

	// Create Token
	now := time.Now()
	validUntil := now.Add(time.Duration(*validDays) * 24 * time.Hour)

	token := &pb.Token{
		Username:     *username,
		Key:          privateKeyBytes,
		CrateTime:    now.UnixMilli(),
		UserType:     1,
		TokenValid:   validUntil.UnixMilli(),
		VipType:      1,
		VipValidTime: validUntil.UnixMilli(),
	}

	// Serialize token to protobuf
	tokenBytes, err := proto.Marshal(token)
	if err != nil {
		log.Fatalf("Failed to marshal token: %v", err)
	}

	log.Printf("Token created: username=%s, valid until=%s", *username, validUntil.Format(time.RFC3339))

	// Encrypt token with S_KEY using ChaCha20
	cipher, err := crypto.NewChaCha20(crypto.S_KEY)
	if err != nil {
		log.Fatalf("Failed to create cipher: %v", err)
	}

	encryptedToken, err := cipher.Encrypt(tokenBytes)
	if err != nil {
		log.Fatalf("Failed to encrypt token: %v", err)
	}

	// Write files
	tokenPath := fmt.Sprintf("%s/token.bin", *outputDir)
	pubKeyPath := fmt.Sprintf("%s/server_pub.der", *outputDir)

	if err := os.WriteFile(tokenPath, encryptedToken, 0644); err != nil {
		log.Fatalf("Failed to write token file: %v", err)
	}
	log.Printf("Encrypted token written to: %s (%d bytes)", tokenPath, len(encryptedToken))

	if err := os.WriteFile(pubKeyPath, publicKeyBytes, 0644); err != nil {
		log.Fatalf("Failed to write public key file: %v", err)
	}
	log.Printf("Public key written to: %s (%d bytes)", pubKeyPath, len(publicKeyBytes))

	log.Println("Done! You can now use these files to test the VPN:")
	log.Printf("  Server: go run ./cmd/server -listen :45777")
	log.Printf("  Client: go run ./cmd/client -server localhost:45777 -local :1080 -token %s -pubkey %s", tokenPath, pubKeyPath)
}
