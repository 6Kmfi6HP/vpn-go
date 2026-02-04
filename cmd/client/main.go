package main

import (
	"context"
	"flag"
	"log"
	"os"

	"github.com/startvpn/vpn-go/internal/config"
	"github.com/startvpn/vpn-go/internal/crypto"
	"github.com/startvpn/vpn-go/internal/proxy"
)

func main() {
	configPath := flag.String("config", "", "Path to config file (YAML)")
	serverAddr := flag.String("server", "localhost:45777", "VPN server address")
	localAddr := flag.String("local", ":1080", "Local SOCKS5 listen address")
	tokenPath := flag.String("token", "", "Path to encrypted token file")
	publicKeyPath := flag.String("pubkey", "", "Path to server RSA public key file")
	flag.Parse()

	var server, local string
	var encryptedToken []byte
	var publicKeyBytes []byte
	var cryptoType byte
	var err error

	if *configPath != "" {
		cfg, err := config.LoadClientConfig(*configPath)
		if err != nil {
			log.Fatalf("Failed to load config: %v", err)
		}

		server = cfg.Server
		local = cfg.Local
		cryptoType = byte(cfg.CryptoType)

		encryptedToken, err = cfg.LoadToken()
		if err != nil {
			log.Fatalf("Failed to load token: %v", err)
		}

		publicKeyBytes, err = cfg.LoadPublicKey()
		if err != nil {
			log.Fatalf("Failed to load public key: %v", err)
		}
	} else {
		server = *serverAddr
		local = *localAddr
		cryptoType = crypto.CryptoTypeChaCha20

		if *tokenPath != "" {
			encryptedToken, err = os.ReadFile(*tokenPath)
			if err != nil {
				log.Fatalf("Failed to read token file: %v", err)
			}
		} else {
			log.Fatal("Token path is required (use -token or -config)")
		}

		if *publicKeyPath != "" {
			publicKeyBytes, err = os.ReadFile(*publicKeyPath)
			if err != nil {
				log.Fatalf("Failed to read public key file: %v", err)
			}
		} else {
			log.Fatal("Public key path is required (use -pubkey or -config)")
		}
	}

	// Load RSA public key
	publicKey, err := crypto.LoadPublicKey(publicKeyBytes)
	if err != nil {
		log.Fatalf("Failed to parse public key: %v", err)
	}

	client, err := proxy.NewClient(server, local, encryptedToken, cryptoType, publicKey)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}

	ctx := context.Background()

	log.Printf("Starting client, connecting to %s, listening on %s", server, local)
	if err := client.Start(ctx); err != nil {
		log.Fatal(err)
	}
}
