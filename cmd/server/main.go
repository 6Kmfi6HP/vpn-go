package main

import (
	"context"
	"flag"
	"log"
	"time"

	"github.com/startvpn/vpn-go/internal/config"
	"github.com/startvpn/vpn-go/internal/crypto"
	"github.com/startvpn/vpn-go/internal/proxy"
	"github.com/startvpn/vpn-go/internal/token"
)

func main() {
	configPath := flag.String("config", "", "Path to config file (YAML)")
	listenAddr := flag.String("listen", ":45777", "Listen address")
	flag.Parse()

	var sKey []byte
	var listen string
	var cacheTTL time.Duration

	if *configPath != "" {
		cfg, err := config.LoadServerConfig(*configPath)
		if err != nil {
			log.Fatalf("Failed to load config: %v", err)
		}

		sKey, err = cfg.GetSKey()
		if err != nil {
			log.Fatalf("Failed to decode S_KEY: %v", err)
		}

		listen = cfg.Listen
		cacheTTL = time.Duration(cfg.TokenCacheTTL) * time.Second
	} else {
		sKey = crypto.S_KEY
		listen = *listenAddr
		cacheTTL = time.Hour
	}

	tokenValidator := token.NewValidator(sKey, cacheTTL)
	server := proxy.NewServer(listen, sKey, tokenValidator)
	ctx := context.Background()

	log.Printf("Starting server on %s", listen)
	if err := server.Start(ctx); err != nil {
		log.Fatal(err)
	}
}
