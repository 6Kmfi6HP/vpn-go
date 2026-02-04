# VPN-Go Makefile
# Cross-platform build support

.PHONY: all build build-server build-client clean test proto help

# Default target
all: build

# Build all binaries
build: build-server build-client

# Build server
build-server:
	@echo "Building server..."
	go build -o bin/server ./cmd/server

# Build client
build-client:
	@echo "Building client..."
	go build -o bin/client ./cmd/client

# Build token generator
build-gentoken:
	@echo "Building gentoken..."
	go build -o bin/gentoken ./cmd/gentoken

# Build for Windows
build-windows:
	@echo "Building for Windows..."
	GOOS=windows GOARCH=amd64 go build -o bin/server.exe ./cmd/server
	GOOS=windows GOARCH=amd64 go build -o bin/client.exe ./cmd/client

# Build for Linux
build-linux:
	@echo "Building for Linux..."
	GOOS=linux GOARCH=amd64 go build -o bin/server-linux ./cmd/server
	GOOS=linux GOARCH=amd64 go build -o bin/client-linux ./cmd/client

# Build for macOS
build-darwin:
	@echo "Building for macOS..."
	GOOS=darwin GOARCH=amd64 go build -o bin/server-darwin ./cmd/server
	GOOS=darwin GOARCH=amd64 go build -o bin/client-darwin ./cmd/client

# Run tests
test:
	@echo "Running tests..."
	go test -v ./...

# Run tests with race detection
test-race:
	@echo "Running tests with race detection..."
	go test -race -v ./...

# Generate protobuf code
proto:
	@echo "Generating protobuf code..."
	protoc --go_out=. --go_opt=paths=source_relative proto/token.proto
	mv proto/token.pb.go internal/protocol/pb/

# Clean build artifacts
clean:
	@echo "Cleaning..."
	rm -rf bin/
	rm -f *.exe

# Download dependencies
deps:
	@echo "Downloading dependencies..."
	go mod download
	go mod tidy

# Run server (development)
run-server:
	go run ./cmd/server -config configs/server.yaml

# Run client (development)
run-client:
	go run ./cmd/client -config configs/client.yaml

# Help
help:
	@echo "VPN-Go Build System"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  build          Build server and client binaries"
	@echo "  build-server   Build server only"
	@echo "  build-client   Build client only"
	@echo "  build-windows  Cross-compile for Windows"
	@echo "  build-linux    Cross-compile for Linux"
	@echo "  build-darwin   Cross-compile for macOS"
	@echo "  test           Run all tests"
	@echo "  test-race      Run tests with race detection"
	@echo "  proto          Generate protobuf code"
	@echo "  clean          Remove build artifacts"
	@echo "  deps           Download and tidy dependencies"
	@echo "  run-server     Run server in development mode"
	@echo "  run-client     Run client in development mode"
	@echo "  help           Show this help message"
