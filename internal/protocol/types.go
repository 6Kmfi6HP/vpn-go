// Package protocol defines message types and encoding/decoding for VPN protocol.
package protocol

// Message types
const (
	MsgTypeNew   byte = 1
	MsgTypeKeep  byte = 2
	MsgTypeClose byte = 3
)

// Close request flags
const (
	FlagFIN byte = 1
	FlagRST byte = 2
	FlagACK byte = 3
)

// Address types
const (
	AddrTypeIPv4   byte = 1
	AddrTypeIPv6   byte = 2
	AddrTypeDomain byte = 3
)

// Connection types
const (
	ConnTypeTCP byte = 1
	ConnTypeUDP byte = 2
)

// Message represents a protocol message with socket ID and payload.
type Message struct {
	SocketID uint16
	Type     byte
	Payload  []byte
}

// NewRequest represents a NEW_TYPE message for establishing a connection.
type NewRequest struct {
	ConnType byte
	AddrType byte
	Address  string
	Port     uint16
	Data     []byte
}

// KeepRequest represents a KEEP_TYPE message for data transfer.
type KeepRequest struct {
	Data []byte
}

// CloseRequest represents a CLOSE_TYPE message for connection termination.
type CloseRequest struct {
	Flag byte
}
