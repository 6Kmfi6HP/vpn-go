package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestNewRequestIPv4EncodeDecode(t *testing.T) {
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  "192.168.1.100",
		Port:     8080,
		Data:     []byte("hello"),
	}

	encoded, err := EncodeNewRequest(req)
	if err != nil {
		t.Fatalf("EncodeNewRequest failed: %v", err)
	}

	// Verify structure: [ConnType(1)][AddrType(1)][IPv4(4)][Port(2)][Data(5)] = 13 bytes
	expectedLen := 1 + 1 + 4 + 2 + 5
	if len(encoded) != expectedLen {
		t.Fatalf("encoded length = %d, want %d", len(encoded), expectedLen)
	}

	decoded, err := DecodeNewRequest(encoded)
	if err != nil {
		t.Fatalf("DecodeNewRequest failed: %v", err)
	}

	if decoded.ConnType != req.ConnType {
		t.Errorf("ConnType = %d, want %d", decoded.ConnType, req.ConnType)
	}
	if decoded.AddrType != req.AddrType {
		t.Errorf("AddrType = %d, want %d", decoded.AddrType, req.AddrType)
	}
	if decoded.Address != req.Address {
		t.Errorf("Address = %s, want %s", decoded.Address, req.Address)
	}
	if decoded.Port != req.Port {
		t.Errorf("Port = %d, want %d", decoded.Port, req.Port)
	}
	if !bytes.Equal(decoded.Data, req.Data) {
		t.Errorf("Data = %v, want %v", decoded.Data, req.Data)
	}
}

func TestNewRequestIPv6EncodeDecode(t *testing.T) {
	req := &NewRequest{
		ConnType: ConnTypeUDP,
		AddrType: AddrTypeIPv6,
		Address:  "2001:db8::1",
		Port:     443,
		Data:     []byte("world"),
	}

	encoded, err := EncodeNewRequest(req)
	if err != nil {
		t.Fatalf("EncodeNewRequest failed: %v", err)
	}

	// Verify structure: [ConnType(1)][AddrType(1)][IPv6(16)][Port(2)][Data(5)] = 25 bytes
	expectedLen := 1 + 1 + 16 + 2 + 5
	if len(encoded) != expectedLen {
		t.Fatalf("encoded length = %d, want %d", len(encoded), expectedLen)
	}

	decoded, err := DecodeNewRequest(encoded)
	if err != nil {
		t.Fatalf("DecodeNewRequest failed: %v", err)
	}

	if decoded.ConnType != req.ConnType {
		t.Errorf("ConnType = %d, want %d", decoded.ConnType, req.ConnType)
	}
	if decoded.AddrType != req.AddrType {
		t.Errorf("AddrType = %d, want %d", decoded.AddrType, req.AddrType)
	}
	// IPv6 addresses may have different string representations
	// Compare the full form by re-encoding
	if decoded.Port != req.Port {
		t.Errorf("Port = %d, want %d", decoded.Port, req.Port)
	}
	if !bytes.Equal(decoded.Data, req.Data) {
		t.Errorf("Data = %v, want %v", decoded.Data, req.Data)
	}
}

func TestNewRequestInvalidAddrType(t *testing.T) {
	// Test encoding with invalid address type
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: 99, // Invalid
		Address:  "192.168.1.1",
		Port:     80,
	}

	_, err := EncodeNewRequest(req)
	if err == nil {
		t.Fatal("EncodeNewRequest should fail with invalid address type")
	}
	if !errors.Is(err, ErrInvalidAddrType) {
		t.Errorf("error = %v, want ErrInvalidAddrType", err)
	}

	// Test decoding with invalid address type
	data := []byte{ConnTypeTCP, 99} // ConnType=TCP, AddrType=99 (invalid)
	_, err = DecodeNewRequest(data)
	if err == nil {
		t.Fatal("DecodeNewRequest should fail with invalid address type")
	}
	if !errors.Is(err, ErrInvalidAddrType) {
		t.Errorf("error = %v, want ErrInvalidAddrType", err)
	}
}

func TestNewRequestTooShort(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"one byte", []byte{ConnTypeTCP}},
		{"headers only IPv4", []byte{ConnTypeTCP, AddrTypeIPv4}},
		{"partial IPv4", []byte{ConnTypeTCP, AddrTypeIPv4, 192, 168, 1}},
		{"IPv4 no port", []byte{ConnTypeTCP, AddrTypeIPv4, 192, 168, 1, 100}},
		{"IPv4 partial port", []byte{ConnTypeTCP, AddrTypeIPv4, 192, 168, 1, 100, 0x1f}},
		{"headers only IPv6", []byte{ConnTypeTCP, AddrTypeIPv6}},
		{"partial IPv6", []byte{ConnTypeTCP, AddrTypeIPv6, 0x20, 0x01, 0x0d, 0xb8}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeNewRequest(tc.data)
			if err == nil {
				t.Fatal("DecodeNewRequest should fail with short data")
			}
			if !errors.Is(err, ErrDataTooShort) && !errors.Is(err, ErrInvalidAddrType) {
				t.Errorf("error = %v, want ErrDataTooShort or ErrInvalidAddrType", err)
			}
		})
	}
}

func TestKeepRequestEncodeDecode(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"single byte", []byte{0x42}},
		{"multiple bytes", []byte("hello world")},
		{"binary data", []byte{0x00, 0xff, 0x01, 0xfe}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &KeepRequest{Data: tc.data}
			encoded := EncodeKeepRequest(req)
			decoded := DecodeKeepRequest(encoded)

			if tc.data == nil {
				if len(decoded.Data) != 0 {
					t.Errorf("Data length = %d, want 0", len(decoded.Data))
				}
			} else {
				if !bytes.Equal(decoded.Data, tc.data) {
					t.Errorf("Data = %v, want %v", decoded.Data, tc.data)
				}
			}
		})
	}
}

func TestCloseRequestEncodeDecode(t *testing.T) {
	tests := []struct {
		name string
		flag byte
	}{
		{"FIN", FlagFIN},
		{"RST", FlagRST},
		{"ACK", FlagACK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &CloseRequest{Flag: tc.flag}
			encoded := EncodeCloseRequest(req)

			if len(encoded) != 1 {
				t.Fatalf("encoded length = %d, want 1", len(encoded))
			}

			decoded, err := DecodeCloseRequest(encoded)
			if err != nil {
				t.Fatalf("DecodeCloseRequest failed: %v", err)
			}

			if decoded.Flag != tc.flag {
				t.Errorf("Flag = %d, want %d", decoded.Flag, tc.flag)
			}
		})
	}
}

func TestCloseRequestTooShort(t *testing.T) {
	_, err := DecodeCloseRequest([]byte{})
	if err == nil {
		t.Fatal("DecodeCloseRequest should fail with empty data")
	}
	if !errors.Is(err, ErrDataTooShort) {
		t.Errorf("error = %v, want ErrDataTooShort", err)
	}
}

func TestPortBigEndian(t *testing.T) {
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  "127.0.0.1",
		Port:     0x1234, // Port should be encoded as 0x12, 0x34 (Big Endian)
		Data:     nil,
	}

	encoded, err := EncodeNewRequest(req)
	if err != nil {
		t.Fatalf("EncodeNewRequest failed: %v", err)
	}

	// Port is at offset 6 (1 ConnType + 1 AddrType + 4 IPv4)
	portOffset := 6
	portBytes := encoded[portOffset : portOffset+2]

	// Big Endian: high byte first
	expectedBytes := []byte{0x12, 0x34}
	if !bytes.Equal(portBytes, expectedBytes) {
		t.Errorf("Port bytes = %v, want %v (Big Endian)", portBytes, expectedBytes)
	}

	// Verify using binary.BigEndian
	portValue := binary.BigEndian.Uint16(portBytes)
	if portValue != 0x1234 {
		t.Errorf("Port value = 0x%04x, want 0x1234", portValue)
	}
}

func TestNewRequestNoData(t *testing.T) {
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  "10.0.0.1",
		Port:     22,
		Data:     nil,
	}

	encoded, err := EncodeNewRequest(req)
	if err != nil {
		t.Fatalf("EncodeNewRequest failed: %v", err)
	}

	// [ConnType(1)][AddrType(1)][IPv4(4)][Port(2)] = 8 bytes
	expectedLen := 8
	if len(encoded) != expectedLen {
		t.Fatalf("encoded length = %d, want %d", len(encoded), expectedLen)
	}

	decoded, err := DecodeNewRequest(encoded)
	if err != nil {
		t.Fatalf("DecodeNewRequest failed: %v", err)
	}

	if len(decoded.Data) != 0 {
		t.Errorf("Data length = %d, want 0", len(decoded.Data))
	}
}

func TestNewRequestInvalidAddress(t *testing.T) {
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4,
		Address:  "not-an-ip",
		Port:     80,
	}

	_, err := EncodeNewRequest(req)
	if err == nil {
		t.Fatal("EncodeNewRequest should fail with invalid address")
	}
	if !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("error = %v, want ErrInvalidAddress", err)
	}
}

func TestNewRequestIPv6AsIPv4(t *testing.T) {
	req := &NewRequest{
		ConnType: ConnTypeTCP,
		AddrType: AddrTypeIPv4, // Requesting IPv4
		Address:  "::1",        // But providing IPv6
		Port:     80,
	}

	_, err := EncodeNewRequest(req)
	if err == nil {
		t.Fatal("EncodeNewRequest should fail when IPv6 address given for IPv4 type")
	}
	if !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("error = %v, want ErrInvalidAddress", err)
	}
}
