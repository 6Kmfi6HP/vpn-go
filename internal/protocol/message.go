package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

var (
	// ErrDataTooShort indicates the data is too short to decode.
	ErrDataTooShort = errors.New("data too short")
	// ErrInvalidAddrType indicates an invalid address type.
	ErrInvalidAddrType = errors.New("invalid address type")
	// ErrInvalidAddress indicates an invalid IP address.
	ErrInvalidAddress = errors.New("invalid address")
)

// EncodeNewRequest encodes a NewRequest into bytes.
// Format for IP: [ConnType(1B)][AddrType(1B)][Address(4B or 16B)][Port(2B BE)][Data(var)]
// Format for Domain: [ConnType(1B)][AddrType(1B)][DomainLen(1B)][Domain(var)][Port(2B BE)][Data(var)]
func EncodeNewRequest(req *NewRequest) ([]byte, error) {
	var addrBytes []byte

	switch req.AddrType {
	case AddrTypeIPv4:
		ip := net.ParseIP(req.Address)
		if ip == nil {
			return nil, fmt.Errorf("%w: %s", ErrInvalidAddress, req.Address)
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("%w: expected IPv4", ErrInvalidAddress)
		}
		addrBytes = ip4
	case AddrTypeIPv6:
		ip := net.ParseIP(req.Address)
		if ip == nil {
			return nil, fmt.Errorf("%w: %s", ErrInvalidAddress, req.Address)
		}
		ip6 := ip.To16()
		if ip6 == nil {
			return nil, fmt.Errorf("%w: expected IPv6", ErrInvalidAddress)
		}
		addrBytes = ip6
	case AddrTypeDomain:
		domainBytes := []byte(req.Address)
		if len(domainBytes) > 255 {
			return nil, fmt.Errorf("%w: domain too long", ErrInvalidAddress)
		}
		addrBytes = make([]byte, 1+len(domainBytes))
		addrBytes[0] = byte(len(domainBytes))
		copy(addrBytes[1:], domainBytes)
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidAddrType, req.AddrType)
	}

	// Calculate total size: 1 (ConnType) + 1 (AddrType) + len(addr) + 2 (Port) + len(Data)
	size := 1 + 1 + len(addrBytes) + 2 + len(req.Data)
	buf := make([]byte, size)

	offset := 0
	buf[offset] = req.ConnType
	offset++
	buf[offset] = req.AddrType
	offset++
	copy(buf[offset:], addrBytes)
	offset += len(addrBytes)
	binary.BigEndian.PutUint16(buf[offset:], req.Port)
	offset += 2
	copy(buf[offset:], req.Data)

	return buf, nil
}

// DecodeNewRequest decodes bytes into a NewRequest.
// Format for IP: [ConnType(1B)][AddrType(1B)][Address(4B or 16B)][Port(2B BE)][Data(var)]
// Format for Domain: [ConnType(1B)][AddrType(1B)][DomainLen(1B)][Domain(var)][Port(2B BE)][Data(var)]
func DecodeNewRequest(data []byte) (*NewRequest, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("%w: need at least 2 bytes, got %d", ErrDataTooShort, len(data))
	}

	req := &NewRequest{
		ConnType: data[0],
		AddrType: data[1],
	}

	offset := 2

	switch req.AddrType {
	case AddrTypeIPv4:
		minSize := 2 + 4 + 2
		if len(data) < minSize {
			return nil, fmt.Errorf("%w: need at least %d bytes for IPv4, got %d",
				ErrDataTooShort, minSize, len(data))
		}
		addrBytes := data[offset : offset+4]
		offset += 4
		ip := net.IPv4(addrBytes[0], addrBytes[1], addrBytes[2], addrBytes[3])
		req.Address = ip.String()

	case AddrTypeIPv6:
		minSize := 2 + 16 + 2
		if len(data) < minSize {
			return nil, fmt.Errorf("%w: need at least %d bytes for IPv6, got %d",
				ErrDataTooShort, minSize, len(data))
		}
		addrBytes := data[offset : offset+16]
		offset += 16
		ip := net.IP(addrBytes)
		req.Address = ip.String()

	case AddrTypeDomain:
		if len(data) < 3 {
			return nil, fmt.Errorf("%w: need domain length byte", ErrDataTooShort)
		}
		domainLen := int(data[offset])
		offset++
		minSize := offset + domainLen + 2
		if len(data) < minSize {
			return nil, fmt.Errorf("%w: need at least %d bytes for domain, got %d",
				ErrDataTooShort, minSize, len(data))
		}
		req.Address = string(data[offset : offset+domainLen])
		offset += domainLen

	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidAddrType, req.AddrType)
	}

	req.Port = binary.BigEndian.Uint16(data[offset:])
	offset += 2

	// Remaining data
	if len(data) > offset {
		req.Data = make([]byte, len(data)-offset)
		copy(req.Data, data[offset:])
	}

	return req, nil
}

// EncodeKeepRequest encodes a KeepRequest into bytes.
// The data is returned as-is.
func EncodeKeepRequest(req *KeepRequest) []byte {
	if req.Data == nil {
		return []byte{}
	}
	result := make([]byte, len(req.Data))
	copy(result, req.Data)
	return result
}

// DecodeKeepRequest decodes bytes into a KeepRequest.
func DecodeKeepRequest(data []byte) *KeepRequest {
	req := &KeepRequest{}
	if len(data) > 0 {
		req.Data = make([]byte, len(data))
		copy(req.Data, data)
	}
	return req
}

// EncodeCloseRequest encodes a CloseRequest into bytes.
// Format: [Flag(1B)]
func EncodeCloseRequest(req *CloseRequest) []byte {
	return []byte{req.Flag}
}

// DecodeCloseRequest decodes bytes into a CloseRequest.
// Format: [Flag(1B)]
func DecodeCloseRequest(data []byte) (*CloseRequest, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("%w: need at least 1 byte, got %d", ErrDataTooShort, len(data))
	}
	return &CloseRequest{Flag: data[0]}, nil
}
