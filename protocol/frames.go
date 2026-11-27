// Package protocol implements the nasws wire protocol v1.
// 规范：protocol/README.md；Go 与 TS 双实现共同的一致性向量：protocol/vectors.json。
// 禁止与其他实现共享编解码代码；本文件是 Go 侧唯一权威实现。
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Frame type codes (spec: nasws/protocol/README.md).
const (
	TypeAuth            byte = 0x01
	TypeAuthOK          byte = 0x02
	TypeAuthFail        byte = 0x03
	TypeRequest         byte = 0x10
	TypeResponseHead    byte = 0x11
	TypeBodyChunk       byte = 0x12
	TypeResponseEnd     byte = 0x13
	TypeRequestRejected byte = 0x20
	TypeRequestFailed   byte = 0x21
	TypeProtocolError   byte = 0x30
)

// Frame type names as used in vectors.json.
const (
	NameAuth            = "AUTH"
	NameAuthOK          = "AUTH_OK"
	NameAuthFail        = "AUTH_FAIL"
	NameRequest         = "REQUEST"
	NameResponseHead    = "RESPONSE_HEAD"
	NameBodyChunk       = "BODY_CHUNK"
	NameResponseEnd     = "RESPONSE_END"
	NameRequestRejected = "REQUEST_REJECTED"
	NameRequestFailed   = "REQUEST_FAILED"
	NameProtocolError   = "PROTOCOL_ERROR"
)

// Reason codes.
const (
	ReasonUnknownResource    uint8 = 1
	ReasonOverInFlightLimit  uint8 = 2
	ReasonUpstreamError      uint8 = 1
	ReasonRequestTimeout     uint8 = 2
	ReasonBadFrame           uint8 = 1
	ReasonUnexpectedType     uint8 = 2
	ReasonNotAuthenticated   uint8 = 3
	ReasonDuplicateRequestID uint8 = 4
)

// WebSocket close codes defined by the spec.
const (
	CloseServerShutdown uint16 = 4000
	CloseAuthFailed     uint16 = 4001
	CloseProtocolError  uint16 = 4002
	CloseIdleTimeout    uint16 = 4003
	CloseSlowClient     uint16 = 4004
)

// WSPath is the fixed upgrade path for protocol v1.
const WSPath = "/ws"

// Fixed wire limits: every conforming codec must enforce these.
// Runtime configuration may only tighten them, never exceed them.
const (
	MaxControlPayload = 512
	MaxCredential     = 128
	MaxBodyChunk      = 256 * 1024
	MaxResponseTotal  = 1024 * 1024
	MaxHeaders        = 64
	MaxHeaderField    = 1024
	MaxInFlight       = 64
)

// ErrBadFrame reports a malformed or spec-violating frame.
var ErrBadFrame = errors.New("nasws: bad frame")

func badf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadFrame, fmt.Sprintf(format, args...))
}

// Header is one response header name/value pair.
type Header struct {
	Name  string
	Value string
}

// Frame is one protocol record. Which fields are meaningful depends on Type.
type Frame struct {
	Type       byte
	RequestID  uint32
	Password   []byte   // TypeAuth
	ResourceID string   // TypeRequest
	Status     int      // TypeResponseHead
	Headers    []Header // TypeResponseHead
	Body       []byte   // TypeBodyChunk
	Reason     uint8    // TypeRequestRejected / TypeRequestFailed / TypeProtocolError
}

func checkRequestID(f Frame, wantZero bool) error {
	if wantZero && f.RequestID != 0 {
		return badf("frame type %#02x requires request id 0", f.Type)
	}
	if !wantZero && f.RequestID == 0 {
		return badf("frame type %#02x requires a non-zero request id", f.Type)
	}
	return nil
}

// Decode parses one binary WebSocket message payload into a Frame.
// One WebSocket message must carry exactly one protocol record.
func Decode(data []byte) (Frame, error) {
	if len(data) < 5 {
		return Frame{}, badf("frame shorter than 5-byte header")
	}
	f := Frame{Type: data[0], RequestID: binary.BigEndian.Uint32(data[1:5])}
	payload := data[5:]

	switch f.Type {
	case TypeAuth:
		if err := checkRequestID(f, true); err != nil {
			return Frame{}, err
		}
		if len(payload) < 1 {
			return Frame{}, badf("AUTH missing length byte")
		}
		n := int(payload[0])
		if n == 0 {
			return Frame{}, badf("AUTH password must not be empty")
		}
		if n > MaxCredential {
			return Frame{}, badf("AUTH password longer than %d", MaxCredential)
		}
		if len(payload) < 1+n {
			return Frame{}, badf("AUTH truncated password")
		}
		pw := payload[1 : 1+n]
		if !utf8.Valid(pw) {
			return Frame{}, badf("AUTH password is not valid UTF-8")
		}
		if len(payload) != 1+n {
			return Frame{}, badf("AUTH has %d trailing bytes", len(payload)-1-n)
		}
		f.Password = append([]byte(nil), pw...)
		return f, nil

	case TypeAuthOK, TypeAuthFail:
		if err := checkRequestID(f, true); err != nil {
			return Frame{}, err
		}
		if len(payload) != 0 {
			return Frame{}, badf("auth result must carry no payload")
		}
		return f, nil

	case TypeRequest:
		if err := checkRequestID(f, false); err != nil {
			return Frame{}, err
		}
		if len(payload) < 2 {
			return Frame{}, badf("REQUEST missing length")
		}
		n := int(binary.BigEndian.Uint16(payload))
		if n == 0 {
			return Frame{}, badf("REQUEST resource id must not be empty")
		}
		if n > MaxCredential {
			return Frame{}, badf("REQUEST resource id longer than %d", MaxCredential)
		}
		if len(payload) < 2+n {
			return Frame{}, badf("REQUEST truncated resource id")
		}
		raw := payload[2 : 2+n]
		if !utf8.Valid(raw) {
			return Frame{}, badf("REQUEST resource id is not valid UTF-8")
		}
		if len(payload) != 2+n {
			return Frame{}, badf("REQUEST has %d trailing bytes", len(payload)-2-n)
		}
		f.ResourceID = string(raw)
		return f, nil

	case TypeResponseHead:
		if err := checkRequestID(f, false); err != nil {
			return Frame{}, err
		}
		if len(payload) < 4 {
			return Frame{}, badf("RESPONSE_HEAD missing status/count")
		}
		status := int(binary.BigEndian.Uint16(payload))
		if status < 200 || status > 599 {
			return Frame{}, badf("RESPONSE_HEAD status %d out of range", status)
		}
		count := int(binary.BigEndian.Uint16(payload[2:4]))
		if count > MaxHeaders {
			return Frame{}, badf("RESPONSE_HEAD declares %d headers, limit %d", count, MaxHeaders)
		}
		off := 4
		headers := make([]Header, 0, count)
		readField := func(label string) (string, error) {
			if off+2 > len(payload) {
				return "", badf("RESPONSE_HEAD truncated %s length", label)
			}
			n := int(binary.BigEndian.Uint16(payload[off:]))
			off += 2
			if n > MaxHeaderField {
				return "", badf("RESPONSE_HEAD %s longer than %d", label, MaxHeaderField)
			}
			if off+n > len(payload) {
				return "", badf("RESPONSE_HEAD truncated %s", label)
			}
			s := string(payload[off : off+n])
			off += n
			if !utf8.ValidString(s) {
				return "", badf("RESPONSE_HEAD %s is not valid UTF-8", label)
			}
			return s, nil
		}
		for i := 0; i < count; i++ {
			name, err := readField("header name")
			if err != nil {
				return Frame{}, err
			}
			value, err := readField("header value")
			if err != nil {
				return Frame{}, err
			}
			headers = append(headers, Header{Name: name, Value: value})
		}
		if off != len(payload) {
			return Frame{}, badf("RESPONSE_HEAD has %d trailing bytes", len(payload)-off)
		}
		f.Status, f.Headers = status, headers
		return f, nil

	case TypeBodyChunk:
		if err := checkRequestID(f, false); err != nil {
			return Frame{}, err
		}
		if len(payload) > MaxBodyChunk {
			return Frame{}, badf("BODY_CHUNK larger than %d", MaxBodyChunk)
		}
		f.Body = append([]byte(nil), payload...)
		return f, nil

	case TypeResponseEnd:
		if err := checkRequestID(f, false); err != nil {
			return Frame{}, err
		}
		if len(payload) != 0 {
			return Frame{}, badf("RESPONSE_END must carry no payload")
		}
		return f, nil

	case TypeRequestRejected, TypeRequestFailed:
		if err := checkRequestID(f, false); err != nil {
			return Frame{}, err
		}
		if len(payload) != 1 {
			return Frame{}, badf("result frame must carry exactly one reason byte")
		}
		f.Reason = payload[0]
		return f, nil

	case TypeProtocolError:
		if err := checkRequestID(f, true); err != nil {
			return Frame{}, err
		}
		if len(payload) != 1 {
			return Frame{}, badf("PROTOCOL_ERROR must carry exactly one reason byte")
		}
		f.Reason = payload[0]
		return f, nil

	default:
		return Frame{}, badf("unknown frame type %#02x", f.Type)
	}
}

// Encode serializes a Frame into one WebSocket binary message payload.
func Encode(f Frame) ([]byte, error) {
	switch f.Type {
	case TypeAuth:
		if err := checkRequestID(f, true); err != nil {
			return nil, err
		}
		n := len(f.Password)
		if n == 0 {
			return nil, badf("AUTH password must not be empty")
		}
		if n > MaxCredential {
			return nil, badf("AUTH password longer than %d", MaxCredential)
		}
		buf := make([]byte, 5+1+n)
		buf[0] = TypeAuth
		binary.BigEndian.PutUint32(buf[1:5], f.RequestID)
		buf[5] = byte(n)
		copy(buf[6:], f.Password)
		return buf, nil

	case TypeAuthOK, TypeAuthFail:
		if err := checkRequestID(f, true); err != nil {
			return nil, err
		}
		return headerOnly(f), nil

	case TypeRequest:
		if err := checkRequestID(f, false); err != nil {
			return nil, err
		}
		if f.ResourceID == "" {
			return nil, badf("REQUEST resource id must not be empty")
		}
		raw := []byte(f.ResourceID)
		if len(raw) > MaxCredential {
			return nil, badf("REQUEST resource id longer than %d", MaxCredential)
		}
		buf := make([]byte, 5+2+len(raw))
		buf[0] = TypeRequest
		binary.BigEndian.PutUint32(buf[1:5], f.RequestID)
		binary.BigEndian.PutUint16(buf[5:7], uint16(len(raw)))
		copy(buf[7:], raw)
		return buf, nil

	case TypeResponseHead:
		if err := checkRequestID(f, false); err != nil {
			return nil, err
		}
		if f.Status < 200 || f.Status > 599 {
			return nil, badf("RESPONSE_HEAD status %d out of range", f.Status)
		}
		if len(f.Headers) > MaxHeaders {
			return nil, badf("RESPONSE_HEAD carries %d headers, limit %d", len(f.Headers), MaxHeaders)
		}
		size := 4
		for _, h := range f.Headers {
			if len(h.Name) > MaxHeaderField || len(h.Value) > MaxHeaderField {
				return nil, badf("RESPONSE_HEAD header field longer than %d", MaxHeaderField)
			}
			size += 4 + len(h.Name) + len(h.Value)
		}
		buf := make([]byte, 5+size)
		buf[0] = TypeResponseHead
		binary.BigEndian.PutUint32(buf[1:5], f.RequestID)
		binary.BigEndian.PutUint16(buf[5:7], uint16(f.Status))
		binary.BigEndian.PutUint16(buf[7:9], uint16(len(f.Headers)))
		off := 9
		for _, h := range f.Headers {
			binary.BigEndian.PutUint16(buf[off:], uint16(len(h.Name)))
			off += 2
			copy(buf[off:], h.Name)
			off += len(h.Name)
			binary.BigEndian.PutUint16(buf[off:], uint16(len(h.Value)))
			off += 2
			copy(buf[off:], h.Value)
			off += len(h.Value)
		}
		return buf, nil

	case TypeBodyChunk:
		if err := checkRequestID(f, false); err != nil {
			return nil, err
		}
		if len(f.Body) > MaxBodyChunk {
			return nil, badf("BODY_CHUNK larger than %d", MaxBodyChunk)
		}
		buf := make([]byte, 5+len(f.Body))
		buf[0] = TypeBodyChunk
		binary.BigEndian.PutUint32(buf[1:5], f.RequestID)
		copy(buf[5:], f.Body)
		return buf, nil

	case TypeResponseEnd:
		if err := checkRequestID(f, false); err != nil {
			return nil, err
		}
		return headerOnly(f), nil

	case TypeRequestRejected, TypeRequestFailed:
		if err := checkRequestID(f, false); err != nil {
			return nil, err
		}
		buf := make([]byte, 6)
		buf[0] = f.Type
		binary.BigEndian.PutUint32(buf[1:5], f.RequestID)
		buf[5] = f.Reason
		return buf, nil

	case TypeProtocolError:
		if err := checkRequestID(f, true); err != nil {
			return nil, err
		}
		buf := make([]byte, 6)
		buf[0] = TypeProtocolError
		binary.BigEndian.PutUint32(buf[1:5], 0)
		buf[5] = f.Reason
		return buf, nil

	default:
		return nil, badf("unknown frame type %#02x", f.Type)
	}
}

func headerOnly(f Frame) []byte {
	buf := make([]byte, 5)
	buf[0] = f.Type
	binary.BigEndian.PutUint32(buf[1:5], f.RequestID)
	return buf
}

// TypeName returns the vectors.json name for a frame type, or "" if unknown.
func TypeName(t byte) string {
	switch t {
	case TypeAuth:
		return NameAuth
	case TypeAuthOK:
		return NameAuthOK
	case TypeAuthFail:
		return NameAuthFail
	case TypeRequest:
		return NameRequest
	case TypeResponseHead:
		return NameResponseHead
	case TypeBodyChunk:
		return NameBodyChunk
	case TypeResponseEnd:
		return NameResponseEnd
	case TypeRequestRejected:
		return NameRequestRejected
	case TypeRequestFailed:
		return NameRequestFailed
	case TypeProtocolError:
		return NameProtocolError
	default:
		return ""
	}
}

// TypeByName maps a vectors.json frame type name to its byte code.
func TypeByName(name string) (byte, bool) {
	switch name {
	case NameAuth:
		return TypeAuth, true
	case NameAuthOK:
		return TypeAuthOK, true
	case NameAuthFail:
		return TypeAuthFail, true
	case NameRequest:
		return TypeRequest, true
	case NameResponseHead:
		return TypeResponseHead, true
	case NameBodyChunk:
		return TypeBodyChunk, true
	case NameResponseEnd:
		return TypeResponseEnd, true
	case NameRequestRejected:
		return TypeRequestRejected, true
	case NameRequestFailed:
		return TypeRequestFailed, true
	case NameProtocolError:
		return TypeProtocolError, true
	default:
		return 0, false
	}
}
