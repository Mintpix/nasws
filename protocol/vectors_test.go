package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type vectorExpect struct {
	Type       string         `json:"type"`
	RequestID  uint32         `json:"requestId"`
	Password   *string        `json:"password"`
	ResourceID *string        `json:"resourceId"`
	Status     *int           `json:"status"`
	Headers    []vectorHeader `json:"headers"`
	BodyHex    *string        `json:"bodyHex"`
	Reason     *uint8         `json:"reason"`
}

type vectorHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type vectorFrame struct {
	Kind   string        `json:"kind"`
	Name   string        `json:"name"`
	Hex    string        `json:"hex"`
	Expect *vectorExpect `json:"expect"`
	Frame  *vectorExpect `json:"frame"`
}

type vectorIP4P struct {
	Name   string `json:"name"`
	AAAA   string `json:"aaaa"`
	Expect *struct {
		Port    int    `json:"port"`
		Address string `json:"address"`
	} `json:"expect"`
}

type vectorFile struct {
	Version int           `json:"version"`
	IP4P    []vectorIP4P  `json:"ip4p"`
	Frames  []vectorFrame `json:"frames"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	data, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var v vectorFile
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse vectors.json: %v", err)
	}
	if v.Version != 1 {
		t.Fatalf("unsupported vectors version %d", v.Version)
	}
	return v
}

func frameFromVector(t *testing.T, v *vectorExpect) Frame {
	t.Helper()
	typ, ok := TypeByName(v.Type)
	if !ok {
		t.Fatalf("unknown frame type name %q", v.Type)
	}
	f := Frame{Type: typ, RequestID: v.RequestID}
	if v.Password != nil {
		f.Password = []byte(*v.Password)
	}
	if v.ResourceID != nil {
		f.ResourceID = *v.ResourceID
	}
	if v.Status != nil {
		f.Status = *v.Status
	}
	for _, h := range v.Headers {
		f.Headers = append(f.Headers, Header{Name: h.Name, Value: h.Value})
	}
	if v.BodyHex != nil {
		b, err := hex.DecodeString(*v.BodyHex)
		if err != nil {
			t.Fatalf("bad bodyHex: %v", err)
		}
		f.Body = b
	}
	if v.Reason != nil {
		f.Reason = *v.Reason
	}
	return f
}

func assertFrameMatches(t *testing.T, v *vectorExpect, got Frame) {
	t.Helper()
	if TypeName(got.Type) != v.Type {
		t.Errorf("type = %s, want %s", TypeName(got.Type), v.Type)
	}
	if got.RequestID != v.RequestID {
		t.Errorf("requestId = %d, want %d", got.RequestID, v.RequestID)
	}
	if v.Password != nil && string(got.Password) != *v.Password {
		t.Errorf("password = %q, want %q", got.Password, *v.Password)
	}
	if v.ResourceID != nil && got.ResourceID != *v.ResourceID {
		t.Errorf("resourceId = %q, want %q", got.ResourceID, *v.ResourceID)
	}
	if v.Status != nil && got.Status != *v.Status {
		t.Errorf("status = %d, want %d", got.Status, *v.Status)
	}
	if len(v.Headers) >= 0 {
		if len(got.Headers) != len(v.Headers) {
			t.Errorf("headers = %d items, want %d", len(got.Headers), len(v.Headers))
		}
		for i, want := range v.Headers {
			if i < len(got.Headers) && (got.Headers[i].Name != want.Name || got.Headers[i].Value != want.Value) {
				t.Errorf("header[%d] = %v, want %v", i, got.Headers[i], want)
			}
		}
	}
	if v.BodyHex != nil {
		want, _ := hex.DecodeString(*v.BodyHex)
		if !bytes.Equal(got.Body, want) {
			t.Errorf("body = %x, want %x", got.Body, want)
		}
	}
	if v.Reason != nil && got.Reason != *v.Reason {
		t.Errorf("reason = %d, want %d", got.Reason, *v.Reason)
	}
}

func TestIP4PVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.IP4P) == 0 {
		t.Fatal("no ip4p vectors")
	}
	for _, c := range v.IP4P {
		got, ok := DecodeIP4P(c.AAAA)
		if c.Expect == nil {
			if ok {
				t.Errorf("%s: expected failure, got %+v", c.Name, got)
			}
			continue
		}
		if !ok {
			t.Errorf("%s: expected success, got failure", c.Name)
			continue
		}
		if got.Port != c.Expect.Port || got.Address != c.Expect.Address {
			t.Errorf("%s: got %+v, want port=%d address=%s", c.Name, got, c.Expect.Port, c.Expect.Address)
		}
	}
}

func TestFrameDecodeVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Frames {
		raw, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", c.Name, err)
		}
		got, derr := Decode(raw)
		switch c.Kind {
		case "decode-ok":
			if derr != nil {
				t.Errorf("%s: unexpected error: %v", c.Name, derr)
				continue
			}
			assertFrameMatches(t, c.Expect, got)
			// Canonical round-trip: re-encoding a decoded frame must
			// reproduce the original bytes.
			enc, eerr := Encode(got)
			if eerr != nil {
				t.Errorf("%s: re-encode error: %v", c.Name, eerr)
				continue
			}
			if !bytes.Equal(enc, raw) {
				t.Errorf("%s: re-encode %x != original %x", c.Name, enc, raw)
			}
		case "decode-error":
			if derr == nil {
				t.Errorf("%s: expected error, decoded %+v", c.Name, got)
				continue
			}
			if !errors.Is(derr, ErrBadFrame) {
				t.Errorf("%s: error %v does not wrap ErrBadFrame", c.Name, derr)
			}
		default:
			// encode / encode-error handled in TestFrameEncodeVectors.
		}
	}
}

func TestFrameEncodeVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Frames {
		switch c.Kind {
		case "encode":
			got, err := Encode(frameFromVector(t, c.Frame))
			if err != nil {
				t.Errorf("%s: unexpected error: %v", c.Name, err)
				continue
			}
			want, _ := hex.DecodeString(c.Hex)
			if !bytes.Equal(got, want) {
				t.Errorf("%s: encoded %x, want %x", c.Name, got, want)
			}
			// Round-trip: decoding the encoded bytes must reproduce the frame.
			back, derr := Decode(got)
			if derr != nil {
				t.Errorf("%s: decode of encoded bytes failed: %v", c.Name, derr)
				continue
			}
			assertFrameMatches(t, c.Frame, back)
		case "encode-error":
			if _, err := Encode(frameFromVector(t, c.Frame)); !errors.Is(err, ErrBadFrame) {
				t.Errorf("%s: expected ErrBadFrame, got %v", c.Name, err)
			}
		}
	}
}

// TestWireLimitOversizedBodyChunk covers the fixed 256 KiB BODY_CHUNK limit;
// too large for a literal golden vector, so generated here and mirrored in
// the TS implementation's own unit tests.
func TestWireLimitOversizedBodyChunk(t *testing.T) {
	oversized := make([]byte, MaxBodyChunk+1)
	f := Frame{Type: TypeBodyChunk, RequestID: 1, Body: oversized}
	if _, err := Encode(f); !errors.Is(err, ErrBadFrame) {
		t.Errorf("encode: expected ErrBadFrame, got %v", err)
	}
	raw := append([]byte{TypeBodyChunk, 0, 0, 0, 1}, oversized...)
	if _, err := Decode(raw); !errors.Is(err, ErrBadFrame) {
		t.Errorf("decode: expected ErrBadFrame, got %v", err)
	}
}
