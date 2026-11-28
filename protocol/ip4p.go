package protocol

import (
	"fmt"
	"strconv"
	"strings"
)

// IP4PRecord is the payload decoded from an IP4P AAAA record.
type IP4PRecord struct {
	Port    int
	Address string
}

// DecodeIP4P parses an IP4P AAAA record text per heiher/natmap:
// 2001:0000:0000:0000:0000:PORT:IPHI:IPLO, recognized by the 2001::/80 prefix
// (groups 2-5 all zero; Teredo cannot be all-zero there). The second return
// value is false when the text is not an IP4P record. Port 0 is rejected.
// Callers decide whether the port is usable (e.g. browser-restricted ports).
//
// The text is first validated as RFC 4291 IPv6 syntax (at most one "::",
// which must stand for at least one zero group); IP4P semantics are applied
// only to syntactically valid addresses.
func DecodeIP4P(aaaa string) (IP4PRecord, bool) {
	groups := parseIPv6Groups(strings.ToLower(strings.TrimSpace(aaaa)))
	if groups == nil {
		return IP4PRecord{}, false
	}
	if groups[0] != "2001" || groups[1] != "0000" || groups[2] != "0000" ||
		groups[3] != "0000" || groups[4] != "0000" {
		return IP4PRecord{}, false
	}
	port, err := strconv.ParseUint(groups[5], 16, 16)
	if err != nil || port == 0 {
		return IP4PRecord{}, false
	}
	hi, err := strconv.ParseUint(groups[6], 16, 16)
	if err != nil {
		return IP4PRecord{}, false
	}
	lo, err := strconv.ParseUint(groups[7], 16, 16)
	if err != nil {
		return IP4PRecord{}, false
	}
	address := fmt.Sprintf("%d.%d.%d.%d", (hi>>8)&0xff, hi&0xff, (lo>>8)&0xff, lo&0xff)
	return IP4PRecord{Port: int(port), Address: address}, true
}

// parseIPv6Groups expands a possibly-compressed IPv6 text into exactly 8
// 4-digit hex groups, validating RFC 4291 syntax: at most one "::", which
// must stand for at least one zero group; a lone leading or trailing colon
// (not part of "::") is invalid. Returns nil on invalid input.
func parseIPv6Groups(text string) []string {
	if text == "" {
		return nil
	}
	var left, right []string
	if idx := strings.Index(text, "::"); idx >= 0 {
		if strings.Contains(text[idx+2:], "::") {
			return nil // more than one elision
		}
		var ok bool
		left, ok = splitGroups(text[:idx])
		if !ok {
			return nil
		}
		right, ok = splitGroups(text[idx+2:])
		if !ok {
			return nil
		}
		if len(left)+len(right) >= 8 {
			return nil // "::" must stand for at least one group
		}
	} else {
		var ok bool
		left, ok = splitGroups(text)
		if !ok || len(left) != 8 {
			return nil
		}
	}
	out := make([]string, 0, 8)
	out = append(out, left...)
	for i := 8 - len(left) - len(right); i > 0; i-- {
		out = append(out, "0000")
	}
	out = append(out, right...)
	for i, g := range out {
		out[i] = strings.Repeat("0", 4-len(g)) + g
	}
	return out
}

// splitGroups splits a colon-separated run of explicit groups; an empty run
// yields zero groups. An empty or over-long group is invalid — in particular
// a leading or trailing colon inside a run (e.g. ":1", "1:") is a stray
// colon, not part of "::".
func splitGroups(run string) ([]string, bool) {
	if run == "" {
		return nil, true
	}
	parts := strings.Split(run, ":")
	for _, p := range parts {
		if len(p) == 0 || len(p) > 4 || !isHex(p) {
			return nil, false
		}
	}
	return parts, true
}

func isHex(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}
