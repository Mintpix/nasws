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
func DecodeIP4P(aaaa string) (IP4PRecord, bool) {
	groups := expandGroups(strings.Split(strings.ToLower(strings.TrimSpace(aaaa)), ":"))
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

// expandGroups expands a possibly-compressed IPv6 text into exactly 8
// 4-digit hex groups. Returns nil on invalid input.
func expandGroups(input []string) []string {
	if len(input) > 8 {
		return nil
	}
	empty := 0
	for _, g := range input {
		if g == "" {
			empty++
		}
	}
	if empty > 1 {
		return nil
	}
	var groups []string
	if empty == 1 {
		idx := -1
		for i, g := range input {
			if g == "" {
				idx = i
				break
			}
		}
		var head, tail []string
		for _, g := range input[:idx] {
			if g != "" {
				head = append(head, g)
			}
		}
		for _, g := range input[idx+1:] {
			if g != "" {
				tail = append(tail, g)
			}
		}
		if len(head)+len(tail) > 7 {
			return nil
		}
		groups = head
		for i := 0; i < 8-len(head)-len(tail); i++ {
			groups = append(groups, "0000")
		}
		groups = append(groups, tail...)
	} else if len(input) == 8 {
		groups = input
	} else {
		return nil
	}
	for _, g := range groups {
		if len(g) == 0 || len(g) > 4 || !isHex(g) {
			return nil
		}
	}
	out := make([]string, 8)
	for i, g := range groups {
		out[i] = strings.Repeat("0", 4-len(g)) + g
	}
	return out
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
