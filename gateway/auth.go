package gateway

import (
	"crypto/sha256"
	"crypto/subtle"
)

// VerifyPassword compares candidate and expected passwords in constant time
// after hashing, so neither length nor early-exit timing leaks information.
func VerifyPassword(candidate, expected []byte) bool {
	a := sha256.Sum256(candidate)
	b := sha256.Sum256(expected)
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
