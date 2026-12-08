package auth

import (
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse") || CheckPassword(h, "wrong") {
		t.Fatal("check failed")
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 test vector: secret "12345678901234567890", T=59 -> 94287082 (8 digits) -> 287082 (6 digits).
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if !CheckTOTP(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("rfc vector")
	}
	if CheckTOTP(secret, "000000", time.Unix(59, 0)) {
		t.Fatal("accepted wrong code")
	}
}
