package authn

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected encoding %s", h)
	}
	if !VerifyPassword("correct horse battery staple", h) || VerifyPassword("wrong", h) || VerifyPassword("x", "garbage") {
		t.Fatal("verify mismatch")
	}
	h2, _ := HashPassword("correct horse battery staple")
	if h == h2 {
		t.Fatal("salt not random")
	}
}

func TestPasswordPolicy(t *testing.T) {
	if ValidatePassword("short") == nil || ValidatePassword("long enough pass") != nil {
		t.Fatal("policy")
	}
}

// RFC 6238 appendix B test vector (SHA1, secret "12345678901234567890").
func TestTOTPVectorsAndReplay(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := TOTPCode(secret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Errorf("t=%d got %s want %s", ts, got, want)
		}
	}
	now := time.Unix(1234567890, 0)
	code, _ := TOTPCode(secret, now)
	step, ok := VerifyTOTP(secret, code, now, 0)
	if !ok {
		t.Fatal("valid code refused")
	}
	if _, ok := VerifyTOTP(secret, code, now, step); ok {
		t.Fatal("replayed code accepted")
	}
	old, _ := TOTPCode(secret, now.Add(-2*time.Minute))
	if _, ok := VerifyTOTP(secret, old, now, 0); ok {
		t.Fatal("expired code accepted")
	}
	if _, ok := VerifyTOTP(secret, "12a456", now, 0); ok {
		t.Fatal("non-numeric code accepted")
	}
}

func TestSealerBindsUser(t *testing.T) {
	s, err := NewSealer(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.Seal("SECRET", "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := s.Open(ct, "user-a"); err != nil || pt != "SECRET" {
		t.Fatalf("open: %v %q", err, pt)
	}
	if _, err := s.Open(ct, "user-b"); err == nil {
		t.Fatal("ciphertext usable for another user")
	}
	if _, err := NewSealer("short"); err == nil {
		t.Fatal("short key accepted")
	}
}
