// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package auth

import (
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

// Legacy test vector, generated with the exact original algorithm semantics
// (PBKDF2-HMAC-SHA512, 10000 iterations, 64-byte output, the base64 salt
// STRING itself fed as the PBKDF2 salt input), cross-checked with Python's
// hashlib.pbkdf2_hmac:
//
//	password = "correct horse battery staple"
//	salt raw = bytes 0..63, salt string = base64(salt raw)
const (
	legacyPassword = "correct horse battery staple"
	legacySaltB64  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="
	legacyHashB64  = "3HNFH3QN9wFnS/SoYG7erPNKNHDDe3MAH6wNrnE/EuTdtP1vj5h8NzHesw0gq+SkfcutP1g6HapkbDhZC901dA=="
	legacyStored   = "pbkdf2-sha512$10000$" + legacySaltB64 + "$" + legacyHashB64
	legacySha512   = "sha512:10000:" + legacySaltB64 + ":" + legacyHashB64
)

func TestLegacyVectorVerify(t *testing.T) {
	ok, legacy := VerifyPassword(legacyPassword, legacyStored)
	if !ok {
		t.Fatalf("legacy vector did not verify")
	}
	if !legacy {
		t.Fatalf("legacy vector not flagged as legacy")
	}
	if ok, _ := VerifyPassword("wrong password", legacyStored); ok {
		t.Fatalf("wrong password verified against legacy hash")
	}
}

func TestLegacySha512PrefixVerify(t *testing.T) {
	ok, legacy := VerifyPassword(legacyPassword, legacySha512)
	if !ok || !legacy {
		t.Fatalf("sha512: vector verify: ok=%v legacy=%v, want true, true", ok, legacy)
	}
	if ok, legacy := VerifyPassword("wrong password", legacySha512); ok || !legacy {
		t.Fatalf("sha512: wrong password: ok=%v legacy=%v, want false, true", ok, legacy)
	}

	// Build otherwise-valid hashes with disallowed key/salt lengths to prove
	// the bounds themselves reject them (not a key mismatch).
	shortLegacyHash := base64.StdEncoding.EncodeToString(
		pbkdf2.Key([]byte(legacyPassword), []byte(legacySaltB64), legacyIterations, 16, sha512.New),
	)
	longLegacyHash := base64.StdEncoding.EncodeToString(
		pbkdf2.Key([]byte(legacyPassword), []byte(legacySaltB64), legacyIterations, 128, sha512.New),
	)
	tooLongSalt := strings.Repeat("a", maxLegacySaltLen+1)
	tooLongSaltStored := LegacyHash(legacyPassword, tooLongSalt)
	tooLongSaltKey := strings.Split(tooLongSaltStored, "$")[3]

	malformed := []string{
		"sha512:10000:onlythree",
		"sha512:0:" + legacySaltB64 + ":" + legacyHashB64,
		"sha512:-1:" + legacySaltB64 + ":" + legacyHashB64,
		"sha512:1000001:" + legacySaltB64 + ":" + legacyHashB64,
		"sha512:10000001:" + legacySaltB64 + ":" + legacyHashB64,
		"sha512:10000::" + legacyHashB64,
		"sha512:10000:" + legacySaltB64 + ":",
		"sha512:10000:" + legacySaltB64 + ":" + shortLegacyHash,
		"sha512:10000:" + legacySaltB64 + ":" + longLegacyHash,
		"sha512:10000:" + tooLongSalt + ":" + tooLongSaltKey,
		"pbkdf2-sha512$1000001$" + legacySaltB64 + "$" + legacyHashB64,
		"pbkdf2-sha512$10000001$" + legacySaltB64 + "$" + legacyHashB64,
		"pbkdf2-sha512$0$" + legacySaltB64 + "$" + legacyHashB64,
		"pbkdf2-sha512$10000$$" + legacyHashB64,
		"pbkdf2-sha512$10000$" + legacySaltB64 + "$" + shortLegacyHash,
		"pbkdf2-sha512$10000$" + legacySaltB64 + "$" + longLegacyHash,
		tooLongSaltStored,
	}
	for _, s := range malformed {
		ok, legacy := VerifyPassword(legacyPassword, s)
		if ok || !legacy {
			t.Errorf("VerifyPassword(%q) = (ok=%v, legacy=%v), want (false, true)", s, ok, legacy)
		}
	}

	// Verify max allowed legacy salt length still succeeds.
	maxSaltStored := LegacyHash(legacyPassword, strings.Repeat("a", maxLegacySaltLen))
	if ok, legacy := VerifyPassword(legacyPassword, maxSaltStored); !ok || !legacy {
		t.Errorf("VerifyPassword(maxLegacySaltLen) = (ok=%v, legacy=%v), want (true, true)", ok, legacy)
	}
}

func TestLegacyHashMatchesVector(t *testing.T) {
	if got := LegacyHash(legacyPassword, legacySaltB64); got != legacyStored {
		t.Fatalf("LegacyHash mismatch:\n got: %s\nwant: %s", got, legacyStored)
	}
}

func TestArgon2idRoundTrip(t *testing.T) {
	h, err := HashPassword("s3cret-password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC format: %s", h)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 6 {
		t.Fatalf("unexpected PHC segment count %d: %s", len(parts), h)
	}
	if strings.Contains(parts[4], "=") || strings.Contains(parts[5], "=") {
		t.Fatalf("HashPassword emitted padded base64 in salt/hash: %s", h)
	}
	ok, legacy := VerifyPassword("s3cret-password", h)
	if !ok || legacy {
		t.Fatalf("argon2id verify: ok=%v legacy=%v", ok, legacy)
	}
	if ok, _ := VerifyPassword("nope-nope", h); ok {
		t.Fatalf("wrong password verified against argon2id hash")
	}
	// Salts are random: two hashes of the same password differ.
	h2, _ := HashPassword("s3cret-password")
	if h == h2 {
		t.Fatalf("two argon2id hashes are identical; salt is not random")
	}
}

func TestArgon2idBackwardsCompatPaddedBase64(t *testing.T) {
	salt := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	key := argon2.IDKey([]byte("legacy-argon-pass"), salt, 1, 8192, 1, 32)
	paddedSalt := base64.StdEncoding.EncodeToString(salt)
	paddedKey := base64.StdEncoding.EncodeToString(key)
	if !strings.HasSuffix(paddedSalt, "==") || !strings.HasSuffix(paddedKey, "=") {
		t.Fatalf("expected padded base64 in test vector: salt=%q key=%q", paddedSalt, paddedKey)
	}
	stored := fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$%s$%s", paddedSalt, paddedKey)

	ok, legacy := VerifyPassword("legacy-argon-pass", stored)
	if !ok || legacy {
		t.Fatalf("padded argon2id verify: ok=%v legacy=%v, want true, false", ok, legacy)
	}
	if ok, _ := VerifyPassword("wrong-pass", stored); ok {
		t.Fatalf("wrong password verified against padded argon2id hash")
	}
}

func TestArgon2idMalformedNoPanic(t *testing.T) {
	validSaltRaw := []byte("0123456789abcdef")
	validSalt := base64.RawStdEncoding.EncodeToString(validSaltRaw)
	validHash := base64.RawStdEncoding.EncodeToString(make([]byte, 32))

	makeArgonHash := func(mem, time uint32, threads uint8, saltLen int, keyLen uint32) string {
		salt := make([]byte, saltLen)
		for i := range salt {
			salt[i] = byte(i + 1)
		}
		key := argon2.IDKey([]byte("password"), salt, time, mem, threads, keyLen)
		return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
			mem, time, threads,
			base64.RawStdEncoding.EncodeToString(salt),
			base64.RawStdEncoding.EncodeToString(key))
	}

	cases := []struct {
		name   string
		stored string
	}{
		{"t=0", fmt.Sprintf("$argon2id$v=19$m=8192,t=0,p=1$%s$%s", validSalt, validHash)},
		{"p=0", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=0$%s$%s", validSalt, validHash)},
		{"m=0", fmt.Sprintf("$argon2id$v=19$m=0,t=1,p=1$%s$%s", validSalt, validHash)},
		{"m too large (>256 MiB)", fmt.Sprintf("$argon2id$v=19$m=%d,t=1,p=1$%s$%s", maxArgonMemoryKiB+1, validSalt, validHash)},
		{"t too large (>10)", makeArgonHash(64, maxArgonTime+1, 1, 16, 32)},
		{"p too large (>16)", makeArgonHash(1024, 1, maxArgonThreads+1, 16, 32)},
		{"salt too short (<8)", makeArgonHash(1024, 1, 1, minArgonSaltLen-1, 32)},
		{"salt too long (>64)", makeArgonHash(1024, 1, 1, maxArgonSaltLen+1, 32)},
		{"hash too short (<16)", makeArgonHash(1024, 1, 1, 16, minArgonKeyLen-1)},
		{"hash too long (>64)", makeArgonHash(1024, 1, 1, 16, maxArgonKeyLen+1)},
		{"wrong version v=18", fmt.Sprintf("$argon2id$v=18$m=8192,t=1,p=1$%s$%s", validSalt, validHash)},
		{"version trailing garbage", fmt.Sprintf("$argon2id$v=19x$m=8192,t=1,p=1$%s$%s", validSalt, validHash)},
		{"params trailing garbage", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1extra$%s$%s", validSalt, validHash)},
		{"params leading space", fmt.Sprintf("$argon2id$v=19$ m=8192,t=1,p=1$%s$%s", validSalt, validHash)},
		{"empty salt", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$$%s", validHash)},
		{"empty hash", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$%s$", validSalt)},
		{"invalid salt b64", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$!!!$%s", validHash)},
		{"invalid hash b64", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$%s$!!!", validSalt)},
		{"non-empty prefix", fmt.Sprintf("foo$argon2id$v=19$m=8192,t=1,p=1$%s$%s", validSalt, validHash)},
		{"too few parts", "$argon2id$v=19$m=8192,t=1,p=1$" + validSalt},
		{"too many parts", fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$%s$%s$extra", validSalt, validHash)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("VerifyPassword panicked on %q: %v", tc.stored, r)
				}
			}()
			if ok, legacy := VerifyPassword("password", tc.stored); ok || legacy {
				t.Fatalf("VerifyPassword(%q) = (ok=%v, legacy=%v), want (false, false)", tc.stored, ok, legacy)
			}
			if verifyArgon2id("password", tc.stored) {
				t.Fatalf("verifyArgon2id(%q) = true, want false", tc.stored)
			}
		})
	}

	// Verify inclusive boundary values for threads, salt length, and key length succeed.
	boundaryValid := []struct {
		name   string
		stored string
	}{
		{"min salt and key", makeArgonHash(1024, 1, 1, minArgonSaltLen, minArgonKeyLen)},
		{"max salt and key", makeArgonHash(1024, 1, 1, maxArgonSaltLen, maxArgonKeyLen)},
		{"max threads", makeArgonHash(1024, 1, maxArgonThreads, 16, 32)},
		{"max time", makeArgonHash(64, maxArgonTime, 1, 16, 32)},
	}
	for _, tc := range boundaryValid {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if ok, legacy := VerifyPassword("password", tc.stored); !ok || legacy {
				t.Fatalf("VerifyPassword(%s) = (ok=%v, legacy=%v), want (true, false)", tc.name, ok, legacy)
			}
		})
	}
}

func TestGenerateAuthCodeFormat(t *testing.T) {
	for i := 0; i < 50; i++ {
		code, err := GenerateAuthCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 6 {
			t.Fatalf("code length = %d, want 6 (%q)", len(code), code)
		}
		for _, c := range code {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				t.Fatalf("code %q contains out-of-alphabet char %q", code, c)
			}
		}
	}
}

func TestGenerateLoginTokenFormat(t *testing.T) {
	tok, err := GenerateLoginToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 64 {
		t.Fatalf("token length = %d, want 64", len(tok))
	}
	tok2, _ := GenerateLoginToken()
	if tok == tok2 {
		t.Fatalf("two login tokens are identical")
	}
}

func TestValidateAccount(t *testing.T) {
	maxUser := strings.Repeat("a", MaxUsernameLen)
	tooLongUser := strings.Repeat("a", MaxUsernameLen+1)
	maxPass := strings.Repeat("p", MaxPasswordLen)
	tooLongPass := strings.Repeat("p", MaxPasswordLen+1)
	maxEmail := strings.Repeat("e", MaxEmailLen-len("@example.com")) + "@example.com"
	tooLongEmail := strings.Repeat("e", MaxEmailLen-len("@example.com")+1) + "@example.com"

	cases := []struct {
		username, password, email, want string
	}{
		{"james", "secret1", "james@example.com", ""},
		{"james", "secret1", "", ""},
		{"james", "secret1", "not-an-email", "email not valid"},
		{"ab", "secret1", "", "username needs to be at least 3 characters long"},
		{"james", "short", "", "password needs to be at least 6 characters long"},
		{"bad name", "secret1", "", "username must consist of letters, numbers, or underscores"},
		{"bad-name", "secret1", "", "username must consist of letters, numbers, or underscores"},
		{maxUser, maxPass, maxEmail, ""},
		{tooLongUser, "secret1", "", "username is too long"},
		{strings.Repeat("!", MaxUsernameLen+1), "secret1", "", "username is too long"},
		{"james", tooLongPass, "", "password is too long"},
		{"james", "secret1", tooLongEmail, "email not valid"},
	}
	for _, c := range cases {
		if got := ValidateAccount(c.username, c.password, c.email); got != c.want {
			t.Errorf("ValidateAccount(len(u)=%d,len(p)=%d,len(e)=%d) = %q, want %q",
				len(c.username), len(c.password), len(c.email), got, c.want)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	cases := []struct {
		password string
		want     string
	}{
		{"secret", ""},
		{strings.Repeat("p", MaxPasswordLen), ""},
		{"short", "password needs to be at least 6 characters long"},
		{"", "password needs to be at least 6 characters long"},
		{strings.Repeat("p", MaxPasswordLen+1), "password is too long"},
	}
	for _, c := range cases {
		if got := ValidatePassword(c.password); got != c.want {
			t.Errorf("ValidatePassword(len=%d) = %q, want %q", len(c.password), got, c.want)
		}
	}
}
