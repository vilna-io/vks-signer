//nolint:testpackage // Private verifier seam proves hostile inputs never reach KDF.
package authcrypto

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// A hostile stored PHC must never reach the memory-expensive verifier.
func TestPasswordProfileAndBounds(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher()
	ctx := t.Context()
	password := []byte(" hello world ")
	phc, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[2] != "v=19" || parts[3] != "m=65536,t=3,p=1" {
		t.Fatal("wrong profile")
	}
	salt, _ := base64.RawStdEncoding.DecodeString(parts[4])
	key, _ := base64.RawStdEncoding.DecodeString(parts[5])
	if len(salt) != 16 || len(key) != 32 {
		t.Fatal("wrong salt/key lengths")
	}
	matches, verifyErr := h.Verify(ctx, phc, password)
	if verifyErr != nil || !matches {
		t.Fatal("roundtrip", verifyErr)
	}
	wrongMatches, wrongErr := h.Verify(ctx, phc, []byte("wrong"))
	if wrongErr != nil || wrongMatches {
		t.Fatal("mismatch", wrongErr)
	}
	salt = make([]byte, 32)
	key = argon2.IDKey([]byte("short"), salt, 3, 65536, 1, 32)
	recovery := fmt.Sprintf(
		"$argon2id$v=19$m=65536,t=3,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
	legacyMatches, legacyErr := h.Verify(ctx, recovery, []byte("short"))
	if legacyErr != nil || !legacyMatches {
		t.Fatal("salt32/legacy", legacyErr)
	}
	calls := 0
	h.verify = func(string, string) (bool, error) {
		calls++

		return true, nil
	}
	invalid := make([]string, 0, 9)
	invalid = append(invalid, []string{
		strings.Replace(phc, parts[4], parts[4][:4]+"\n"+parts[4][4:], 1),
		strings.Replace(phc, "m=65536", "m=65537", 1),
		strings.Replace(phc, "t=3", "t=4", 1),
		strings.Replace(phc, "p=1", "p=2", 1),
		"malformed",
		strings.Repeat("x", 513),
	}...)
	for _, n := range []int{15, 33} {
		p := append([]string(nil), parts...)
		p[4] = base64.RawStdEncoding.EncodeToString(make([]byte, n))
		invalid = append(invalid, strings.Join(p, "$"))
	}
	p := append([]string(nil), parts...)
	p[5] = base64.RawStdEncoding.EncodeToString(make([]byte, 31))
	invalid = append(invalid, strings.Join(p, "$"))
	for _, s := range invalid {
		invalidMatches, invalidErr := h.Verify(ctx, s, password)
		if invalidErr == nil || invalidMatches {
			t.Error("accepted hostile PHC")
		}
	}
	if calls != 0 {
		t.Fatal("KDF invoked before PHC validation")
	}
	dummyMatches, dummyErr := NewPasswordHasher().Verify(ctx, dummyPHC, password)
	if dummyErr != nil || dummyMatches {
		t.Fatal("dummy profile", dummyErr)
	}
}

func codeAt(t *testing.T, secret []byte, step int64) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(
		base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret),
		time.Unix(step*30, 0),
		totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1},
	)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

// The greatest matching counter prevents accepting an earlier colliding code later.
func TestTOTPWindowAndSyntax(t *testing.T) {
	t.Parallel()
	codes := NewTOTPCodes()
	secret := []byte("12345678901234567890")
	now := time.Unix(1700000010, 0)
	step := now.Unix() / 30
	for _, offset := range []int64{-1, 0, 1} {
		got, err := codes.MatchStep(secret, codeAt(t, secret, step+offset), now)
		if err != nil || got != step+offset {
			t.Fatalf("offset %d: %d %v", offset, got, err)
		}
	}
	for _, offset := range []int64{-2, 2} {
		_, windowErr := codes.MatchStep(secret, codeAt(t, secret, step+offset), now)
		if windowErr == nil {
			t.Fatal("accepted out of window")
		}
	}
	for _, code := range []string{"１２３４５６", "12345", "1234567"} {
		_, syntaxErr := codes.MatchStep(secret, code, now)
		if syntaxErr == nil {
			t.Fatal("accepted syntax")
		}
	}
	found := false
	for i := range int64(10000) {
		code := codeAt(t, secret, i)
		if code[0] == '0' {
			matchedStep, leadingZeroErr := codes.MatchStep(secret, code, time.Unix(i*30, 0))
			if leadingZeroErr != nil || matchedStep != i {
				t.Fatal("leading zero")
			}
			found = true

			break
		}
	}
	if !found {
		t.Fatal("no leading-zero fixture")
	}
	// Search deterministically rather than relying on a library-specific fixture.
	previous := ""
	middle := ""
	found = false
	for i := range int64(3000000) {
		code := codeAt(t, secret, i)
		if code == previous {
			got, err := codes.MatchStep(secret, code, time.Unix((i-1)*30, 0))
			if err != nil || got != i {
				t.Fatal("did not choose greatest step")
			}
			found = true

			break
		}
		previous = middle
		middle = code
	}
	if !found {
		t.Fatal("no collision found")
	}
	generated, err := codes.GenerateSecret()
	if err != nil || len(generated) != 20 {
		t.Fatal("secret generation")
	}
}

func BenchmarkPassword(b *testing.B) {
	h := NewPasswordHasher()
	ctx := b.Context()
	password := []byte("benchmark password")
	phc, err := h.Hash(ctx, password)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Hash", func(b *testing.B) {
		for b.Loop() {
			_, hashErr := h.Hash(ctx, password)
			if hashErr != nil {
				b.Fatal(hashErr)
			}
		}
	})
	b.Run("Verify", func(b *testing.B) {
		for b.Loop() {
			matches, verifyErr := h.Verify(ctx, phc, password)
			if verifyErr != nil || !matches {
				b.Fatal(verifyErr)
			}
		}
	})
}

// Two signers with the same display login must enroll as distinct accounts.
func TestEnrollmentURI(t *testing.T) {
	t.Parallel()
	secret := []byte("12345678901234567890")
	a := ids.SignerIDFromUUID(uuid.MustParse("019a1000-0000-7000-8000-000000000001"))
	b := ids.SignerIDFromUUID(uuid.MustParse("019a1000-0000-7000-8000-000000000002"))
	for _, signer := range []ids.SignerID{a, b} {
		uri, err := NewTOTPCodes().EnrollmentURI(secret, signer, "Owner")
		if err != nil {
			t.Fatal(err)
		}
		key, err := otp.NewKeyFromURL(uri)
		if err != nil {
			t.Fatal(err)
		}
		if key.Issuer() != "VKS Signer" || key.AccountName() != "Owner@"+signer.String() ||
			key.Secret() != base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret) ||
			key.Period() != 30 ||
			key.Digits() != otp.DigitsSix ||
			key.Algorithm() != otp.AlgorithmSHA1 {
			t.Fatal("incorrect enrollment", uri)
		}
	}
	_, secretErr := NewTOTPCodes().EnrollmentURI(secret[:19], a, "Owner")
	if secretErr == nil {
		t.Fatal("accepted bad secret")
	}
}

// Hash must preserve Unicode and spaces, and reject bad new input before KDF.
func TestPasswordInputRules(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher()
	ctx := t.Context()
	password := []byte(" " + strings.Repeat("\u754c", 6) + " ")
	phc, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	matches, verifyErr := h.Verify(ctx, phc, password)
	if verifyErr != nil || !matches {
		t.Fatal("changed password bytes")
	}
	trimmedMatches, trimmedErr := h.Verify(ctx, phc, []byte(strings.TrimSpace(string(password))))
	if trimmedErr != nil || trimmedMatches {
		t.Fatal("trimmed password")
	}
	for _, password := range [][]byte{[]byte(strings.Repeat("a", 7)), []byte(strings.Repeat("a", 1025)), []byte(strings.Repeat("😀", 1024) + "a"), {255}} {
		_, invalidErr := h.Hash(ctx, password)
		if invalidErr == nil {
			t.Fatal("invalid new password accepted")
		}
	}
	calls := 0
	h.verify = func(string, string) (bool, error) {
		calls++

		return false, nil
	}
	_, syntaxErr := h.Verify(ctx, dummyPHC, []byte{255})
	if syntaxErr == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if calls != 0 {
		t.Fatal("invalid input reached KDF")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, hashErr := h.Hash(canceled, []byte("hello world password"))
	if !errors.Is(hashErr, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	_, canceledErr := h.Verify(canceled, dummyPHC, []byte("hello"))
	if !errors.Is(canceledErr, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

// Absent-user work has the same KDF profile without returning authentication.
func TestVerifyDummy(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher()
	ctx := t.Context()
	err := h.VerifyDummy(ctx, []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	err = h.VerifyDummy(canceled, []byte("password"))
	if !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	calls := 0
	h.verify = func(password, phc string) (bool, error) {
		calls++
		if password != "password" || phc != dummyPHC {
			t.Fatal("wrong dummy inputs")
		}

		return true, nil
	}
	err = h.VerifyDummy(ctx, []byte("password"))
	if err != nil || calls != 1 {
		t.Fatal("dummy work failure", err)
	}
	_, emptyErr := h.Verify(ctx, "", []byte("password"))
	if emptyErr == nil || calls != 1 {
		t.Fatal("empty PHC bypass")
	}
}
