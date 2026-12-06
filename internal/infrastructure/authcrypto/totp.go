package authcrypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

type TOTPCodes struct{}

func NewTOTPCodes() *TOTPCodes { return &TOTPCodes{} }
func (*TOTPCodes) GenerateSecret() ([]byte, error) {
	secret := make([]byte, totpSecretBytes)
	_, err := rand.Read(secret)
	if err != nil {
		return nil, werr.Wrapf(err, "generating TOTP secret")
	}

	return secret, nil
}

// MatchStep returns the greatest matching counter. The transaction that
// commits a successful operation owns checking and consuming replay state.
func (*TOTPCodes) MatchStep(secret []byte, code string, now time.Time) (int64, error) {
	if !validCodeSyntax(code) {
		return 0, auth.ErrInvalidInput
	}
	if len(secret) != totpSecretBytes || now.Unix() < 0 {
		return 0, auth.ErrUnauthorized
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	current := now.Unix() / totpPeriod
	matched := int64(-1)
	for step := max(current-1, 0); step <= current+1; step++ {
		expected, err := totp.GenerateCodeCustom(
			encoded,
			time.Unix(step*totpPeriod, 0),
			totp.ValidateOpts{
				Period:    totpPeriod,
				Skew:      0,
				Digits:    otp.DigitsSix,
				Algorithm: otp.AlgorithmSHA1,
				Encoder:   otp.EncoderDefault,
			},
		)
		if err != nil {
			return 0, auth.ErrUnauthorized
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			matched = step
		}
	}
	if matched < 0 {
		return 0, auth.ErrUnauthorized
	}

	return matched, nil
}

// EnrollmentURI delegates otpauth encoding to pquerna with the fixed profile.
func (*TOTPCodes) EnrollmentURI(secret []byte, signerID ids.SignerID, login string) (string, error) {
	if len(secret) != totpSecretBytes || signerID.IsZero() {
		return "", auth.ErrInvalidInput
	}
	_, validationErr := auth.NormalizeLogin(login)
	if validationErr != nil {
		return "", werr.Wrapf(validationErr, "validating enrollment login")
	}
	key, err := totp.Generate(
		totp.GenerateOpts{
			Issuer:      "VKS Signer",
			AccountName: login + "@" + signerID.String(),
			Period:      totpPeriod,
			Secret:      secret,
			SecretSize:  totpSecretBytes,
			Digits:      otp.DigitsSix,
			Algorithm:   otp.AlgorithmSHA1,
			Rand:        rand.Reader,
		},
	)
	if err != nil {
		return "", werr.Wrapf(err, "encoding TOTP enrollment")
	}

	return key.URL(), nil
}

const (
	totpSecretBytes = 20
	totpCodeDigits  = 6
	totpPeriod      = 30
)

func validCodeSyntax(code string) bool {
	if len(code) != totpCodeDigits {
		return false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}

	return true
}
