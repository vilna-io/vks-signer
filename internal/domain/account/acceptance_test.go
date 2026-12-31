package account_test

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
)

// The node signs one acceptance per account and key epoch, and only above its
// floor; a row it stores at the epoch decides first: the acceptance it
// stored there is sent again, and another certificate, or one it stored
// without accepting, is refused.
func TestJudgeAcceptance(t *testing.T) {
	t.Parallel()

	const (
		hash      = "sha256:h3"
		otherHash = "sha256:h1"
	)

	accepted := &account.CertificateRow{
		KeyEpoch: 3, CertificateHash: hash, Acceptance: &account.SignedBytes{Bytes: []byte{0x01}, Hash: "sha256:a"},
	}
	unaccepted := &account.CertificateRow{KeyEpoch: 3, CertificateHash: hash, File: []byte{0x01}}
	none := null.Null[uint64]{}
	three := null.From[uint64](3)

	tests := []struct {
		name     string
		stored   *account.CertificateRow
		floor    null.Null[uint64]
		keyEpoch uint64
		hash     string
		want     account.AcceptanceVerdict
	}{
		{"nothing accepted signs", nil, none, 0, hash, account.AcceptanceVerdictSign},
		{"the accepted certificate is sent again", accepted, three, 3, hash, account.AcceptanceVerdictResend},
		{
			"another certificate at an accepted epoch is refused",
			accepted,
			three,
			3,
			otherHash,
			account.AcceptanceVerdictRefuse,
		},
		{
			"a certificate stored without an acceptance is refused",
			unaccepted,
			none,
			3,
			hash,
			account.AcceptanceVerdictRefuse,
		},
		{"an epoch below the floor is refused", nil, three, 2, otherHash, account.AcceptanceVerdictRefuse},
		{"the floor without its row is refused", nil, three, 3, hash, account.AcceptanceVerdictRefuse},
		{"the next epoch signs", nil, three, 4, otherHash, account.AcceptanceVerdictSign},
		// How far above the floor an epoch may lie is not this rule's to bound.
		{"the greatest epoch signs", nil, three, math.MaxUint64, otherHash, account.AcceptanceVerdictSign},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, account.JudgeAcceptance(tc.stored, tc.floor, tc.keyEpoch, tc.hash))
		})
	}
}

// The signed acceptance with the longest values a certificate the core
// verifies can carry, encoded as the node stores it, fits the bound the
// certificate row holds it to.
func TestTheLargestAcceptanceFits(t *testing.T) {
	t.Parallel()

	longestHash := "sha256:" + string(bytes.Repeat([]byte{'f'}, 64))
	acceptance := artifacts.CertificateAcceptance{
		Version: artifacts.CertificateAcceptanceVersion, SignerID: uuid.Max, AccountID: uuid.Max,
		AccountManifestHash: longestHash, KeyEpoch: math.MaxUint64, CertificateHash: longestHash,
		CreatedAtUnixMs: math.MaxInt64,
	}

	stored := artifact.Signed{
		Canonical: acceptance.Canonical(), IdentitySignature: bytes.Repeat([]byte{0xff}, ed25519.SignatureSize),
	}.Encode()
	require.LessOrEqual(t, len(stored), account.MaxAcceptanceBytes)
}
