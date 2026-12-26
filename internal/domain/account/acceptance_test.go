package account_test

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

// The node signs one acceptance per account and key epoch, and only above its
// mark; at the mark it sends the acceptance it stored again, and it refuses
// another certificate at the mark or any epoch below it.
func TestJudgeAcceptance(t *testing.T) {
	t.Parallel()

	const (
		hashAtZero  = "sha256:h0"
		otherHash   = "sha256:h1"
		hashAtThree = "sha256:h3"
	)

	atZero := &account.Acceptance{KeyEpoch: 0, CertificateHash: hashAtZero}
	atThree := &account.Acceptance{KeyEpoch: 3, CertificateHash: hashAtThree}

	tests := []struct {
		name     string
		stored   *account.Acceptance
		keyEpoch uint64
		hash     string
		want     account.AcceptanceVerdict
	}{
		{"no row signs", nil, 0, hashAtZero, account.AcceptanceVerdictSign},
		{"the stored certificate at the mark is sent again", atZero, 0, hashAtZero, account.AcceptanceVerdictResend},
		{"another certificate at the mark is refused", atZero, 0, otherHash, account.AcceptanceVerdictRefuse},
		{"an epoch above the mark signs", atZero, 1, otherHash, account.AcceptanceVerdictSign},
		{"an epoch below the mark is refused", atThree, 2, otherHash, account.AcceptanceVerdictRefuse},
		{
			"the stored certificate at a later mark is sent again",
			atThree,
			3,
			hashAtThree,
			account.AcceptanceVerdictResend,
		},
		{"another certificate at a later mark is refused", atThree, 3, otherHash, account.AcceptanceVerdictRefuse},
		{"the next epoch signs", atThree, 4, otherHash, account.AcceptanceVerdictSign},
		// The window above the mark is the transfer rule's, not this one's.
		{"the greatest epoch signs", atThree, math.MaxUint64, otherHash, account.AcceptanceVerdictSign},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, account.JudgeAcceptance(tc.stored, tc.keyEpoch, tc.hash))
		})
	}
}
