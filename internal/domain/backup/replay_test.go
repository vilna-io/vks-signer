package backup_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

func TestJudgeReplayCases(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.MustParse("0190a0b1-0000-7000-8000-0000000000a1"))
	signerID := ids.SignerID(uuid.MustParse("0190a0b1-0000-7000-8000-0000000000b1"))
	raisedAt := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

	seen := &backup.SeenKey{
		VaultID:            vaultID,
		SignerID:           signerID,
		Issue:              3,
		PublicKey:          []byte{0x03, 0x01},
		HeldIssues:         []uint64{2, 3},
		Announcement:       backup.Signed{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}},
		RaisedAt:           raisedAt,
		ConflictRecordedAt: null.Null[time.Time]{},
	}

	key := func(issue uint64, public []byte) *artifacts.RecoveryKey {
		return &artifacts.RecoveryKey{
			Version:   artifacts.RecoveryKeyVersion,
			VaultID:   vaultID.UUID(),
			SignerID:  signerID.UUID(),
			Issue:     issue,
			PublicKey: public,
		}
	}

	justBefore := raisedAt.Add(backup.IssueRaiseInterval - time.Millisecond)
	require.Equal(t, raisedAt.Add(11*time.Hour+59*time.Minute+59*time.Second+999*time.Millisecond), justBefore)

	later := raisedAt.Add(48 * time.Hour)
	interval := raisedAt.Add(backup.IssueRaiseInterval)
	month := raisedAt.Add(30 * 24 * time.Hour)
	before := raisedAt.Add(-time.Hour)

	cases := map[string]struct {
		seen *backup.SeenKey
		key  *artifacts.RecoveryKey
		now  time.Time
		want backup.Replay
	}{
		"no row":                         {nil, key(1, []byte{0x03, 0x09}), raisedAt, backup.ReplayFresh},
		"a lower issue":                  {seen, key(2, []byte{0x03, 0x02}), later, backup.ReplayLower},
		"the same issue and key":         {seen, key(3, []byte{0x03, 0x01}), raisedAt, backup.ReplaySame},
		"the same issue, another key":    {seen, key(3, []byte{0x03, 0x02}), later, backup.ReplayOtherKey},
		"a higher issue too soon":        {seen, key(4, []byte{0x03, 0x04}), justBefore, backup.ReplayTooSoon},
		"a higher issue at the interval": {seen, key(4, []byte{0x03, 0x04}), interval, backup.ReplayRaised},
		"a higher issue later":           {seen, key(9, []byte{0x03, 0x04}), month, backup.ReplayRaised},
		"a clock before the row":         {seen, key(4, []byte{0x03, 0x04}), before, backup.ReplayTooSoon},
	}

	for name, tc := range cases {
		require.Equalf(t, tc.want, backup.JudgeReplay(tc.seen, tc.key, tc.now), "%s", name)
	}
}

// The judgement takes whatever a hub put in a frame: it refuses, and never
// panics on, a missing key or a key the row is not about, and never reads
// either as a conflict of the signer's own.
func TestJudgeReplayRefusesWhatItCannotCompare(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.MustParse("0190a0b1-0000-7000-8000-0000000000a1"))
	signerID := ids.SignerID(uuid.MustParse("0190a0b1-0000-7000-8000-0000000000b1"))
	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

	seen := &backup.SeenKey{
		VaultID: vaultID, SignerID: signerID, Issue: 1, PublicKey: []byte{0x01},
		HeldIssues: []uint64{1}, RaisedAt: now.Add(-48 * time.Hour),
	}

	require.Equal(t, backup.ReplayLower, backup.JudgeReplay(nil, nil, now))
	require.Equal(t, backup.ReplayLower, backup.JudgeReplay(seen, nil, now))

	otherVault := &artifacts.RecoveryKey{
		VaultID: uuid.MustParse("0190a0b1-0000-7000-8000-0000000000a2"), SignerID: signerID.UUID(),
		Issue: 2, PublicKey: []byte{0x02},
	}
	require.Equal(t, backup.ReplayLower, backup.JudgeReplay(seen, otherVault, now))

	otherSigner := &artifacts.RecoveryKey{
		VaultID: vaultID.UUID(), SignerID: uuid.MustParse("0190a0b1-0000-7000-8000-0000000000b2"),
		Issue: 2, PublicKey: []byte{0x02},
	}
	require.Equal(t, backup.ReplayLower, backup.JudgeReplay(seen, otherSigner, now))
}
