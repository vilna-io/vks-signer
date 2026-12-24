package pairing_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

func TestBackupFrameKeyIsPerRoundAndClass(t *testing.T) {
	t.Parallel()

	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))
	otherAccount := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000002"))
	round := ids.RoundID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000011"))
	otherRound := ids.RoundID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000012"))

	frame := pairing.BackupFrame{Class: pairing.BackupClassRoundStart, AccountID: account, RoundID: round}
	require.Equal(t,
		pairing.BackupKey("round_start:0190a0b1-0000-7000-8000-000000000001:0190a0b1-0000-7000-8000-000000000011"),
		frame.Key())

	// What the frame carries besides its class, account and round is not part
	// of its key: a repeated frame replaces the queued one.
	repeated := frame
	repeated.VaultHash = "sha256:other"
	repeated.RecoveryKeys = []pairing.SignedArtifact{{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}}}
	require.Equal(t, frame.Key(), repeated.Key())

	keys := map[pairing.BackupKey]struct{}{frame.Key(): {}}

	for _, other := range []pairing.BackupFrame{
		{Class: pairing.BackupClassShareBackups, AccountID: account, RoundID: round},
		{Class: pairing.BackupClassRoundResult, AccountID: account, RoundID: round},
		{Class: pairing.BackupClassRoundStart, AccountID: otherAccount, RoundID: round},
		{Class: pairing.BackupClassRoundStart, AccountID: account, RoundID: otherRound},
	} {
		_, taken := keys[other.Key()]
		require.Falsef(t, taken, "%s shares a key with another frame", other)
		keys[other.Key()] = struct{}{}
	}
}

func TestBackupFrameStringCarriesNoBytes(t *testing.T) {
	t.Parallel()

	secret := "hub-chosen-text"
	frame := pairing.BackupFrame{
		Class:        pairing.BackupClassRoundStart,
		AccountID:    ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001")),
		RoundID:      ids.RoundID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000011")),
		VaultHash:    secret,
		VaultID:      ids.VaultID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000021")),
		KeySetHash:   secret,
		RecoveryKeys: []pairing.SignedArtifact{{Canonical: []byte(secret), IdentitySignature: []byte(secret)}},
		Certificate: &pairing.CertificateFrame{
			Canonical:   []byte(secret),
			Acceptances: []pairing.SignedArtifact{{Canonical: []byte(secret), IdentitySignature: []byte(secret)}},
		},
		Backups: []pairing.SignedArtifact{
			{Canonical: []byte(secret), IdentitySignature: []byte(secret)},
			{Canonical: []byte(secret), IdentitySignature: []byte(secret)},
		},
		Attestations: []pairing.SignedBackupAttestation{
			{Canonical: []byte(secret), IdentitySignature: []byte(secret), IdentityPublicKey: []byte(secret)},
		},
	}

	rendered := frame.String()
	require.NotContains(t, rendered, secret)

	for _, part := range []string{
		"round_start",
		"0190a0b1-0000-7000-8000-000000000001",
		"0190a0b1-0000-7000-8000-000000000011",
		"0190a0b1-0000-7000-8000-000000000021",
		"recovery_keys=1", "certificate=yes", "acceptances=1", "backups=2", "attestations=1",
	} {
		require.Containsf(t, rendered, part, "the rendering does not say %s", part)
	}

	var zero pairing.BackupFrame
	require.NotPanics(t, func() { _ = zero.String() })
	require.Contains(t, zero.String(), "certificate=no")
}
