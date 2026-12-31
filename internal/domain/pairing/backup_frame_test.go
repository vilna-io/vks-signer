package pairing_test

import (
	"strings"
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

// A try abort is keyed by its account and attempt and takes its turn by its
// account: it names no round and no vault version, and a repeated abort of
// the same attempt replaces the waiting one.
func TestATryAbortIsKeyedByItsAttemptAndTakesItsTurnByItsAccount(t *testing.T) {
	t.Parallel()

	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))
	attempt := ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000031"))
	otherAttempt := ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000032"))

	abortOf := func(attemptID ids.AttemptID, manifestHash string) pairing.BackupFrame {
		return pairing.BackupFrame{
			Class: pairing.BackupClassTryAbort, AccountID: account,
			Abort: &pairing.CeremonyAbort{AttemptID: attemptID, AccountID: account, AccountManifestHash: manifestHash},
		}
	}

	frame := abortOf(attempt, "sha256:one")
	require.Equal(t,
		pairing.BackupKey("try_abort:0190a0b1-0000-7000-8000-000000000001:0190a0b1-0000-7000-8000-000000000031"),
		frame.Key())
	require.Equal(t, "account:0190a0b1-0000-7000-8000-000000000001", frame.Turn())

	require.Equal(t, frame.Key(), abortOf(attempt, "sha256:two").Key(),
		"an abort of the same attempt takes a second place in the queue")
	require.NotEqual(t, frame.Key(), abortOf(otherAttempt, "sha256:one").Key())

	round := pairing.BackupFrame{Class: pairing.BackupClassRoundStart, AccountID: account, VaultHash: "sha256:version"}
	require.Equal(t, "sha256:version", round.Turn(), "a round frame does not take its turn by its version")

	var bare pairing.BackupFrame

	bare.Class = pairing.BackupClassTryAbort
	require.NotPanics(t, func() { _ = bare.Key() })
}

// Every declared class has a key and a turn of its own: a class this build
// declares and Key or Turn does not handle falls to the shape of an
// undeclared class, which this test refuses. An undeclared class is keyed
// and served apart, without a panic.
func TestEveryBackupClassHasAKeyAndATurnOfItsOwn(t *testing.T) {
	t.Parallel()

	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))
	round := ids.RoundID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000011"))
	abort := &pairing.CeremonyAbort{
		AttemptID: ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000031")), AccountID: account,
	}

	keys := map[pairing.BackupKey]pairing.BackupClass{}

	for _, class := range pairing.BackupClassValues() {
		frame := pairing.BackupFrame{
			Class: class, AccountID: account, RoundID: round, VaultHash: "sha256:version", Abort: abort,
		}

		key := frame.Key()
		require.NotEmptyf(t, key, "%s has no key", class)
		require.Falsef(t, strings.HasPrefix(string(key), pairing.InvalidBackupKeyClass+":"),
			"%s is keyed as a class this build does not declare", class)

		other, taken := keys[key]
		require.Falsef(t, taken, "%s shares its key with %s", class, other)
		keys[key] = class

		require.NotEmptyf(t, frame.Turn(), "%s has no turn", class)
		require.NotEqualf(t, pairing.InvalidBackupKeyClass, frame.Turn(),
			"%s takes the turn of a class this build does not declare", class)
	}

	undeclared := pairing.BackupFrame{Class: pairing.BackupClass("later_class"), AccountID: account, RoundID: round}
	require.NotPanics(t, func() { _, _ = undeclared.Key(), undeclared.Turn() })
	require.True(t, strings.HasPrefix(string(undeclared.Key()), pairing.InvalidBackupKeyClass+":"))
	require.Equal(t, pairing.InvalidBackupKeyClass, undeclared.Turn())
}

// Every declared class belongs to one group, the one the session's gates and
// log budgets read; a class this build does not declare belongs to none.
func TestEveryBackupClassBelongsToOneGroup(t *testing.T) {
	t.Parallel()

	want := map[pairing.BackupClass]pairing.BackupGroup{
		pairing.BackupClassRoundStart:   pairing.BackupGroupRound,
		pairing.BackupClassShareBackups: pairing.BackupGroupRound,
		pairing.BackupClassRoundResult:  pairing.BackupGroupRound,
		pairing.BackupClassTryAbort:     pairing.BackupGroupTryAbort,
	}
	require.Len(t, want, len(pairing.BackupClassValues()))

	for _, class := range pairing.BackupClassValues() {
		require.Equal(t, want[class], class.Group(), class.String())
		require.True(t, class.Group().IsValid(), class.String())
	}

	require.False(t, pairing.BackupClass("undeclared").Group().IsValid())
}
