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
			Request: &pairing.RestoreRequest{AttemptID: abort.AttemptID, Seat: "urn:vks:seat:one"},
			Bundle:  &pairing.RestoreBundle{AttemptID: abort.AttemptID},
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

// A restore request is keyed by its account, attempt and seat: the requests
// for two seats of one try are two pieces of work, and a repeated request for
// one seat replaces the waiting one. A bundle is keyed by its account and
// attempt. Both take their turn by their account, never by a vault version
// a round frame could name.
func TestRestoreFramesHaveTheirOwnKeys(t *testing.T) {
	t.Parallel()

	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))
	attempt := ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000031"))
	otherAttempt := ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000032"))
	seat := "urn:vks:seat:0190a0b1-0000-7000-8000-0000000000a1"
	otherSeat := "urn:vks:seat:0190a0b1-0000-7000-8000-0000000000a2"

	requestFor := func(attemptID ids.AttemptID, seat, backupHash string) pairing.BackupFrame {
		return pairing.BackupFrame{
			Class:     pairing.BackupClassRestoreRequest,
			AccountID: account,
			Request: &pairing.RestoreRequest{
				AccountID:  account,
				AttemptID:  attemptID,
				Seat:       seat,
				BackupHash: backupHash,
			},
		}
	}

	request := requestFor(attempt, seat, "sha256:one")
	require.Equal(t, pairing.BackupKey("restore_request:0190a0b1-0000-7000-8000-000000000001:"+
		"0190a0b1-0000-7000-8000-000000000031:"+seat), request.Key())
	require.Equal(t, request.Key(), requestFor(attempt, seat, "sha256:two").Key(),
		"a repeated request for one seat takes a second place in the queue")
	require.NotEqual(t, request.Key(), requestFor(attempt, otherSeat, "sha256:one").Key(),
		"two seats of one try share a key")
	require.NotEqual(t, request.Key(), requestFor(otherAttempt, seat, "sha256:one").Key())

	bundleOf := func(attemptID ids.AttemptID, parts int) pairing.BackupFrame {
		return pairing.BackupFrame{
			Class:     pairing.BackupClassRestoreBundle,
			AccountID: account,
			Bundle: &pairing.RestoreBundle{
				AccountID: account,
				AttemptID: attemptID,
				Parts:     make([]pairing.SignedArtifact, parts),
			},
		}
	}

	bundle := bundleOf(attempt, 2)
	require.Equal(t, pairing.BackupKey("restore_bundle:0190a0b1-0000-7000-8000-000000000001:"+
		"0190a0b1-0000-7000-8000-000000000031"), bundle.Key())
	require.Equal(t, bundle.Key(), bundleOf(attempt, 3).Key(), "a repeated bundle takes a second place in the queue")
	require.NotEqual(t, bundle.Key(), bundleOf(otherAttempt, 2).Key())

	for _, frame := range []pairing.BackupFrame{request, bundle} {
		require.Equal(t, "account:0190a0b1-0000-7000-8000-000000000001", frame.Turn())
	}

	round := pairing.BackupFrame{
		Class: pairing.BackupClassRoundStart, AccountID: account,
		VaultHash: "account:0190a0b1-0000-7000-8000-000000000001",
	}
	require.Equal(t, round.VaultHash, round.Turn())

	for _, class := range []pairing.BackupClass{pairing.BackupClassRestoreRequest, pairing.BackupClassRestoreBundle} {
		bare := pairing.BackupFrame{Class: class, AccountID: account}
		require.NotPanics(t, func() { _, _, _ = bare.Key(), bare.Turn(), bare.String() })
	}
}

// A restore frame's log line names its class, its account and attempt and
// how many parts it carries, and nothing the hub chose beyond those ids: no
// seat, no hash, no manifest and no artifact byte.
func TestARestoreFrameNamesNoByteInItsLogLine(t *testing.T) {
	t.Parallel()

	secret := "hub-chosen-text"
	seat := "urn:vks:seat:0190a0b1-0000-7000-8000-0000000000a1"
	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))
	attempt := ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000031"))
	signed := pairing.SignedArtifact{Canonical: []byte(secret), IdentitySignature: []byte(secret)}
	certificate := &pairing.CertificateFrame{Canonical: []byte(secret), Acceptances: []pairing.SignedArtifact{signed}}

	for _, frame := range []pairing.BackupFrame{
		{
			Class: pairing.BackupClassRestoreRequest, AccountID: account,
			Request: &pairing.RestoreRequest{
				AccountID: account, AttemptID: attempt, Manifest: []byte(secret), Seat: seat,
				BackupHash: "sha256:" + secret, Certificate: certificate,
			},
		},
		{
			Class: pairing.BackupClassRestoreBundle, AccountID: account,
			Bundle: &pairing.RestoreBundle{
				AccountID: account, AttemptID: attempt, Manifest: []byte(secret), Certificate: *certificate,
				Backup: signed, Parts: []pairing.SignedArtifact{signed, signed}, RecoveryKeys: []pairing.SignedArtifact{signed},
			},
		},
	} {
		rendered := frame.String()
		require.NotContains(t, rendered, secret)
		require.NotContains(t, rendered, seat)
		require.Contains(t, rendered, string(frame.Class))
		require.Contains(t, rendered, "account=0190a0b1-0000-7000-8000-000000000001")
		require.Contains(t, rendered, "attempt=0190a0b1-0000-7000-8000-000000000031")
	}

	request := pairing.BackupFrame{
		Class:   pairing.BackupClassRestoreRequest,
		Request: &pairing.RestoreRequest{Certificate: certificate},
	}
	for _, part := range []string{"certificate=yes", "acceptances=1", "recovery_keys=0", "backups=0", "parts=0"} {
		require.Contains(t, request.String(), part)
	}

	bare := pairing.BackupFrame{Class: pairing.BackupClassRestoreRequest, Request: &pairing.RestoreRequest{}}
	require.Contains(t, bare.String(), "certificate=no")

	bundle := pairing.BackupFrame{
		Class: pairing.BackupClassRestoreBundle,
		Bundle: &pairing.RestoreBundle{
			Certificate: *certificate, Backup: signed, Parts: []pairing.SignedArtifact{signed, signed},
			RecoveryKeys: []pairing.SignedArtifact{signed, signed, signed},
		},
	}
	for _, part := range []string{"certificate=yes", "acceptances=1", "recovery_keys=3", "backups=1", "parts=2"} {
		require.Contains(t, bundle.String(), part)
	}
}

// An inventory request is keyed by its vault and account, whatever else the
// frame carries, so a repeated request for one account waits once; it takes
// its turn by its vault, under a prefix no round frame's vault version and no
// restore frame's account turn can take.
func TestAnInventoryRequestHasItsOwnKeyAndTurn(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000041"))
	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))

	frame := pairing.BackupFrame{Class: pairing.BackupClassInventoryRequest, VaultID: vaultID, AccountID: account}
	require.Equal(t, pairing.BackupKey(
		"inventory_request:0190a0b1-0000-7000-8000-000000000041:0190a0b1-0000-7000-8000-000000000001"), frame.Key())
	require.Equal(t, "vault:0190a0b1-0000-7000-8000-000000000041", frame.Turn())

	repeated := frame
	repeated.RoundID = ids.RoundID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000011"))
	repeated.VaultHash = "sha256:version"
	require.Equal(t, frame.Key(), repeated.Key(), "a field outside the vault and account changed the key")
	require.Equal(t, frame.Turn(), repeated.Turn())

	otherAccount := frame
	otherAccount.AccountID = ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000002"))
	require.NotEqual(t, frame.Key(), otherAccount.Key())
	require.Equal(t, frame.Turn(), otherAccount.Turn(), "two accounts of one vault took two turns")

	otherVault := frame
	otherVault.VaultID = ids.VaultID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000042"))
	require.NotEqual(t, frame.Key(), otherVault.Key())
	require.NotEqual(t, frame.Turn(), otherVault.Turn())

	// A round frame whose vault hash, or a restore frame whose account, spells
	// the inventory's turn still takes another one.
	round := pairing.BackupFrame{Class: pairing.BackupClassRoundStart, VaultHash: vaultID.String()}
	restore := pairing.BackupFrame{
		Class: pairing.BackupClassRestoreBundle, AccountID: ids.AccountID(vaultID.UUID()),
		Bundle: &pairing.RestoreBundle{AccountID: ids.AccountID(vaultID.UUID())},
	}
	require.NotEqual(t, frame.Turn(), round.Turn())
	require.NotEqual(t, frame.Turn(), restore.Turn())
}

// Every declared class belongs to one group, the one the session's gates and
// log budgets read; a class this build does not declare belongs to none.
func TestEveryBackupClassBelongsToOneGroup(t *testing.T) {
	t.Parallel()

	want := map[pairing.BackupClass]pairing.BackupGroup{
		pairing.BackupClassRoundStart:       pairing.BackupGroupRound,
		pairing.BackupClassShareBackups:     pairing.BackupGroupRound,
		pairing.BackupClassRoundResult:      pairing.BackupGroupRound,
		pairing.BackupClassTryAbort:         pairing.BackupGroupTryAbort,
		pairing.BackupClassRestoreRequest:   pairing.BackupGroupRestore,
		pairing.BackupClassRestoreBundle:    pairing.BackupGroupRestore,
		pairing.BackupClassInventoryRequest: pairing.BackupGroupInventory,
	}
	require.Len(t, want, len(pairing.BackupClassValues()))

	for _, class := range pairing.BackupClassValues() {
		require.Equal(t, want[class], class.Group(), class.String())
		require.True(t, class.Group().IsValid(), class.String())
	}

	require.False(t, pairing.BackupClass("undeclared").Group().IsValid())
}
