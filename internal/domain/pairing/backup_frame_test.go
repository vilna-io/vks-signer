package pairing_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// What a frame renders for a log line names its class, account and attempt
// and nothing else the hub chose: not the manifest hash its abort carries.
func TestBackupFrameStringCarriesNoBytes(t *testing.T) {
	t.Parallel()

	secret := "hub-chosen-text"
	account := ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000001"))
	frame := pairing.BackupFrame{
		Class:     pairing.BackupClassTryAbort,
		AccountID: account,
		Abort: &pairing.CeremonyAbort{
			AttemptID:           ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000031")),
			AccountID:           account,
			AccountManifestHash: secret,
		},
	}

	rendered := frame.String()
	require.NotContains(t, rendered, secret)

	for _, part := range []string{
		"try_abort", "0190a0b1-0000-7000-8000-000000000001", "0190a0b1-0000-7000-8000-000000000031",
	} {
		require.Containsf(t, rendered, part, "the rendering does not say %s", part)
	}

	var zero pairing.BackupFrame
	require.NotPanics(t, func() { _ = zero.String() })
	require.Contains(t, zero.String(), "backup invalid")
}

// A try abort is keyed by its account and attempt and takes its turn by its
// account: it names no vault version, and a repeated abort of the same
// attempt replaces the waiting one.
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
	abort := &pairing.CeremonyAbort{
		AttemptID: ids.AttemptID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000031")), AccountID: account,
	}

	keys := map[pairing.BackupKey]pairing.BackupClass{}

	for _, class := range pairing.BackupClassValues() {
		frame := pairing.BackupFrame{Class: class, AccountID: account, Abort: abort}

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

	undeclared := pairing.BackupFrame{Class: pairing.BackupClass("later_class"), AccountID: account, Abort: abort}
	require.NotPanics(t, func() { _, _ = undeclared.Key(), undeclared.Turn() })
	require.True(t, strings.HasPrefix(string(undeclared.Key()), pairing.InvalidBackupKeyClass+":"))
	require.Equal(t, pairing.InvalidBackupKeyClass, undeclared.Turn())
}
