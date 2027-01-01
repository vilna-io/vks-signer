package mpcattempt_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// The branching of RunChange against a backend that stands in for the
// library: what it is handed, what it returns, and what RunChange does with
// both. A run against the real library is the worker's live test.

// changeBackend answers a change of access with the canned result or error
// and keeps the old share it was handed, to see what became of it.
type changeBackend struct {
	forgingBackend

	mu     sync.Mutex
	result mpc.ChangeAccessResult
	err    error
	old    mpc.Material
	calls  int
}

func (b *changeBackend) ChangeAccess(
	_ context.Context, _ mpc.ChangeAccessRequest, old mpc.Material, _ mpcattempt.Transport,
) (mpc.ChangeAccessResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.old, b.calls = old, b.calls+1

	return b.result, b.err
}

// changeOf is a change of the fixture's account to key epoch 1 from a base
// at key epoch 0, under the fixture's one version, which stands for both the
// base's version and the current one: the backend is a stand-in, and
// nothing here reads the difference. Party 0 stays, holding its active share
// at the base, sealed under its own custodian.
func changeOf(t *testing.T, live *mpcVault, party *mpcParty) mpc.ChangeRun {
	t.Helper()

	manifest := live.account
	manifest.KeyEpoch = 1

	base := &artifacts.AccountCertificate{
		AccountID: live.accountID.UUID(), VaultManifest: live.vault, VaultHash: live.vault.Hash(),
		AccountManifest: live.account, KeyEpoch: 0, PublicKey: bytes.Repeat([]byte{0x04}, 65), Address: "0x0a",
	}

	sealed, err := party.custody.Seal(t.Context(), domainsigner.MaterialBinding{
		AccountID: live.accountID, KeyEpoch: 0, Suite: manifest.Suite,
	}, secret.WrapBuf([]byte("the old share")))
	require.NoError(t, err)

	encoded := sealed.Encode()
	party.bindings.material = &account.Material{
		AccountID: live.accountID, KeyEpoch: 0, State: account.MaterialStateActive, Suite: manifest.Suite,
		SealedBytes: encoded, SealedHash: artifact.Hash(encoded),
	}

	run := live.attempt(account.AttemptKindChange)
	run.KeyEpoch = 1

	return mpc.ChangeRun{
		Attempt: run, Manifest: &manifest, Base: base, OldVersion: live.vault, NewVersion: live.vault,
		Quorum: live.quorum(0, 1), Stays: true,
	}
}

// zeroed reports whether every byte of buf is zero.
func zeroed(buf mpc.Material) bool {
	return buf != nil && !bytes.ContainsFunc(buf.Bytes(), func(r rune) bool { return r != 0 })
}

// A new share whose key is not the base certificate's is refused before
// anything of it is sealed or signed: nothing comes back to store, the run
// fails public_key_mismatch, and the new plaintext share and the old one are
// zeroed.
func TestAHolderWhoseNewKeyDiffersStoresNothing(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	party := live.parties[0]
	run := changeOf(t, live, party)

	newShare := secret.WrapBuf([]byte("the new share"))
	backend := &changeBackend{result: mpc.ChangeAccessResult{
		Material: newShare, PublicKey: bytes.Repeat([]byte{0x05}, 65), OwnPublicShare: []byte{0x02},
		LibrarySessionID: make([]byte, 32),
	}}

	result, release, err := live.executionOver(party, backend).RunChange(t.Context(), run)
	require.NotNil(t, release)
	release()

	require.ErrorIs(t, err, mpc.ErrPublicKeyMismatch)
	require.NotErrorIs(t, err, mpc.ErrLibraryFailed)
	// Compared to a bool: a failing assertion never prints a share.
	returned := result.Material != nil
	require.False(t, returned, "a share of another key came back to be stored")
	require.Empty(t, result.Attestation.Canonical, "a share of another key was attested")
	require.True(t, zeroed(newShare), "the new share was not zeroed")
	require.True(t, zeroed(backend.old), "the old share was not zeroed")
}

// However the library's run ends, the old share the node opened for it is
// zeroed, and the run stays registered for the caller's outcome handling.
func TestTheOldShareIsZeroedWhenTheRunFails(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	party := live.parties[0]
	run := changeOf(t, live, party)

	library := errors.New("the library failed the run")
	backend := &changeBackend{err: errors.Join(mpc.ErrLibraryFailed, library)}

	_, release, err := live.executionOver(party, backend).RunChange(t.Context(), run)
	require.NotNil(t, release)
	release()

	require.ErrorIs(t, err, mpc.ErrLibraryFailed)
	require.Equal(t, 1, backend.calls)
	require.NotNil(t, backend.old, "a holder that stays passed no old share")
	require.True(t, zeroed(backend.old), "the old share was not zeroed")
	require.Equal(t, int64(1), party.attempts.quiesced.Load(), "the run's transport was not quiesced")
}

// The run is registered under its own binding: its attempt, account, the
// run's manifest, its key epoch, its suite and kind change. Envelopes of any
// other run are refused by the relay against it.
func TestAChangeRunIsRegisteredUnderItsOwnBinding(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	party := live.parties[0]
	run := changeOf(t, live, party)
	backend := &changeBackend{err: mpc.ErrLibraryFailed}

	_, release, _ := live.executionOver(party, backend).RunChange(t.Context(), run)
	release()

	taken := party.attempts.taken()
	require.Len(t, taken, 1)
	require.Equal(t, mpc.AttemptBinding{
		AttemptID: run.Attempt.AttemptID, AccountID: live.accountID, AccountManifestHash: run.Manifest.Hash(),
		KeyEpoch: 1, Suite: run.Manifest.Suite, Kind: account.AttemptKindChange,
		ExpiresAtUnixMs: run.Attempt.ExpiresAt.UnixMilli(),
	}, taken[0])
}

// A holder new to the account passes no share, and a run of a version that is
// not the node's current one never reaches the library.
func TestANewHolderPassesNoShareAndALeftVersionRunsNothing(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	party := live.parties[0]
	run := changeOf(t, live, party)
	run.Stays = false
	backend := &changeBackend{err: mpc.ErrLibraryFailed}

	_, release, _ := live.executionOver(party, backend).RunChange(t.Context(), run)
	release()
	require.Nil(t, backend.old, "a holder new to the account passed a share")

	left := changeOf(t, live, party)
	party.bindings.vault.State = vault.StateRejected
	_, release, err := live.executionOver(party, backend).RunChange(t.Context(), left)
	require.Nil(t, release)
	require.ErrorIs(t, err, mpc.ErrVersionLeft)
	require.Equal(t, 1, backend.calls, "a run of a version the node left reached the library")
}
