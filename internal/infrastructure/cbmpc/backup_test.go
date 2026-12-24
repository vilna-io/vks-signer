package cbmpc_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// backupVault is a 2-of-3 layout-1 vault whose holders have real identity
// keys, with one account's key generated over it at test time. Everything a
// share backup needs is built from it at run time: recovery keys from
// GenerateRecoveryKey, announcements signed by the holders' identities and
// key sets from artifacts.NewRecoveryKeySet over those announcements.
type backupVault struct {
	roster     []ids.SignerID
	version    artifacts.VaultManifest
	identities map[ids.SignerID]identity.PrivateKey
	publics    map[ids.SignerID]identity.PublicKey
	accountID  uuid.UUID
	shares     map[ids.SignerID]cbmpc.CreateShareResult
}

// newBackupVault builds the vault and runs its account's key generation.
func newBackupVault(t *testing.T) *backupVault {
	t.Helper()

	roster := []ids.SignerID{ids.NewSignerID(), ids.NewSignerID(), ids.NewSignerID()}
	slices.SortFunc(roster, func(a, b ids.SignerID) int {
		ua, ub := a.UUID(), b.UUID()

		return bytes.Compare(ua[:], ub[:])
	})

	identities := make(map[ids.SignerID]identity.PrivateKey, len(roster))
	publics := make(map[ids.SignerID]identity.PublicKey, len(roster))
	participants := make([]artifacts.Participant, len(roster))
	members := make([]uuid.UUID, len(roster))

	for i, id := range roster {
		public, private, err := identity.Generate(rand.Reader)
		require.NoError(t, err)

		identities[id], publics[id] = private, public
		members[i] = id.UUID()
		participants[i] = artifacts.Participant{
			SignerID:                 id.UUID(),
			Seat:                     "",
			IdentityKeyFingerprint:   public.Fingerprint(),
			EncryptionKeyFingerprint: fingerprintOf(id.UUID(), "encryption"),
		}
	}

	version := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           uuid.Must(uuid.NewV7()),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants:      participants,
		AccessRule:        accessrule.Rule{Required: nil, Optional: members, Threshold: 2},
		CreatedAtUnixMs:   versionCreatedAtUnixMs,
		ExpiresAtUnixMs:   versionExpiresAtUnixMs,
	}
	require.NoError(t, version.Validate())

	return &backupVault{
		roster:     roster,
		version:    version,
		identities: identities,
		publics:    publics,
		accountID:  uuid.Must(uuid.NewV7()),
		shares:     runDKGUnder(t, roster, version),
	}
}

// otherAccount is a second account of the same vault, with keys of its own.
func (v *backupVault) otherAccount(t *testing.T) *backupVault {
	t.Helper()

	other := *v
	other.accountID = uuid.Must(uuid.NewV7())
	other.shares = runDKGUnder(t, v.roster, v.version)

	return &other
}

func (v *backupVault) seat(t *testing.T, id ids.SignerID) string {
	t.Helper()

	seat, ok := v.version.SeatOf(id.UUID())
	require.True(t, ok)

	return seat
}

// keySet generates a fresh recovery key for every holder on backend, has
// each holder announce it under its identity and builds the set the way a
// holder does.
func (v *backupVault) keySet(t *testing.T, backend *cbmpc.Backend) artifacts.RecoveryKeySet {
	t.Helper()

	return v.keySetFor(t, backend, v.version)
}

// keySetFor is keySet for another version of the same vault and holders.
func (v *backupVault) keySetFor(
	t *testing.T, backend *cbmpc.Backend, version artifacts.VaultManifest,
) artifacts.RecoveryKeySet {
	t.Helper()

	keys := make([]artifacts.AttributedRecoveryKey, 0, len(v.roster))

	for _, id := range v.roster {
		public, private, err := backend.GenerateRecoveryKey(t.Context())
		require.NoError(t, err)
		t.Cleanup(private.Zero)

		key, err := artifacts.NewRecoveryKey(v.identities[id], artifacts.RecoveryKey{
			Version:           0,
			VaultID:           version.VaultID,
			SignerID:          id.UUID(),
			Issue:             1,
			PublicKey:         public,
			HeldIssues:        []uint64{1},
			CreatedAtUnixMs:   versionCreatedAtUnixMs,
			IdentitySignature: nil,
		})
		require.NoError(t, err)

		keys = append(keys, artifacts.AttributedRecoveryKey{Key: key, IdentityPublicKey: v.publics[id]})
	}

	set, err := artifacts.NewRecoveryKeySet(version, keys)
	require.NoError(t, err)

	return *set
}

func (v *backupVault) label(t *testing.T, id ids.SignerID, set artifacts.RecoveryKeySet) string {
	t.Helper()

	label, err := artifacts.BackupLabel(v.version.VaultID, v.accountID, v.seat(t, id), v.version.Hash(), set.Hash())
	require.NoError(t, err)

	return label
}

// backupCopy is one holder's encrypted copy and everything it was made under.
type backupCopy struct {
	holder ids.SignerID
	set    artifacts.RecoveryKeySet
	label  string
	share  mpc.EncryptedShare
}

// encrypt has holder encrypt its share to set on backend.
func (v *backupVault) encrypt(
	t *testing.T, backend *cbmpc.Backend, holder ids.SignerID, set artifacts.RecoveryKeySet,
) backupCopy {
	t.Helper()

	label := v.label(t, holder, set)

	share, err := backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: v.version, KeySet: set},
		Label:  label,
	}, v.shares[holder].Material)
	require.NoError(t, err)

	return backupCopy{holder: holder, set: set, label: label, share: share}
}

// verifyRequest is what another holder checks the copy against.
func (v *backupVault) verifyRequest(made backupCopy) mpc.VerifyShareRequest {
	return mpc.VerifyShareRequest{
		Leaves:           mpc.BackupLeaves{Version: v.version, KeySet: made.set},
		Label:            made.label,
		OwnPublicShare:   made.share.OwnPublicShare,
		PublicShare:      made.share.PublicShare,
		AccountPublicKey: v.shares[made.holder].PublicKey,
		Ciphertext:       made.share.Ciphertext,
	}
}

// countingBackend is a backend that counts the library calls it lets through.
func countingBackend() (*cbmpc.Backend, *atomic.Int64) {
	var calls atomic.Int64

	backend := cbmpc.NewObserved(cbmpc.Observer{
		Waiting:  nil,
		Held:     func(_ context.Context) { calls.Add(1) },
		Released: nil,
		Scalar:   nil,
	})

	return backend, &calls
}

func TestAnEncryptedShareVerifiesForItsOwnPublicShare(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	backend := cbmpc.New()
	holder := vault.roster[0]
	made := vault.encrypt(t, backend, holder, vault.keySet(t, backend))

	own, err := backend.OwnPublicShare(t.Context(), vault.shares[holder].Material)
	require.NoError(t, err)
	require.Len(t, made.share.OwnPublicShare, 33)
	require.Equal(t, own, made.share.OwnPublicShare)

	// Another holder's backend checks it, as another signer process would.
	require.NoError(t, cbmpc.New().VerifyShare(t.Context(), vault.verifyRequest(made)))
}

func TestVerifyRefusesAnotherLabelAnotherShareOrAnotherKey(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	backend := cbmpc.New()
	holder, neighbour := vault.roster[0], vault.roster[1]
	set := vault.keySet(t, backend)
	made := vault.encrypt(t, backend, holder, set)
	neighbours := vault.encrypt(t, backend, neighbour, set)
	other := vault.otherAccount(t)

	// A later round of the same account encrypts to a key set of its own.
	laterRound := vault.encrypt(t, backend, holder, vault.keySet(t, backend))

	cases := map[string]func(req *mpc.VerifyShareRequest){
		"the label of another seat": func(req *mpc.VerifyShareRequest) {
			req.Label = vault.label(t, neighbour, set)
		},
		"the own public share of another seat": func(req *mpc.VerifyShareRequest) {
			req.OwnPublicShare = neighbours.share.OwnPublicShare
		},
		"the key of another account": func(req *mpc.VerifyShareRequest) {
			req.AccountPublicKey = other.shares[holder].PublicKey
		},
		"the ciphertext of another round": func(req *mpc.VerifyShareRequest) {
			req.Ciphertext = laterRound.share.Ciphertext
		},
	}

	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := vault.verifyRequest(made)
			change(&req)

			err := cbmpc.New().VerifyShare(t.Context(), req)
			require.ErrorIs(t, err, mpc.ErrShareRefused)
		})
	}
}

func TestEncryptRefusesMaterialOfAnotherVersion(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	holder := vault.roster[0]

	// The same holders under another rule: another version of the vault.
	members := vault.version.ParticipantIDs()
	another := vault.version
	another.AccessRule = accessrule.Rule{Required: members[:1], Optional: members[1:], Threshold: 1}
	require.NoError(t, another.Validate())

	set := vault.keySetFor(t, cbmpc.New(), another)
	backend, calls := countingBackend()

	_, err := backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: another, KeySet: set},
		Label:  vault.label(t, holder, set),
	}, vault.shares[holder].Material)

	require.ErrorIs(t, err, mpc.ErrManifestMismatch)
	require.Zero(t, calls.Load(), "the library was called for material of another version")
}

// Key material whose framing names the version but whose key blob the
// library cannot read is this signer's own fault: the encryption fails with
// an error that is no verdict about the recovery keys it was handed.
func TestAnUnreadableOwnKeyBlobIsNoRefusalOfTheKeys(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	holder := vault.roster[0]
	set := vault.keySet(t, cbmpc.New())
	broken := secret.WrapBuf([]byte(framedUnder(vault.version.AccessRule, randomBytes(t, 64))))
	t.Cleanup(broken.Zero)

	_, err := cbmpc.New().EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: vault.version, KeySet: set},
		Label:  vault.label(t, holder, set),
	}, broken)

	require.Error(t, err)
	require.NotErrorIs(t, err, mpc.ErrShareRefused)
}

func TestEncryptRefusesAKeySetThatDoesNotCoverTheSeats(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	holder := vault.roster[0]
	set := vault.keySet(t, cbmpc.New())

	cases := map[string]func(set *artifacts.RecoveryKeySet){
		"a seat without a key": func(set *artifacts.RecoveryKeySet) {
			set.Entries = set.Entries[1:]
		},
		"a key for a seat the version does not have": func(set *artifacts.RecoveryKeySet) {
			set.Entries[0].Seat = ids.PartyName(ids.NewSignerID())
		},
		"one seat named twice": func(set *artifacts.RecoveryKeySet) {
			set.Entries[1].Seat = set.Entries[0].Seat
		},
		"a set for another version": func(set *artifacts.RecoveryKeySet) {
			set.VaultHash = artifacts.VaultManifest{}.Hash()
		},
	}

	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			broken := set
			broken.Entries = slices.Clone(set.Entries)
			change(&broken)

			backend, calls := countingBackend()

			_, err := backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
				Leaves: mpc.BackupLeaves{Version: vault.version, KeySet: broken},
				Label:  vault.label(t, holder, set),
			}, vault.shares[holder].Material)

			require.ErrorIs(t, err, cbmpc.ErrInvalidAccess)
			require.NotErrorIs(t, err, mpc.ErrShareRefused)
			require.Zero(t, calls.Load(), "the library was called for a key set that does not cover the seats")
		})
	}
}

func TestTheDetachedScalarIsZeroed(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	holder := vault.roster[0]
	set := vault.keySet(t, cbmpc.New())

	var (
		seen     []byte
		liveCopy []byte
	)

	backend := cbmpc.NewObserved(cbmpc.Observer{
		Waiting:  nil,
		Held:     nil,
		Released: nil,
		Scalar: func(scalar []byte) {
			seen = scalar
			liveCopy = bytes.Clone(scalar)
		},
	})

	_, err := backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: vault.version, KeySet: set},
		Label:  vault.label(t, holder, set),
	}, vault.shares[holder].Material)
	require.NoError(t, err)

	defer clear(liveCopy)

	require.NotEmpty(t, seen, "the scalar was never shown to the observer")
	require.True(t, slices.ContainsFunc(liveCopy, func(b byte) bool { return b != 0 }),
		"the observer saw a scalar that was already zero")
	require.True(t, isZero(seen), "the detached scalar outlived EncryptShare")
}

func isZero(b []byte) bool {
	return !slices.ContainsFunc(b, func(c byte) bool { return c != 0 })
}
