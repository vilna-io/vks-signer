package cbmpc_test

import (
	"bytes"
	"crypto/rand"
	"slices"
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

// restoreWorld is a vault created in the second layout, each holder on a seat
// of its own, whose first holder lost its share after it made a copy of it.
// The target version hands the lost holder's seat to a newcomer and keeps the
// seat rule. Every key, share and scalar is made at run time; the tests
// compare them and never print one.
type restoreWorld struct {
	holders    []ids.SignerID
	copyOf     artifacts.VaultManifest
	target     artifacts.VaultManifest
	lost       ids.SignerID
	newcomer   ids.SignerID
	accountID  uuid.UUID
	shares     map[ids.SignerID]cbmpc.CreateShareResult
	recovery   map[ids.SignerID]*secret.Buf
	set        artifacts.RecoveryKeySet
	label      string
	made       mpc.EncryptedShare
	identities map[ids.SignerID]identity.PrivateKey
}

// newRestoreWorld builds a vault of holders signers, any threshold of whom
// sign, runs its account's key generation and has the first holder make its
// copy to every holder's recovery key.
func newRestoreWorld(t *testing.T, holders, threshold int) *restoreWorld {
	t.Helper()

	roster := make([]ids.SignerID, holders)
	for i := range roster {
		roster[i] = ids.NewSignerID()
	}

	slices.SortFunc(roster, compareSigners)

	world := &restoreWorld{
		holders:    roster,
		lost:       roster[0],
		newcomer:   ids.NewSignerID(),
		accountID:  uuid.Must(uuid.NewV7()),
		recovery:   make(map[ids.SignerID]*secret.Buf, holders),
		identities: make(map[ids.SignerID]identity.PrivateKey, holders),
	}

	publics := make(map[ids.SignerID]identity.PublicKey, holders)
	participants := make([]artifacts.Participant, holders)
	members := make([]uuid.UUID, holders)

	for i, id := range roster {
		public, private, err := identity.Generate(rand.Reader)
		require.NoError(t, err)

		world.identities[id], publics[id] = private, public
		members[i] = id.UUID()
		participants[i] = artifacts.Participant{
			SignerID:                 id.UUID(),
			Seat:                     artifacts.NewSeat(uuid.Must(uuid.NewV7())),
			IdentityKeyFingerprint:   public.Fingerprint(),
			EncryptionKeyFingerprint: fingerprintOf(id.UUID(), "encryption"),
		}
	}

	world.copyOf = artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           uuid.Must(uuid.NewV7()),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            artifacts.ChangeCreated,
		Participants:      participants,
		AccessRule:        accessrule.Rule{Required: nil, Optional: members, Threshold: threshold}.Canonicalize(),
		CreatedAtUnixMs:   versionCreatedAtUnixMs,
		ExpiresAtUnixMs:   versionExpiresAtUnixMs,
	}
	require.NoError(t, world.copyOf.Validate())

	world.target = world.successor(t)
	world.shares = runDKGUnder(t, roster, world.copyOf)

	keys := make([]artifacts.AttributedRecoveryKey, 0, holders)

	for _, id := range roster {
		public, private, err := cbmpc.New().GenerateRecoveryKey(t.Context())
		require.NoError(t, err)
		t.Cleanup(private.Zero)

		world.recovery[id] = private

		key, err := artifacts.NewRecoveryKey(world.identities[id], artifacts.RecoveryKey{
			Version:           0,
			VaultID:           world.copyOf.VaultID,
			SignerID:          id.UUID(),
			Issue:             1,
			PublicKey:         public,
			HeldIssues:        []uint64{1},
			CreatedAtUnixMs:   versionCreatedAtUnixMs,
			IdentitySignature: nil,
		})
		require.NoError(t, err)

		keys = append(keys, artifacts.AttributedRecoveryKey{Key: key, IdentityPublicKey: publics[id]})
	}

	set, err := artifacts.NewRecoveryKeySet(world.copyOf, keys)
	require.NoError(t, err)

	world.set = *set

	world.label, err = artifacts.BackupLabel(world.copyOf.VaultID, world.accountID, world.seat(t, world.lost),
		world.copyOf.Hash(), world.set.Hash())
	require.NoError(t, err)

	world.made, err = cbmpc.New().EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: world.copyOf, KeySet: world.set},
		Label:  world.label,
	}, world.shares[world.lost].Material)
	require.NoError(t, err)

	return world
}

func compareSigners(a, b ids.SignerID) int {
	ua, ub := a.UUID(), b.UUID()

	return bytes.Compare(ua[:], ub[:])
}

// successor is the version after copyOf with the lost holder's seat given to
// the newcomer, every other seat kept by its holder and the rule kept by seat.
func (w *restoreWorld) successor(t *testing.T) artifacts.VaultManifest {
	t.Helper()

	participants := make([]artifacts.Participant, 0, len(w.copyOf.Participants))

	for _, held := range w.copyOf.Participants {
		if held.SignerID == w.lost.UUID() {
			participants = append(participants, participantOf(w.newcomer.UUID(), held.Seat))

			continue
		}

		participants = append(participants, held)
	}

	slices.SortFunc(participants, func(a, b artifacts.Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})

	optional := make([]uuid.UUID, 0, len(w.copyOf.AccessRule.Optional))

	for _, member := range w.copyOf.AccessRule.Optional {
		if member == w.lost.UUID() {
			member = w.newcomer.UUID()
		}

		optional = append(optional, member)
	}

	next := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           w.copyOf.VaultID,
		Sequence:          1,
		PreviousVaultHash: w.copyOf.Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants:      participants,
		AccessRule: accessrule.Rule{
			Required: nil, Optional: optional, Threshold: w.copyOf.AccessRule.Threshold,
		}.Canonicalize(),
		CreatedAtUnixMs: versionCreatedAtUnixMs,
		ExpiresAtUnixMs: versionExpiresAtUnixMs,
	}
	require.NoError(t, next.Validate())
	require.NoError(t, artifacts.CheckSuccessor(w.copyOf, next))

	return next
}

func (w *restoreWorld) seat(t *testing.T, id ids.SignerID) string {
	t.Helper()

	seat, ok := w.copyOf.SeatOf(id.UUID())
	require.True(t, ok)

	return seat
}

// issuers are the first threshold holders other than the lost one: a set of
// seats the copy's tree accepts.
func (w *restoreWorld) issuers() []ids.SignerID {
	return w.holders[1 : 1+w.copyOf.AccessRule.Threshold]
}

// decryptRequest is what issuer decrypts its part of the copy from.
func (w *restoreWorld) decryptRequest(t *testing.T, issuer ids.SignerID) mpc.DecryptPartRequest {
	t.Helper()

	return mpc.DecryptPartRequest{
		Version:    w.copyOf,
		Leaf:       w.seat(t, issuer),
		Ciphertext: w.made.Ciphertext,
		Label:      w.label,
	}
}

// parts has each of issuers decrypt its part of the copy with its own
// recovery key on a backend of its own, and returns their seats and parts in
// one order. The parts are zeroed when the test ends.
func (w *restoreWorld) parts(t *testing.T, issuers []ids.SignerID) ([]string, []*secret.Buf) {
	t.Helper()

	leaves := make([]string, 0, len(issuers))
	parts := make([]*secret.Buf, 0, len(issuers))

	for _, issuer := range issuers {
		part, err := cbmpc.New().DecryptRestorePart(t.Context(), w.decryptRequest(t, issuer), w.recovery[issuer])
		require.NoError(t, err)
		t.Cleanup(part.Zero)

		leaves = append(leaves, w.seat(t, issuer))
		parts = append(parts, part)
	}

	return leaves, parts
}

// restoreRequest is what the newcomer restores the lost share from.
func (w *restoreWorld) restoreRequest(leaves []string) mpc.RestoreShareRequest {
	return mpc.RestoreShareRequest{
		CopyVersion:      w.copyOf,
		TargetVersion:    w.target,
		Leaves:           leaves,
		Ciphertext:       w.made.Ciphertext,
		Label:            w.label,
		PublicShare:      w.made.PublicShare,
		OwnPublicShare:   w.made.OwnPublicShare,
		AccountPublicKey: w.shares[w.lost].PublicKey,
	}
}

// restore runs the whole restore on backend and returns the material, which
// is zeroed when the test ends.
func (w *restoreWorld) restore(t *testing.T, backend *cbmpc.Backend) cbmpc.Material {
	t.Helper()

	leaves, parts := w.parts(t, w.issuers())

	material, err := backend.RestoreShare(t.Context(), w.restoreRequest(leaves), parts)
	require.NoError(t, err)
	t.Cleanup(material.Zero)

	return material
}

func TestARestoreRebuildsTheLostShare(t *testing.T) {
	t.Parallel()

	for name, shape := range map[string]struct{ holders, threshold int }{
		"two of three":  {holders: 3, threshold: 2},
		"three of five": {holders: 5, threshold: 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			world := newRestoreWorld(t, shape.holders, shape.threshold)
			backend := cbmpc.New()
			restored := world.restore(t, backend)

			own, err := backend.OwnPublicShare(t.Context(), restored)
			require.NoError(t, err)
			require.True(t, bytes.Equal(world.made.OwnPublicShare, own),
				"the restored share does not answer the lost holder's public share")

			// The newcomer signs with the restored share together with the
			// holders who kept theirs, under the target version.
			shares := map[ids.SignerID]cbmpc.CreateShareResult{
				world.newcomer: {Material: restored, PublicKey: world.shares[world.lost].PublicKey},
			}
			quorum := make([]ids.SignerID, 0, shape.threshold)
			quorum = append(quorum, world.newcomer)

			for _, kept := range world.holders[1:shape.threshold] {
				shares[kept] = world.shares[kept]
				quorum = append(quorum, kept)
			}

			assertQuorumSigns(t, shares, quorum, world.target, world.shares[world.lost].PublicKey)
		})
	}
}

func TestTheRestoredShareKeepsItsSeatName(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	restored := world.restore(t, cbmpc.New())

	require.NoError(t, cbmpc.CeremonyOfForTest(restored, world.target))

	seats := make([]string, 0, len(world.target.Participants))
	for _, participant := range world.target.Participants {
		seats = append(seats, participant.Seat)
	}

	slices.Sort(seats)
	require.Equal(t, seats, headerNames(t, restored), "the restored material does not name the target's seats")
}

// The restored share is read only under the seat rule it was restored for:
// a valid version of the same seats under another threshold is refused by
// the header check that passes under the target.
func TestARestoredShareIsRefusedUnderAnotherSeatRule(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	restored := world.restore(t, cbmpc.New())

	other := world.target
	other.AccessRule = accessrule.Rule{
		Required: nil, Optional: slices.Clone(world.target.AccessRule.Optional), Threshold: 3,
	}.Canonicalize()
	require.NoError(t, other.Validate())

	require.NoError(t, cbmpc.CeremonyOfForTest(restored, world.target))
	require.ErrorIs(t, cbmpc.CeremonyOfForTest(restored, other), mpc.ErrManifestMismatch)
}

func TestRestoreZeroesEverySecretOnEveryExit(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)

	cases := restoreRefusals(t, world)
	cases["success"] = restoreCase{change: keepParts, want: nil, scalar: true, blob: true}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var seenScalar, seenBlob []byte

			backend := cbmpc.NewObserved(cbmpc.Observer{
				Waiting: nil, Held: nil, Released: nil,
				Scalar: func(scalar []byte) { seenScalar = scalar },
				Blob:   func(blob []byte) { seenBlob = blob },
			})

			leaves, parts := world.parts(t, world.issuers())
			req := world.restoreRequest(leaves)
			parts = tc.change(&req, parts)

			material, err := backend.RestoreShare(t.Context(), req, parts)
			if tc.want == nil {
				require.NoError(t, err)
				material.Zero()
			} else {
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, material)
			}

			// Lengths and booleans only: a failing assertion must never print
			// a secret.
			require.Equal(t, tc.scalar, len(seenScalar) > 0, "whether the restored scalar was seen")
			require.Equal(t, tc.blob, len(seenBlob) > 0, "whether the attached blob was seen")
			require.True(t, isZero(seenScalar), "the restored scalar outlived RestoreShare")
			require.True(t, isZero(seenBlob), "the attached key blob outlived RestoreShare")

			// The parts are the caller's: the backend leaves them as they
			// were, for the caller to zero.
			for _, part := range parts {
				require.False(t, isZero(part.Bytes()), "RestoreShare changed a part it was lent")
			}
		})
	}
}

// keepParts is the change that changes nothing.
func keepParts(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf { return parts }

func TestDecryptRestorePartLeavesTheKeyAndReturnsItsOwnCopy(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	issuer := world.issuers()[0]
	key := world.recovery[issuer]
	before := bytes.Clone(key.Bytes())

	defer clear(before)

	first, err := cbmpc.New().DecryptRestorePart(t.Context(), world.decryptRequest(t, issuer), key)
	require.NoError(t, err)

	defer first.Zero()

	require.True(t, bytes.Equal(before, key.Bytes()), "DecryptRestorePart changed the recovery key it was lent")

	second, err := cbmpc.New().DecryptRestorePart(t.Context(), world.decryptRequest(t, issuer), key)
	require.NoError(t, err)

	defer second.Zero()

	// Zeroing one part leaves the other: each call returns a buffer of its
	// own, not the library's, which the backend zeroes.
	first.Zero()
	require.False(t, isZero(second.Bytes()), "two parts share one buffer")
}

func TestDecryptRestorePartZeroesTheLibrarysPartOnEveryExit(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	issuer := world.issuers()[0]

	for name, tc := range map[string]struct {
		label   string
		refused bool
	}{
		"success": {label: world.label, refused: false},
		// The library refuses a label the copy was not made under, and hands
		// back no buffer of its own; whatever it did hand back is zeroed.
		"a label with one byte appended": {label: world.label + "x", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var seen []byte

			backend := cbmpc.NewObserved(cbmpc.Observer{
				Waiting: nil, Held: nil, Released: nil, Scalar: nil, Blob: nil,
				Part: func(part []byte) { seen = part },
			})

			req := world.decryptRequest(t, issuer)
			req.Label = tc.label

			part, err := backend.DecryptRestorePart(t.Context(), req, world.recovery[issuer])
			if tc.refused {
				require.ErrorIs(t, err, mpc.ErrShareRefused)
				require.Nil(t, part)
			} else {
				require.NoError(t, err)

				defer part.Zero()

				// NotEmpty prints the value only when it is empty.
				require.NotEmpty(t, seen, "the library's part was never shown to the observer")
				require.False(t, isZero(part.Bytes()), "the part returned is not a copy of its own")
			}

			require.True(t, isZero(seen), "the library's part outlived DecryptRestorePart")
		})
	}
}
