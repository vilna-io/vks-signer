package transferservice_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// issuerRefusal breaks one of the issuer's refusals for A's request of the
// default world, and the later ones it can break too: an unknown backup hash
// stands for the copy checks, and A's recovery key taken away for the last.
// setup changes A's stored facts and answers the request A is sent.
type issuerRefusal struct {
	name   string
	setup  func(t *testing.T, made issuing) pairing.RestoreRequest
	code   artifacts.RestoreRefusal
	stored bool
}

// unknownHash is a well-formed hash no copy has.
func unknownHash(t *testing.T) string {
	t.Helper()

	var digest [32]byte
	_, err := rand.Read(digest[:])
	require.NoError(t, err)

	return "sha256:" + hex.EncodeToString(digest[:])
}

// dropOwnKey takes party's recovery keys of the vault away, as if it no
// longer held them.
func dropOwnKey(t *testing.T, world *transfertest.World, party *transfertest.Party) {
	t.Helper()

	_, err := party.Database.Owner.Exec(t.Context(), "DELETE FROM recovery_keys WHERE vault_id = $1",
		world.VaultID().UUID())
	require.NoError(t, err)
}

// inVault runs fn in a unit of party's owner that locks the vault row first.
func inVault(t *testing.T, world *transfertest.World, party *transfertest.Party, fn func(ctx context.Context)) {
	t.Helper()

	require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
		_, found, err := postgres.NewVaultRepo(party.Owner).GetLockByVaultID(ctx, world.VaultID())
		require.True(t, found)

		fn(ctx)

		return err
	}))
}

// firstRound reads party's round of the world's first backup round.
func firstRound(t *testing.T, world *transfertest.World, party *transfertest.Party) backup.Round {
	t.Helper()

	var round uuid.UUID
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT round_id FROM backup_rounds WHERE account_id = $1 ORDER BY round_id LIMIT 1",
		world.Account.ID.UUID()).Scan(&round))

	var stored backup.Round

	inVault(t, world, party, func(ctx context.Context) {
		read, found, err := postgres.NewBackupRepo(party.Owner).Round(ctx, world.Account.ID, ids.RoundID(round))
		require.NoError(t, err)
		require.True(t, found)

		stored = read
	})

	return stored
}

// restamp stores round's key set as set, and the copy with backupHash as
// one made to it: the round's version and key set hash, and the copy's key
// set hash, are rewritten so that the stored facts agree with one another.
// The copy's signature is not made again: the issuer does not verify a copy
// it stored.
func restamp(
	t *testing.T, party *transfertest.Party, round backup.Round, set artifacts.RecoveryKeySet, backupHash string,
) {
	t.Helper()

	for _, entry := range set.Entries {
		_, err := party.Database.Owner.Exec(t.Context(),
			"UPDATE backup_round_keys SET signer_id = $3 WHERE account_id = $1 AND round_id = $2 AND seat = $4",
			round.AccountID.UUID(), round.RoundID.UUID(), entry.SignerID, entry.Seat)
		require.NoError(t, err)
	}

	_, err := party.Database.Owner.Exec(t.Context(),
		"UPDATE backup_rounds SET vault_hash = $3, key_set_hash = $4 WHERE account_id = $1 AND round_id = $2",
		round.AccountID.UUID(), round.RoundID.UUID(), set.VaultHash, set.Hash())
	require.NoError(t, err)

	if backupHash == "" {
		return
	}

	copied := storedCopy(t, party, backupHash)
	value, err := artifacts.DecodeShareBackup(copied.Canonical)
	require.NoError(t, err)

	value.KeySetHash = set.Hash()
	_, err = party.Database.Owner.Exec(t.Context(),
		"UPDATE backup_copies SET canonical = $2 WHERE backup_hash = $1", backupHash, value.Canonical())
	require.NoError(t, err)
}

func issuerRefusals() []issuerRefusal {
	return []issuerRefusal{
		{
			name: "a version not current: a later one is final", code: artifacts.RestoreRefusalVersionNotCurrent,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				manifest := made.world.Manifest(1)
				made.world.Replace(t, made.b)
				dropOwnKey(t, made.world, made.a)

				return requestWith(manifest, made.seat, unknownHash(t))
			},
		},
		{
			name: "not a member", code: artifacts.RestoreRefusalNoSeat,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				_, err := made.a.Database.Owner.Exec(t.Context(),
					"UPDATE vaults SET membership = 'replaced' WHERE vault_id = $1", made.world.VaultID().UUID())
				require.NoError(t, err)
				dropOwnKey(t, made.world, made.a)

				return requestWith(made.world.Manifest(1), made.seat, unknownHash(t))
			},
		},
		{
			name: "a seat whose holder is unchanged", code: artifacts.RestoreRefusalHolderUnchanged, stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				dropOwnKey(t, made.world, made.a)

				return requestWith(made.world.Manifest(1), made.world.SeatOf(t, made.b), unknownHash(t))
			},
		},
		{
			// A holder of the node's current version that the node saw
			// removed makes the version one the node can no longer take:
			// the first refusal answers before the holder is judged.
			name: "a removed holder", code: artifacts.RestoreRefusalVersionNotCurrent,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				inVault(t, made.world, made.a, func(ctx context.Context) {
					require.NoError(t, postgres.NewVaultVersionRepo(made.a.Owner).AddRemoved(ctx, made.world.VaultID(),
						[]vault.RemovedParticipant{{
							SignerID: made.n.ID, IdentityFingerprint: made.n.Identity.IdentityFingerprint,
							EncryptionFingerprint: made.n.Identity.EncryptionFingerprint,
							RemovedByVaultHash:    made.world.Current.Hash(),
						}}, time.Now().UTC()))
				})
				dropOwnKey(t, made.world, made.a)

				return requestWith(made.world.Manifest(1), made.seat, unknownHash(t))
			},
		},
		{
			name: "no copy of the seat", code: artifacts.RestoreRefusalCopyUnknown, stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				_, err := made.a.Database.Owner.Exec(
					t.Context(),
					"DELETE FROM backup_copies WHERE seat = $1",
					made.seat,
				)
				require.NoError(t, err)
				dropOwnKey(t, made.world, made.a)

				return requestWith(made.world.Manifest(1), made.seat, unknownHash(t))
			},
		},
		{
			name: "the hash of a copy of another seat", code: artifacts.RestoreRefusalCopyMismatch, stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				hash := copyHash(t, made.world, made.a, made.world.SeatOf(t, made.b))
				dropOwnKey(t, made.world, made.a)

				return requestWith(made.world.Manifest(1), made.seat, hash)
			},
		},
		{
			name: "the hash of a copy of another account of the vault", code: artifacts.RestoreRefusalCopyMismatch,
			stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				hash := holdCopyOfAnotherAccount(t, made)
				dropOwnKey(t, made.world, made.a)

				return requestWith(made.world.Manifest(1), made.seat, hash)
			},
		},
		{
			name: "a label mismatch", code: artifacts.RestoreRefusalCopyMismatch, stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				// The round's stored version is rewritten: the label the
				// node derives from it is not the copy's.
				round := firstRound(t, made.world, made.a)
				set := round.KeySet
				set.VaultHash = made.world.Current.Hash()
				restamp(t, made.a, round, set, "")
				dropOwnKey(t, made.world, made.a)

				return requestFor(t, made.world, made.a, made.seat)
			},
		},
		{
			name: "a key-set entry naming another signer", code: artifacts.RestoreRefusalNotALeaf, stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				// A's entry of the round's key set names another signer,
				// and the stored facts are made to agree with it.
				round := firstRound(t, made.world, made.a)
				seat := made.world.SeatOf(t, made.a)
				set := round.KeySet
				set.Entries = append([]artifacts.RecoveryKeySetEntry(nil), set.Entries...)

				for index := range set.Entries {
					if set.Entries[index].Seat == seat {
						set.Entries[index].SignerID = uuid.Must(uuid.NewV7())
					}
				}

				hash := copyHash(t, made.world, made.a, made.seat)
				restamp(t, made.a, round, set, hash)

				return requestWith(made.world.Manifest(1), made.seat, hash)
			},
		},
		{
			name: "an issue no longer held", code: artifacts.RestoreRefusalNotALeaf, stored: true,
			setup: func(t *testing.T, made issuing) pairing.RestoreRequest {
				t.Helper()

				dropOwnKey(t, made.world, made.a)

				return requestFor(t, made.world, made.a, made.seat)
			},
		},
	}
}

// The issuer refuses in the order the refusals are declared, before it opens
// any key: each case breaks one condition, and the later ones where it can,
// and is answered with the first. holder_not_eligible has no case: a seat the
// version does not have is the unsigned error frame (see
// TestASeatTheVersionDoesNotHaveIsNeverStored), and a holder of a seat the
// version has that EligibleNewHolder refuses -- one that held another seat,
// or this one with a gap, or was removed -- is a holder the lineage the node
// verifies, or the admission's check of removed participants, refuses
// first. The rule itself is pinned by EligibleNewHolder's own tests in the
// vault domain. A refusal is signed under A's identity
// key; one of the version or the node's seat in it is not stored, every
// other is, as the answer for the seat of the try.
func TestTheSevenRefusalsInTheirOrder(t *testing.T) {
	t.Parallel()

	for _, tc := range issuerRefusals() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			made := newIssuing(t, transfertest.LayoutTwo)
			req := tc.setup(t, made)
			watching := watch(t, made.world, made.a, nil)

			outcome := issue(t, watching.transfers, req, made.world.Directory())

			requireSignedRefusal(t, outcome, made.a, tc.code)
			require.Zero(t, watching.custody.keysOpened(), "a key was opened for a refusal")
			require.Zero(t, watching.library.decrypted())

			if !tc.stored {
				require.Zero(t, answerRows(t, made.a))

				return
			}

			require.Equal(t, 1, answerRows(t, made.a))

			keyEpoch := manifestEpoch(t, req)
			stored := storedAnswer(t, made.a, req.AccountID, keyEpoch, req.Seat)
			require.Equal(t, string(tc.code), stored.Refusal)
			require.Equal(t, *outcome.Part, stored.Part)

			again := issue(t, watching.transfers, req, made.world.Directory())
			require.Equal(t, outcome.Part, again.Part, "a stored refusal is answered from storage")
		})
	}
}

func manifestEpoch(t *testing.T, req pairing.RestoreRequest) uint64 {
	t.Helper()

	manifest, err := artifacts.DecodeAccountManifest(req.Manifest)
	require.NoError(t, err)

	return manifest.KeyEpoch
}

// standing judges the target on the node's memory alone. The memory here is
// A's own, read from storage and then changed by hand, so each case judges
// one fact: the node holds no seat in its current final version when the
// version does not seat it, or when its membership says it gave the seat up
// though no removal of it is recorded; a version the node left is not
// current, and one it does not store is not yet.
func TestStandingJudgesTheTargetOnTheNodesMemory(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)

	var memory vault.Memory

	require.NoError(t, postgres.NewManager(made.a.Owner).DoConsistentRead(t.Context(),
		func(ctx context.Context) error {
			read, err := postgres.NewVaultVersionRepo(made.a.Owner).LoadMemory(ctx, made.world.VaultID())
			memory = read

			return err
		}))

	current := made.world.Current.Hash()

	version, silent, signed := transferservice.JudgeStanding(memory, current, made.a.ID)
	require.Equal(t, current, version.VaultHash)
	require.Empty(t, silent)
	require.Empty(t, signed)

	_, silent, signed = transferservice.JudgeStanding(memory, current, ids.NewSignerID())
	require.Empty(t, silent)
	require.Equal(t, artifacts.RestoreRefusalNoSeat, signed, "a version that does not seat the node")

	replaced := memory
	row := *memory.Vault
	row.Membership = vault.MembershipReplaced
	replaced.Vault = &row

	_, silent, signed = transferservice.JudgeStanding(replaced, current, made.a.ID)
	require.Empty(t, silent)
	require.Equal(t, artifacts.RestoreRefusalNoSeat, signed, "a membership given up with no removal recorded")

	_, silent, signed = transferservice.JudgeStanding(memory, made.world.First.Hash(), made.a.ID)
	require.Empty(t, silent)
	require.Equal(t, artifacts.RestoreRefusalVersionNotCurrent, signed, "a version the node left")

	_, silent, signed = transferservice.JudgeStanding(memory, unknownHash(t), made.a.ID)
	require.Equal(t, "version_not_yet", string(silent))
	require.Empty(t, signed)
}

// holdCopyOfAnotherAccount stores on A a copy of L's seat of a second
// account of the vault, under a round of its own, and returns its hash: a
// copy the node holds, but not of the account a request names.
func holdCopyOfAnotherAccount(t *testing.T, made issuing) string {
	t.Helper()

	first := firstRound(t, made.world, made.a)
	other := ids.AccountID(uuid.Must(uuid.NewV7()))
	roundID := backuptest.RoundID(t, time.Now().UTC().Truncate(time.Millisecond))
	hash := unknownHash(t)
	stored := storedCopy(t, made.a, copyHash(t, made.world, made.a, made.seat))
	now := time.Now().UTC()

	round := first
	round.AccountID, round.RoundID, round.State = other, roundID, backup.RoundStateStarted
	round.Attestation, round.Result = nil, nil

	inVault(t, made.world, made.a, func(ctx context.Context) {
		backups := postgres.NewBackupRepo(made.a.Owner)
		require.NoError(t, backups.PutAccount(ctx, backup.AccountRounds{
			AccountID: other, VaultID: made.world.VaultID(), GreatestRoundID: roundID,
		}, now))
		require.NoError(t, backups.InsertRound(ctx, round))
		require.NoError(t, backups.RecordAttestation(ctx, other, roundID, *first.Attestation, []backup.Copy{{
			AccountID: other, RoundID: roundID, Seat: made.seat, SignerID: made.l.ID, BackupHash: hash,
			OwnPublicShare: make([]byte, 33), Artifact: backup.Signed{
				Canonical: stored.Canonical, IdentitySignature: stored.IdentitySignature,
			},
		}}, now))
	})

	require.Equal(t, 1, count(t, made.a, "SELECT count(*) FROM backup_copies WHERE backup_hash = $1", hash),
		"the node holds the copy, under the other account")

	return hash
}

// A request for a seat the node's version does not have is the error frame,
// unsigned and unstored: however many such seats a hub names for one
// admitted try, no answer row is added, nothing is signed and no key is
// opened.
func TestASeatTheVersionDoesNotHaveIsNeverStored(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, nil)
	req := requestFor(t, made.world, made.a, made.seat)

	for range 32 {
		req.Seat = artifacts.NewSeat(uuid.Must(uuid.NewV7()))

		requireErrorFrame(t, issue(t, watching.transfers, req, made.world.Directory()), transfer.ReasonManifestInvalid)
	}

	require.Equal(t, 1, tryRows(t, made.a), "the requests name one admitted try")
	require.Zero(t, answerRows(t, made.a))
	require.Zero(t, watching.custody.refusalsSigned())
	require.Zero(t, watching.custody.keysOpened())
	require.Zero(t, watching.library.decrypted())
}
