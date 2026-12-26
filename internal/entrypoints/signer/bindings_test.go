//nolint:testpackage // reads through the attempt bindings this package composes, beside the other database tests here.
package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The session guard over the stored vault, read through the bindings the
// signer process runs its attempts with, under the signer process's own
// database role. A conflict between two final versions of one depth is a
// record of its own; what it changes for a session is the participants it
// removed, nothing more.

// guardHolder is one holder of the vault: its signer id and its two keys.
type guardHolder struct {
	signerID   ids.SignerID
	identity   identity.PublicKey
	encryption envelope.EncryptionPublicKey
}

func newGuardHolder(t *testing.T) guardHolder {
	t.Helper()

	public, _, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	encryption, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return guardHolder{signerID: ids.SignerID(uuid.New()), identity: public, encryption: encryption}
}

func (h guardHolder) participant(seat string) artifacts.Participant {
	return artifacts.Participant{
		SignerID: h.signerID.UUID(), Seat: seat,
		IdentityKeyFingerprint: h.identity.Fingerprint(), EncryptionKeyFingerprint: h.encryption.Fingerprint(),
	}
}

// guardVault is a vault this signer accepted with holders A (this signer, the
// required one), B and C, one account of its first version with a pending
// share, and a final version 1 in which D took C's seat, recorded beside a
// conflicting version 1. The holders at the indexes newGuardVault is given are
// recorded as removed.
type guardVault struct {
	now       time.Time
	holders   []guardHolder // A, B, C, D
	vaultID   ids.VaultID
	account   artifacts.AccountManifest
	publicKey []byte
	execution *mpcattempt.Execution
	lookups   *atomic.Int64
	steps     *atomic.Int64
}

func newGuardVault(t *testing.T, removed ...int) *guardVault {
	t.Helper()

	database := pgtest.New(t, migrationsPath)
	owner := postgres.NewHandle(database.Pool(t))
	manager := postgres.NewManager(owner)
	now := time.Now().UTC().Truncate(time.Millisecond)

	holders := []guardHolder{newGuardHolder(t), newGuardHolder(t), newGuardHolder(t), newGuardHolder(t)}
	first := holders[:3]

	byID := func(members []guardHolder) []guardHolder {
		sorted := slices.Clone(members)
		slices.SortFunc(sorted, func(left, right guardHolder) int {
			l, r := left.signerID.UUID(), right.signerID.UUID()

			return bytes.Compare(l[:], r[:])
		})

		return sorted
	}

	ruleOf := func(required guardHolder, optional ...guardHolder) accessrule.Rule {
		rule := accessrule.Rule{Required: []uuid.UUID{required.signerID.UUID()}, Threshold: 1}
		for _, member := range byID(optional) {
			rule.Optional = append(rule.Optional, member.signerID.UUID())
		}

		return rule
	}

	manifest := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion1, VaultID: uuid.Must(uuid.NewV7()),
		AccessRule:      ruleOf(holders[0], holders[1], holders[2]),
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	for _, holder := range byID(first) {
		manifest.Participants = append(manifest.Participants, holder.participant(""))
	}
	require.NoError(t, manifest.Validate())

	vaultID := ids.VaultID(manifest.VaultID)
	vaults := postgres.NewVaultRepo(owner)
	versions := postgres.NewVaultVersionRepo(owner)

	// The first version, accepted by the managers.
	stored, err := vault.NewVault(
		vault.Params{VaultID: vaultID, Manifest: manifest, ExpiresAt: now.Add(time.Hour)}, now)
	require.NoError(t, err)

	inserted, err := vaults.Insert(t.Context(), stored)
	require.NoError(t, err)
	require.True(t, inserted)

	decision := []byte("the managers' acceptance")
	stored.State = vault.StateAccepted
	stored.DecidedAt = null.From(now)
	stored.Acceptance = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: decision,
		ArtifactHash: artifact.Hash(decision), DecidedAt: now,
	}
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := vaults.GetLockByVaultID(ctx, vaultID)
		if lockErr != nil {
			return lockErr
		}

		_, updateErr := vaults.UpdateDecision(ctx, stored)

		return updateErr
	}))

	// One account of the first version, with its pending share.
	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	descriptor := cbmpc.New().Descriptors()[0]
	accountManifest := artifacts.AccountManifest{
		Version: artifacts.AccountManifestVersion, AccountID: uuid.Must(uuid.NewV7()), VaultHash: manifest.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite: descriptor.Suite, Scheme: descriptor.Scheme, Curve: descriptor.Curve,
			Backend: descriptor.Backend, BackendVersion: descriptor.Version,
		},
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, accountManifest.Validate())

	created, err := account.NewAccount(vaultID, accountManifest, now)
	require.NoError(t, err)

	epoch, err := account.NewEpoch(created.AccountID, 0, now)
	require.NoError(t, err)

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, createErr := postgres.NewAccountRepo(owner).Create(ctx, created, epoch)

		return createErr
	}))

	sealed := secret.Sealed{KDFVersion: 1, Ciphertext: []byte("a sealed share")}.Encode()
	material, err := account.NewMaterial(account.MaterialParams{
		AccountID: created.AccountID, KeyEpoch: 0, PublicKey: accountKey.PubKey().SerializeUncompressed(),
		Suite: descriptor.Suite, BackendVersion: descriptor.Version,
		SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
	}, now)
	require.NoError(t, err)

	_, err = postgres.NewMaterialRepo(owner).Insert(t.Context(), material)
	require.NoError(t, err)

	// Version 1, in which D took C's seat, final; and a conflicting version 1.
	later := manifest
	later.Version = artifacts.VaultManifestVersion2
	later.Sequence = 1
	later.PreviousVaultHash = manifest.Hash()
	later.Change = artifacts.ChangeReplacement
	later.AccessRule = ruleOf(holders[0], holders[1], holders[3])
	later.Participants = nil

	seats := map[ids.SignerID]string{
		holders[0].signerID: artifacts.NewSeat(holders[0].signerID.UUID()),
		holders[1].signerID: artifacts.NewSeat(holders[1].signerID.UUID()),
		holders[3].signerID: artifacts.NewSeat(holders[2].signerID.UUID()),
	}
	for _, holder := range byID([]guardHolder{holders[0], holders[1], holders[3]}) {
		later.Participants = append(later.Participants, holder.participant(seats[holder.signerID]))
	}
	require.NoError(t, later.Validate())

	conflicting := later
	conflicting.CreatedAtUnixMs -= time.Minute.Milliseconds()
	require.NoError(t, conflicting.Validate())

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := vaults.GetLockByVaultID(ctx, vaultID)
		require.NoError(t, lockErr)

		entry := artifacts.LineageEntry{Manifest: later, Acceptances: nil}
		require.NoError(t, versions.InsertVersion(ctx, vault.Version{
			VaultID: vaultID, VaultHash: later.Hash(), Sequence: 1, PreviousVaultHash: later.PreviousVaultHash,
			Manifest: later, Status: vault.VersionStatusFinal, Entry: &entry,
			ExpiresAt: time.UnixMilli(later.ExpiresAtUnixMs).UTC(), ReceivedAt: now, StatusAt: now,
		}))

		affected, advanceErr := vaults.AdvanceFinal(ctx, vaultID, 1, now)
		require.NoError(t, advanceErr)
		require.Equal(t, int64(1), affected)

		recorded, conflictErr := versions.InsertConflict(ctx, vaultID, vault.Conflict{
			OwnVaultHash: later.Hash(), ConflictingVaultHash: conflicting.Hash(),
			Own: entry, Conflicting: artifacts.LineageEntry{Manifest: conflicting, Acceptances: nil}, RecordedAt: now,
		})
		require.NoError(t, conflictErr)
		require.True(t, recorded)

		records := make([]vault.RemovedParticipant, 0, len(removed))
		for _, index := range removed {
			records = append(records, vault.RemovedParticipant{
				SignerID: holders[index].signerID, IdentityFingerprint: holders[index].identity.Fingerprint(),
				EncryptionFingerprint: holders[index].encryption.Fingerprint(), RemovedByVaultHash: later.Hash(),
			})
		}

		return versions.AddRemoved(ctx, vaultID, records, now)
	}))

	// The attempt's reads go through the signer process's own bindings, under
	// its own database role.
	config, err := pgxpool.ParseConfig(roleDSN(t, database.DSN))
	require.NoError(t, err)

	config.MaxConns = 2

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	worker := postgres.NewHandle(pool)

	live := &guardVault{
		now: now, holders: holders, vaultID: vaultID, account: accountManifest,
		publicKey: material.PublicKey, lookups: &atomic.Int64{}, steps: &atomic.Int64{},
	}

	live.execution = mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  guardBackend{steps: live.steps},
		Attempts: guardAttempts{holders: holders, lookups: live.lookups, steps: live.steps},
		Bindings: ProvideAttemptBindings(
			postgres.NewAccountRepo(worker), postgres.NewVaultVersionRepo(worker), postgres.NewMaterialRepo(worker),
		),
		Custody:  guardCustody{},
		Identity: guardIdentity{self: holders[0]},
		Chains:   nil,
		Now:      func() time.Time { return now },
	})

	return live
}

// selfTest runs the account's activation self-test with the quorum.
func (v *guardVault) selfTest(t *testing.T, quorum ...int) error {
	t.Helper()

	v.lookups.Store(0)
	v.steps.Store(0)

	members := make([]ids.SignerID, len(quorum))
	for i, index := range quorum {
		members[i] = v.holders[index].signerID
	}

	adopted := &account.Attempt{
		AttemptID: ids.AttemptID(uuid.New()), AccountID: ids.AccountID(v.account.AccountID),
		KeyEpoch: 0, Kind: account.AttemptKindActivation, State: account.AttemptStateRunning,
		ExpiresAt: v.now.Add(time.Hour),
	}

	_, _, err := v.execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
		Attempt: adopted,
		Challenge: &artifacts.ActivationChallenge{
			Version: artifacts.ActivationChallengeVersion, AccountID: v.account.AccountID,
			AccountManifestHash: v.account.Hash(), KeyEpoch: 0, AttemptID: adopted.AttemptID.UUID(),
			PublicKey: v.publicKey, Nonce: bytes.Repeat([]byte{0x5a}, 32),
		},
		Quorum: members,
	})

	return err
}

// TestARemovedParticipantIsRefusedUnderAConflict checks that in a vault with
// a recorded conflict a session naming the participant a final version
// removed is refused before any peer is resolved, with the answer an
// untrusted roster gets, and that the holders who remain still take part.
//
//nolint:paralleltest // this package's tests stay serial.
func TestARemovedParticipantIsRefusedUnderAConflict(t *testing.T) {
	live := newGuardVault(t, 2)

	err := live.selfTest(t, 0, 2)
	require.ErrorIs(t, err, pairing.ErrRosterUntrusted)
	require.ErrorIs(t, err, errorz.CeremonyPublicKeyMismatch)
	require.Zero(t, live.lookups.Load(), "the directory was asked before the session was refused")
	require.Zero(t, live.steps.Load(), "a refused session was registered or computed")

	require.NoError(t, live.selfTest(t, 0, 1))
	require.Positive(t, live.steps.Load(), "the holders who remain did not take part")
}

// TestAConflictAloneRefusesNoSession checks that a recorded conflict with no
// participant removed changes nothing for the sessions of an existing account:
// every quorum of its own version still runs.
//
//nolint:paralleltest // this package's tests stay serial.
func TestAConflictAloneRefusesNoSession(t *testing.T) {
	live := newGuardVault(t)

	for _, quorum := range [][]int{{0, 1}, {0, 2}} {
		require.NoError(t, live.selfTest(t, quorum...), "quorum %v was refused", quorum)
		require.Positive(t, live.lookups.Load(), "quorum %v never resolved its peers", quorum)
		require.Positive(t, live.steps.Load(), "quorum %v never ran", quorum)
	}
}

// guardAttempts is the registry: a directory answering every holder's keys
// truthfully, counted, and an attempt that registers and counts.
type guardAttempts struct {
	holders []guardHolder
	lookups *atomic.Int64
	steps   *atomic.Int64
}

func (a guardAttempts) Directory() (mpcattempt.Directory, error) { return a, nil }

func (a guardAttempts) ResolveSigners(_ context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error) {
	a.lookups.Add(1)

	var bundles []pairing.SignerBundle

	for _, holder := range a.holders {
		if slices.Contains(signerIDs, holder.signerID) {
			bundles = append(bundles, pairing.SignerBundle{
				SignerID: holder.signerID, IdentityPublicKey: holder.identity, EncryptionPublicKey: holder.encryption,
			})
		}
	}

	return bundles, nil
}

func (a guardAttempts) Open(
	context.Context, mpc.AttemptBinding, pairing.Roster, ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	a.steps.Add(1)

	return mpcattempt.OpenedAttempt{
		Transport: nil, Context: context.Background(), Quiesce: func() {}, Release: func() {},
	}, nil
}

// guardBackend is the computation: it counts and produces nothing, which is
// what a party that is not the designated result party receives.
type guardBackend struct{ steps *atomic.Int64 }

func (guardBackend) Descriptors() []mpc.Descriptor { return cbmpc.New().Descriptors() }

func (b guardBackend) CreateShare(
	context.Context, mpc.CreateShareRequest, mpcattempt.Transport,
) (mpc.CreateShareResult, error) {
	b.steps.Add(1)

	return mpc.CreateShareResult{}, nil
}

func (b guardBackend) SignDigests(
	context.Context, mpc.SignDigestsRequest, mpc.Material, mpcattempt.Transport,
) ([]chain.Signature, error) {
	b.steps.Add(1)

	return nil, nil
}

func (guardBackend) OwnPublicShare(context.Context, mpc.Material) ([]byte, error) { return nil, nil }

func (guardBackend) PublicKey(context.Context, protocol.Suite, mpc.Material) ([]byte, error) {
	return nil, nil
}

// guardCustody opens every share as an empty one: the share is never used.
type guardCustody struct{}

func (guardCustody) Seal(context.Context, domainsigner.MaterialBinding, *secret.Buf) (secret.Sealed, error) {
	return secret.Sealed{}, nil
}

func (guardCustody) Open(context.Context, domainsigner.MaterialBinding, secret.Sealed) (*secret.Buf, error) {
	return secret.WrapBuf(nil), nil
}

// guardIdentity is holder A, this signer.
type guardIdentity struct{ self guardHolder }

func (i guardIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{SignerID: i.self.signerID, IdentityPublicKey: i.self.identity}, nil
}

func (guardIdentity) SignKeyAttestation(context.Context, artifacts.KeyAttestation) (artifact.Signed, error) {
	return artifact.Signed{Canonical: []byte("attestation"), IdentitySignature: []byte("signature")}, nil
}

func (guardIdentity) SignActivationAttestation(
	context.Context, domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	return []byte("signature"), nil
}
