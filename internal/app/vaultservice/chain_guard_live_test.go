package vaultservice_test

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The participants a version removes and this node's own seat are what the
// session checks read. These tests make a version final through the chain
// changes and then run sessions through the bindings the signer process runs
// its attempts with, under its own database role: the loop from finality to
// refusal, with nothing seeded in between.

// guardDescriptor is the protocol the account and the session backend name.
func guardDescriptor() mpc.Descriptor {
	return mpc.Descriptor{
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, Scheme: protocol.SchemeECDSAMPC, Curve: protocol.CurveSecp256k1,
		Backend: "cb-mpc-go", Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
	}
}

// guardedVault is a member vault with one account of its first version and
// the account's share, and the attempt execution over the signer process's
// bindings.
type guardedVault struct {
	memberVault

	live      *chainLive
	account   artifacts.AccountManifest
	publicKey []byte
	execution *mpcattempt.Execution
	lookups   *atomic.Int64
	steps     *atomic.Int64
}

func (l *chainLive) guardedVault(t *testing.T) *guardedVault {
	t.Helper()

	vlt := l.memberVault(t)

	return l.guardedVaultOn(t, vlt, vlt.first)
}

// guardedVaultOn is the member vault with one account of the given version of
// it and the account's share.
func (l *chainLive) guardedVaultOn(
	t *testing.T, vlt memberVault, version artifacts.VaultManifest,
) *guardedVault {
	t.Helper()

	descriptor := guardDescriptor()

	manifest := artifacts.AccountManifest{
		Version: artifacts.AccountManifestVersion, AccountID: uuid.Must(uuid.NewV7()), VaultHash: version.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite: descriptor.Suite, Scheme: descriptor.Scheme, Curve: descriptor.Curve,
			Backend: descriptor.Backend, BackendVersion: descriptor.Version,
		},
		CreatedAtUnixMs: l.now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: l.now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, manifest.Validate())

	created, err := account.NewAccount(vlt.vaultID, manifest, l.now)
	require.NoError(t, err)

	epoch, err := account.NewEpoch(created.AccountID, 0, l.now)
	require.NoError(t, err)

	require.NoError(t, l.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, createErr := postgres.NewAccountRepo(l.owner).Create(ctx, created, epoch)

		return createErr
	}))

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	sealed := secret.Sealed{KDFVersion: 1, Ciphertext: []byte("a sealed share")}.Encode()
	material, err := account.NewMaterial(account.MaterialParams{
		AccountID: created.AccountID, KeyEpoch: 0, PublicKey: key.PubKey().SerializeUncompressed(),
		Suite: descriptor.Suite, BackendVersion: descriptor.Version,
		SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
	}, l.now)
	require.NoError(t, err)

	_, err = postgres.NewMaterialRepo(l.owner).Insert(t.Context(), material)
	require.NoError(t, err)

	guarded := &guardedVault{
		memberVault: vlt, live: l, account: manifest, publicKey: material.PublicKey,
		lookups: &atomic.Int64{}, steps: &atomic.Int64{},
	}

	guarded.execution = mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  guardBackend{steps: guarded.steps},
		Attempts: guardAttempts{live: l, lookups: guarded.lookups, steps: guarded.steps},
		Bindings: signer.ProvideAttemptBindings(
			postgres.NewAccountRepo(l.worker), postgres.NewVaultVersionRepo(l.worker),
			postgres.NewMaterialRepo(l.worker),
		),
		Custody:  guardCustody{},
		Identity: guardIdentity{self: l.self},
		Chains:   nil,
		Now:      func() time.Time { return l.now },
	})

	return guarded
}

// session runs the account's activation self-test -- a signature by the
// quorum under the account's own version -- and reports whether the
// directory was asked for the quorum's keys.
func (g *guardedVault) session(t *testing.T, quorum ...chainHolder) (bool, error) {
	t.Helper()

	g.lookups.Store(0)
	g.steps.Store(0)

	members := make([]ids.SignerID, 0, len(quorum))
	for _, holder := range quorum {
		members = append(members, holder.signerID())
	}

	adopted := &account.Attempt{
		AttemptID: ids.AttemptID(uuid.New()), AccountID: ids.AccountID(g.account.AccountID),
		KeyEpoch: 0, Kind: account.AttemptKindActivation, State: account.AttemptStateRunning,
		ExpiresAt: g.live.now.Add(time.Hour),
	}

	_, _, err := g.execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
		Attempt: adopted,
		Challenge: &artifacts.ActivationChallenge{
			Version: artifacts.ActivationChallengeVersion, AccountID: g.account.AccountID,
			AccountManifestHash: g.account.Hash(), KeyEpoch: 0, AttemptID: adopted.AttemptID.UUID(),
			PublicKey: g.publicKey, Nonce: bytes.Repeat([]byte{0x5a}, 32),
		},
		Quorum: members,
	})

	return g.lookups.Load() > 0, err
}

// requireRefused checks a session was refused with the answer an untrusted
// roster gets, before any peer was resolved or anything ran.
func (g *guardedVault) requireRefused(t *testing.T, quorum ...chainHolder) {
	t.Helper()

	looked, err := g.session(t, quorum...)
	require.ErrorIs(t, err, pairing.ErrRosterUntrusted)
	require.ErrorIs(t, err, errorz.CeremonyPublicKeyMismatch)
	require.False(t, looked, "the directory was asked before the session was refused")
	require.Zero(t, g.steps.Load(), "a refused session was registered or computed")
}

// Once a version that removed c is final, a session of an account of the
// earlier version that names c is refused before any peer is resolved, and
// one naming only holders the version kept runs.
func TestAFinalVersionRemovingAHolderRefusesItsSessions(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.guardedVault(t)

	looked, err := vlt.session(t, vlt.a, vlt.c)
	require.NoError(t, err, "c's session was refused before any version removed it")
	require.True(t, looked)

	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	vlt.requireRefused(t, vlt.a, vlt.c)

	looked, err = vlt.session(t, vlt.a, vlt.b)
	require.NoError(t, err)
	require.True(t, looked, "the holders the version kept never resolved their peers")
	require.Positive(t, vlt.steps.Load(), "the holders the version kept did not take part")
}

// Once a version that removed this node is final, the node takes part in no
// session of the vault, with any quorum.
func TestAFinalVersionRemovingThisNodeEndsItsPartInTheVault(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.guardedVault(t)

	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	for _, quorum := range [][]chainHolder{{vlt.a, vlt.b}, {vlt.a, vlt.c}, {vlt.a, vlt.b, vlt.c}} {
		vlt.requireRefused(t, quorum...)
	}
}

// lifecycle is the signer process's account admission over its own role.
func (l *chainLive) lifecycle(t *testing.T) *accountservice.Lifecycle {
	t.Helper()

	settings := postgres.NewSettingsRepo(l.owner)
	name, err := domainsettings.ParseName("signer-01")
	require.NoError(t, err)
	require.NoError(t, settings.SetName(t.Context(), name, l.now))
	require.NoError(t, settings.SetMaxAccounts(t.Context(), 1000, l.now))

	return accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:     l.workerUnit,
		Accounts:    postgres.NewAccountRepo(l.worker),
		Vaults:      postgres.NewVaultVersionRepo(l.worker),
		Settings:    postgres.NewSettingsRepo(l.worker),
		Auditor:     auditservice.NewChain(postgres.NewAuditEventRepo(l.worker), l.identity),
		Materials:   nil,
		Epochs:      nil,
		Descriptors: guardBackend{steps: &atomic.Int64{}},
		Now:         func() time.Time { return l.now },
	})
}

// accountOf is a new account manifest under the vault version.
func (l *chainLive) accountOf(t *testing.T, version artifacts.VaultManifest) artifacts.AccountManifest {
	t.Helper()

	descriptor := guardDescriptor()
	manifest := artifacts.AccountManifest{
		Version: artifacts.AccountManifestVersion, AccountID: uuid.Must(uuid.NewV7()), VaultHash: version.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite: descriptor.Suite, Scheme: descriptor.Scheme, Curve: descriptor.Curve,
			Backend: descriptor.Backend, BackendVersion: descriptor.Version,
		},
		CreatedAtUnixMs: l.now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: l.now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, manifest.Validate())

	return manifest
}

// A node that gave up its seat through a version it could not make final --
// one deeper than its current final version, which it had rejected -- takes
// no new account in the vault, although that vault's current version is
// still a first version, under which a vault where the node kept its seat
// takes one.
func TestAConflictThatRemovedThisNodeRefusesANewAccount(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	lifecycle := live.lifecycle(t)

	kept := live.memberVault(t)
	_, err := lifecycle.Admit(t.Context(), live.accountOf(t, kept.first))
	require.NoError(t, err, "a vault whose current version is a first version took no account")

	left := live.memberVault(t)
	removing := successor(t, left.first, live.now, map[uuid.UUID]chainHolder{left.a.id: live.holder(t)})
	live.stored(t, removing, vault.VersionStatusWithdrawn)
	require.NoError(t, live.recordConflict(t, live.entry(t, removing)))
	require.Equal(t, vault.MembershipReplaced, live.vault(t, left.vaultID).Membership)

	_, err = lifecycle.Admit(t.Context(), live.accountOf(t, left.first))
	require.ErrorIs(t, err, errorz.VaultStateInvalid, "a node that gave up its seat admitted an account")

	var accounts int
	require.NoError(t, live.owner.Client(t.Context()).QueryRow(t.Context(), `SELECT count(*) FROM accounts`).
		Scan(&accounts))
	require.Equal(t, 1, accounts, "a refused admission created an account")
}

// guardAttempts is the registry: a directory answering every holder's keys
// truthfully, counted, and an attempt that registers and counts.
type guardAttempts struct {
	live    *chainLive
	lookups *atomic.Int64
	steps   *atomic.Int64
}

func (a guardAttempts) Directory() (mpcattempt.Directory, error) { return a, nil }

func (a guardAttempts) ResolveSigners(_ context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error) {
	a.lookups.Add(1)

	bundles := make([]pairing.SignerBundle, 0, len(signerIDs))

	for _, signerID := range signerIDs {
		holder, ok := a.live.holders[signerID.UUID()]
		if ok {
			bundles = append(bundles, pairing.SignerBundle{
				SignerID: holder.signerID(), IdentityPublicKey: holder.public, EncryptionPublicKey: holder.encryption,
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

func (guardBackend) Descriptors() []mpc.Descriptor { return []mpc.Descriptor{guardDescriptor()} }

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

// guardIdentity is this signer.
type guardIdentity struct{ self chainHolder }

func (i guardIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{SignerID: i.self.signerID(), IdentityPublicKey: i.self.public}, nil
}

func (guardIdentity) SignKeyAttestation(context.Context, artifacts.KeyAttestation) (artifact.Signed, error) {
	return artifact.Signed{Canonical: []byte("attestation"), IdentitySignature: []byte("signature")}, nil
}

func (guardIdentity) SignActivationAttestation(
	context.Context, domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	return []byte("signature"), nil
}
