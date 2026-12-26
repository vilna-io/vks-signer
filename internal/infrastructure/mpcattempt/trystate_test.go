package mpcattempt_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// A transfer try of the vault's one account at key epoch 1, moving it to
// version 1, in which a newcomer N holds the seat of party 2: party 0 keeps
// its seat and signs with its active share of key epoch 0, N with the share
// it restored in the try. Everything a run reads is in memory and the
// backend is the recording one, so what these tests see is which rows the
// run judged and opened, and what became of the opened share.

// tryVault is the vault with its try: the try's manifest, the account key,
// party 0's material rows by key epoch, N's restored share and the key
// attestation N stored with it.
type tryVault struct {
	live           *mpcVault
	newcomer       *mpcParty
	manifest       artifacts.AccountManifest
	target         vault.Version
	attemptID      ids.AttemptID
	key            []byte
	materials      map[int64]*account.Material
	restored       *transfer.RestoredShare
	keyAttestation *transfer.Signed
}

func newTryVault(t *testing.T) *tryVault {
	t.Helper()

	live := newMPCVault(t)
	newcomer := newMPCParty(t)
	newcomer.attempts.directory = live.directory
	live.directory.parties = append(live.directory.parties, newcomer)
	live.replace(t, 2, newcomer)

	var target vault.Version
	for _, version := range live.parties[0].bindings.later {
		target = version
	}

	newcomer.bindings.vault = live.storedVault()
	newcomer.bindings.vault.FinalSequence = target.Sequence
	newcomer.bindings.later[target.VaultHash] = target

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	manifest := live.account
	manifest.KeyEpoch = 1
	manifest.VaultHash = target.VaultHash
	require.NoError(t, manifest.Validate())

	fixture := &tryVault{
		live: live, newcomer: newcomer, manifest: manifest, target: target,
		attemptID: ids.AttemptID(uuid.New()), key: accountKey.PubKey().SerializeUncompressed(),
		materials: map[int64]*account.Material{},
	}

	// Party 0's active share of the base, and a pending row at the try's
	// key epoch that no run of the try may open.
	fixture.materials[0] = fixture.material(0, account.MaterialStateActive)
	fixture.materials[1] = fixture.material(1, account.MaterialStatePending)

	fixture.restored = &transfer.RestoredShare{
		AccountID: live.accountID, KeyEpoch: 1, AttemptID: null.From(fixture.attemptID), Seat: fixture.seatOf(newcomer),
		Suite: string(live.account.Protocol.Suite), BackendVersion: live.account.Protocol.BackendVersion,
		Sealed: sealedOf("the restored share"), OwnPublicShare: nil, StoredAt: live.now,
	}

	fixture.keyAttestation = fixture.restoredKeyAttestation(t, accountKey)

	return fixture
}

// restoredKeyAttestation is the key attestation N signs of its restored
// share, naming the base's key.
func (v *tryVault) restoredKeyAttestation(t *testing.T, accountKey *secp256k1.PrivateKey) *transfer.Signed {
	t.Helper()

	chainAccount, err := chain.NewAccount(v.live.account.AddressFormat, v.key)
	require.NoError(t, err)

	family, err := executionChains.ForFormat(v.live.account.AddressFormat)
	require.NoError(t, err)

	address, err := family.DeriveAddress(chainAccount)
	require.NoError(t, err)

	signed, err := v.newcomer.SignKeyAttestation(t.Context(), artifacts.KeyAttestation{
		Version: artifacts.KeyAttestationVersion, AccountID: v.live.accountID.UUID(),
		AccountManifestHash: v.manifest.Hash(), KeyEpoch: 1, AttemptID: v.attemptID.UUID(), PublicKey: v.key,
		Address: address, SignerID: v.newcomer.signerID.UUID(), Seat: v.seatOf(v.newcomer),
		OwnPublicShare: accountKey.PubKey().SerializeCompressed(), Origin: artifacts.KeyOriginRestored,
		BaseCertificateHash: driftedHash, IdentityPublicKey: nil, CreatedAtUnixMs: v.live.now.UnixMilli(),
		IdentitySignature: nil,
	})
	require.NoError(t, err)

	return &transfer.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// keyAttestationWith is N's key attestation of its restored share with
// change applied, signed by N again.
func (v *tryVault) keyAttestationWith(t *testing.T, change func(*artifacts.KeyAttestation)) *transfer.Signed {
	t.Helper()

	key, err := artifacts.DecodeKeyAttestation(v.keyAttestation.Canonical)
	require.NoError(t, err)

	change(key)

	signed, err := v.newcomer.SignKeyAttestation(t.Context(), *key)
	require.NoError(t, err)

	return &transfer.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// material is party 0's row of the account at keyEpoch in state.
func (v *tryVault) material(keyEpoch int64, state account.MaterialState) *account.Material {
	return &account.Material{
		AccountID: v.live.accountID, KeyEpoch: keyEpoch, State: state, PublicKey: v.key,
		Suite: v.live.account.Protocol.Suite, BackendVersion: v.live.account.Protocol.BackendVersion,
		SealedBytes: sealedOf("the share of key epoch " + strconv.FormatInt(keyEpoch, 10)).Encode(),
	}
}

// sealedOf is a sealed envelope whose ciphertext is text: the custody of
// these tests hands the ciphertext back as the opened share.
func sealedOf(text string) secret.Sealed {
	return secret.Sealed{
		KDFVersion: 1, WrappedDEK: []byte{0x01}, DEKNonce: []byte{0x02}, Nonce: []byte{0x03},
		Ciphertext: []byte(text),
	}
}

func (v *tryVault) seatOf(party *mpcParty) string {
	seat, _ := v.target.Manifest.SeatOf(party.signerID.UUID())

	return seat
}

// try is the try as party stores it in role: a new holder's holds the key
// attestation of its restored share.
func (v *tryVault) try(party *mpcParty, role transfer.Role) *transfer.Try {
	try := &transfer.Try{
		AccountID: v.live.accountID, KeyEpoch: 1, VaultID: v.live.vaultID, AttemptID: v.attemptID,
		Manifest: v.manifest.Canonical(), ManifestHash: v.manifest.Hash(), TargetHash: v.target.VaultHash,
		BaseCertificateHash: driftedHash, BaseKeyEpoch: 0, Role: role, OwnSeat: v.seatOf(party),
		ExpiresAt: v.live.now.Add(time.Hour), AdmittedAt: v.live.now,
	}

	if role == transfer.RoleNew {
		try.KeyAttestation = v.keyAttestation
	}

	return try
}

// selfTest is an adopted self-test of the try and its request for quorum.
func (v *tryVault) selfTest(quorum []ids.SignerID) mpc.ActivationRequest {
	adopted := &account.Attempt{
		AttemptID: ids.AttemptID(uuid.New()), AccountID: v.live.accountID, KeyEpoch: 1,
		Kind: account.AttemptKindActivation, State: account.AttemptStateRunning, ExpiresAt: v.live.now.Add(time.Hour),
	}

	return mpc.ActivationRequest{
		Attempt: adopted,
		Challenge: &artifacts.ActivationChallenge{
			Version: artifacts.ActivationChallengeVersion, AccountID: v.live.accountID.UUID(),
			AccountManifestHash: v.manifest.Hash(), KeyEpoch: 1, AttemptID: adopted.AttemptID.UUID(),
			PublicKey: v.key, Nonce: bytes.Repeat([]byte{0x5a}, activationNonceLen),
		},
		Quorum: quorum,
	}
}

// keptQuorum and newQuorum are the target's minimal quorum {party 0, N}, in
// the order that hands the signature to party 0 or to N.
func (v *tryVault) keptQuorum() []ids.SignerID {
	return []ids.SignerID{v.live.parties[0].signerID, v.newcomer.signerID}
}

func (v *tryVault) newQuorum() []ids.SignerID {
	return []ids.SignerID{v.newcomer.signerID, v.live.parties[0].signerID}
}

// memoryTries is the try the self-tests belong to and the share N restored.
type memoryTries struct {
	try      *transfer.Try
	restored *transfer.RestoredShare
}

func (m memoryTries) TryOf(context.Context, ids.AttemptID) (*transfer.Try, bool, error) {
	return m.try, m.try != nil, nil
}

func (m memoryTries) Restored(context.Context, ids.AccountID) (*transfer.RestoredShare, bool, error) {
	return m.restored, m.restored != nil, nil
}

// epochBindings is a party's bindings with its material rows by key epoch.
type epochBindings struct {
	*memoryBindings

	materials map[int64]*account.Material
}

func (b epochBindings) Material(_ context.Context, _ ids.AccountID, keyEpoch int64) (*account.Material, bool, error) {
	material, held := b.materials[keyEpoch]

	return material, held, nil
}

// opening is one share the custody opened: the binding, the sealed bytes and
// the buffer it handed out.
type opening struct {
	binding domainsigner.MaterialBinding
	sealed  secret.Sealed
	opened  *secret.Buf
}

// watchedCustody opens a share as its ciphertext and keeps every buffer it
// handed out, so a test can see which rows were opened and that each opened
// share was zeroed.
type watchedCustody struct {
	passthroughCustody

	mu       sync.Mutex
	openings []opening
}

func (c *watchedCustody) Open(
	_ context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	opened := secret.WrapBuf(bytes.Clone(sealed.Ciphertext))
	c.openings = append(c.openings, opening{binding: binding, sealed: sealed, opened: opened})

	return opened, nil
}

func (c *watchedCustody) taken() []opening {
	c.mu.Lock()
	defer c.mu.Unlock()

	return slices.Clone(c.openings)
}

// requireZeroed checks that every share the custody opened was zeroed.
func (c *watchedCustody) requireZeroed(t *testing.T) {
	t.Helper()

	for _, taken := range c.taken() {
		require.NotZero(t, taken.opened.Len())
		require.True(t, bytes.Equal(make([]byte, taken.opened.Len()), taken.opened.Bytes()),
			"an opened share was not zeroed")
	}
}

// tryRun is one party of the try wired to the recording backend.
type tryRun struct {
	custody   *watchedCustody
	lookups   *atomic.Int64
	order     *recorder
	execution *mpcattempt.Execution
}

// tryDoubles are what a tryRun may be built with in place of the defaults;
// bend, when set, changes the try the run reads.
type tryDoubles struct {
	backend  mpcattempt.MPC
	attempts mpcattempt.Attempts
	identity mpcattempt.Attestor
	bend     func(try *transfer.Try)
}

// run builds party's execution of the try in role.
func (v *tryVault) run(party *mpcParty, role transfer.Role, doubles tryDoubles) *tryRun {
	order := newRecorder()
	lookups := &atomic.Int64{}

	tries := memoryTries{try: v.try(party, role), restored: nil}
	if doubles.bend != nil {
		doubles.bend(tries.try)
	}

	if role == transfer.RoleNew {
		tries.restored = v.restored
	}

	backend := doubles.backend
	if backend == nil {
		backend = recordingBackend{into: order, key: v.key}
	}

	attempts := doubles.attempts
	if attempts == nil {
		attempts = recordingAttempts{into: order, directory: countingDirectory{inner: v.live.directory, calls: lookups}}
	}

	identity := doubles.identity
	if identity == nil {
		identity = party
	}

	materials := map[int64]*account.Material{}
	if party == v.live.parties[0] {
		materials = v.materials
	}

	custody := &watchedCustody{passthroughCustody: passthroughCustody{}, mu: sync.Mutex{}, openings: nil}

	return &tryRun{
		custody: custody, lookups: lookups, order: order,
		execution: mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
			Backend:  backend,
			Attempts: attempts,
			Bindings: epochBindings{memoryBindings: party.bindings, materials: materials},
			Tries:    tries,
			Custody:  custody,
			Identity: identity,
			Chains:   executionChains,
			Now:      v.live.clock(),
		}),
	}
}

func (r *tryRun) selfTest(t *testing.T, request mpc.ActivationRequest) (mpc.ActivationResult, error) {
	t.Helper()

	result, _, err := r.execution.RunTrySelfTest(t.Context(), request)

	return result, err
}

// A kept holder opens exactly its active share at the try's base key epoch,
// under that row's own binding, and a new holder exactly the share it
// restored in the try, under the share's own key epoch. A restored share of
// another try, epoch or seat, and a kept share that is not active, are
// refused before anything is opened.
func TestASelfTestOfATryOpensOnlyTheTrysMaterial(t *testing.T) {
	t.Parallel()

	t.Run("a kept holder opens its share of the base epoch", func(t *testing.T) {
		t.Parallel()

		fixture := newTryVault(t)
		run := fixture.run(fixture.live.parties[0], transfer.RoleKept, tryDoubles{})

		_, err := run.selfTest(t, fixture.selfTest(fixture.keptQuorum()))
		require.NoError(t, err)

		base := fixture.materials[0]
		sealed, err := secret.DecodeSealed(base.SealedBytes)
		require.NoError(t, err)

		taken := run.custody.taken()
		require.Len(t, taken, 1)
		require.Equal(t, materialBindingOf(base), taken[0].binding)
		require.Equal(t, sealed, taken[0].sealed, "the run opened another row than the base epoch's")
	})

	t.Run("a new holder opens the share it restored in the try", func(t *testing.T) {
		t.Parallel()

		fixture := newTryVault(t)
		run := fixture.run(fixture.newcomer, transfer.RoleNew, tryDoubles{})

		_, err := run.selfTest(t, fixture.selfTest(fixture.newQuorum()))
		require.NoError(t, err)

		taken := run.custody.taken()
		require.Len(t, taken, 1)
		require.Equal(t, domainsigner.MaterialBinding{
			AccountID: fixture.live.accountID, KeyEpoch: 1, Suite: protocol.Suite(fixture.restored.Suite),
			BackendVersion: fixture.restored.BackendVersion,
		}, taken[0].binding)
		require.Equal(t, fixture.restored.Sealed, taken[0].sealed)
	})

	for name, bend := range map[string]func(share *transfer.RestoredShare){
		"a share restored in another try": func(share *transfer.RestoredShare) {
			share.AttemptID = null.From(ids.AttemptID(uuid.New()))
		},
		"a share of another key epoch": func(share *transfer.RestoredShare) { share.KeyEpoch = 2 },
		"a share of another seat":      func(share *transfer.RestoredShare) { share.Seat = driftedHash },
	} {
		t.Run(name+" opens nothing", func(t *testing.T) {
			t.Parallel()

			fixture := newTryVault(t)
			bend(fixture.restored)
			run := fixture.run(fixture.newcomer, transfer.RoleNew, tryDoubles{})

			_, err := run.selfTest(t, fixture.selfTest(fixture.newQuorum()))
			require.ErrorIs(t, err, mpc.ErrMaterialUnusable)
			require.Empty(t, run.custody.taken(), "a share of another try was opened")
		})
	}

	for name, bend := range map[string]func(t *testing.T, fixture *tryVault, try *transfer.Try){
		"a try without the key attestation of its restored share": func(t *testing.T, _ *tryVault, try *transfer.Try) {
			t.Helper()

			try.KeyAttestation = nil
		},
		"a key attestation of another try": func(t *testing.T, fixture *tryVault, try *transfer.Try) {
			t.Helper()

			try.KeyAttestation = fixture.keyAttestationWith(t, func(key *artifacts.KeyAttestation) {
				key.AttemptID = uuid.New()
			})
		},
		"a key attestation of a carried share": func(t *testing.T, fixture *tryVault, try *transfer.Try) {
			t.Helper()

			try.KeyAttestation = fixture.keyAttestationWith(t, func(key *artifacts.KeyAttestation) {
				key.Origin = artifacts.KeyOriginCarried
			})
		},
		"a key attestation of another seat": func(t *testing.T, fixture *tryVault, try *transfer.Try) {
			t.Helper()

			try.KeyAttestation = fixture.keyAttestationWith(t, func(key *artifacts.KeyAttestation) {
				key.Seat = fixture.seatOf(fixture.live.parties[0])
			})
		},
	} {
		t.Run(name+" opens nothing", func(t *testing.T) {
			t.Parallel()

			fixture := newTryVault(t)
			run := fixture.run(fixture.newcomer, transfer.RoleNew, tryDoubles{
				bend: func(try *transfer.Try) { bend(t, fixture, try) },
			})

			_, err := run.selfTest(t, fixture.selfTest(fixture.newQuorum()))
			require.ErrorIs(t, err, mpc.ErrMaterialUnusable)
			require.Empty(t, run.custody.taken(), "a share was opened under a key attestation that is not the try's")
		})
	}

	t.Run("a kept share that is not active opens nothing", func(t *testing.T) {
		t.Parallel()

		fixture := newTryVault(t)
		fixture.materials[0].State = account.MaterialStateRetired
		run := fixture.run(fixture.live.parties[0], transfer.RoleKept, tryDoubles{})

		_, err := run.selfTest(t, fixture.selfTest(fixture.keptQuorum()))
		require.ErrorIs(t, err, mpc.ErrMaterialUnusable)
		require.Empty(t, run.custody.taken(), "a retired share was opened")
	})
}

var (
	errSession   = errors.New("the session failed")
	errPublicKey = errors.New("the library read no key")
	errAttest    = errors.New("the custodian refused to sign the attestation")
	errDirectory = errors.New("no hub session is attached")
	errSettled   = errors.New("the attempt's row has already ended")
)

// scriptedBackend is the recording backend with a session and a key read
// that may fail; a cancelled run context fails the session as the library
// does when the attempt's lease ends.
type scriptedBackend struct {
	recordingBackend

	signErr      error
	publicKeyErr error
	// publicKey, when set, is the key the opened share holds.
	publicKey []byte
}

func (b scriptedBackend) SignDigests(
	ctx context.Context, req mpc.SignDigestsRequest, material mpc.Material, transport mpcattempt.Transport,
) ([]chain.Signature, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if b.signErr != nil {
		return nil, b.signErr
	}

	return b.recordingBackend.SignDigests(ctx, req, material, transport)
}

func (b scriptedBackend) PublicKey(ctx context.Context, suite protocol.Suite, material mpc.Material) ([]byte, error) {
	if b.publicKeyErr != nil {
		return nil, b.publicKeyErr
	}

	if b.publicKey != nil {
		return b.publicKey, nil
	}

	return b.recordingBackend.PublicKey(ctx, suite, material)
}

// refusingAttestor is a party whose custodian refuses to sign an
// activation attestation.
type refusingAttestor struct{ *mpcParty }

func (refusingAttestor) SignActivationAttestation(
	context.Context, domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	return nil, errAttest
}

// failingDirectoryAttempts is a registry whose directory cannot be reached.
type failingDirectoryAttempts struct{ recordingAttempts }

func (failingDirectoryAttempts) Directory() (mpcattempt.Directory, error) { return nil, errDirectory }

// silentDirectoryAttempts is a registry whose directory never answers a
// lookup: the hub keeps the session but withholds the answer.
type silentDirectoryAttempts struct{ recordingAttempts }

func (silentDirectoryAttempts) Directory() (mpcattempt.Directory, error) {
	return silentDirectory{}, nil
}

type silentDirectory struct{}

func (silentDirectory) ResolveSigners(ctx context.Context, _ []ids.SignerID) ([]pairing.SignerBundle, error) {
	<-ctx.Done()

	return nil, errDirectory
}

// settledAttempts is a registry that refuses to register the attempt, as it
// refuses one whose row has already ended.
type settledAttempts struct{ recordingAttempts }

func (settledAttempts) Open(
	ctx context.Context, _ mpc.AttemptBinding, _ pairing.Roster, _ ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	return mpcattempt.OpenedAttempt{Transport: nil, Context: ctx, Quiesce: nil, Release: nil}, errSettled
}

// cancelledAttempts is a registry whose run context is already cancelled:
// the attempt's lease ended as the session started.
type cancelledAttempts struct{ recordingAttempts }

func (a cancelledAttempts) Open(
	ctx context.Context, binding mpc.AttemptBinding, roster pairing.Roster, self ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	opened, err := a.recordingAttempts.Open(ctx, binding, roster, self)

	cancelled, cancel := context.WithCancel(opened.Context)
	cancel()

	opened.Context = cancelled

	return opened, err
}

// The share a self-test of a try opens is zeroed whichever way the run ends
// after the open: a session that succeeds, an opened share whose key is not
// the challenge's, a session that fails or whose lease ended, a key the
// library cannot read, and an attestation the custodian refuses to sign.
// Nothing is opened before the attempt is registered: a challenge naming a
// key other than the one the node knows without opening, a roster that
// cannot be resolved, a lookup the hub never answers -- which ends at the
// attempt's own deadline -- and an attempt the registry refuses all end
// with nothing opened. A run that registered its attempt hands back its
// release whichever way it ends.
func TestTheTrySelfTestZeroesTheShareOnEveryExit(t *testing.T) {
	t.Parallel()

	type exit struct {
		name          string
		roles         []transfer.Role
		doubles       func(t *testing.T, fixture *tryVault) tryDoubles
		otherKey      bool
		refuseAttests bool
		err           error
		// opens is how many shares the run opens.
		opens int
		// registers is whether the run registers its attempt, and so hands
		// back a release.
		registers bool
		// within, when set, is how long the attempt has left by the node's
		// clock.
		within time.Duration
	}

	both := []transfer.Role{transfer.RoleKept, transfer.RoleNew}
	backend := func(fixture *tryVault, signErr, publicKeyErr error) mpcattempt.MPC {
		return scriptedBackend{
			recordingBackend: recordingBackend{into: newRecorder(), key: fixture.key},
			signErr:          signErr, publicKeyErr: publicKeyErr,
		}
	}
	registry := func(fixture *tryVault) recordingAttempts {
		return recordingAttempts{into: newRecorder(), directory: fixture.live.directory}
	}

	exits := []exit{
		{name: "a session that succeeds", roles: both, err: nil, opens: 1, registers: true},
		{name: "a challenge naming another key", roles: both, otherKey: true, err: errorz.CeremonyPublicKeyMismatch},
		{
			name: "an opened share holding another key", roles: []transfer.Role{transfer.RoleNew},
			err: errorz.CeremonyPublicKeyMismatch, opens: 1, registers: true,
			doubles: func(t *testing.T, fixture *tryVault) tryDoubles {
				t.Helper()

				return tryDoubles{backend: scriptedBackend{
					recordingBackend: recordingBackend{into: newRecorder(), key: fixture.key}, publicKey: otherKey(t),
				}}
			},
		},
		{name: "a roster that cannot be resolved", roles: both, err: errDirectory,
			doubles: func(_ *testing.T, fixture *tryVault) tryDoubles {
				return tryDoubles{attempts: failingDirectoryAttempts{registry(fixture)}}
			}},
		{name: "a lookup the hub never answers", roles: both, err: errDirectory, within: 50 * time.Millisecond,
			doubles: func(_ *testing.T, fixture *tryVault) tryDoubles {
				return tryDoubles{attempts: silentDirectoryAttempts{registry(fixture)}}
			}},
		{name: "an attempt whose row has already ended", roles: both, err: errSettled,
			doubles: func(_ *testing.T, fixture *tryVault) tryDoubles {
				return tryDoubles{attempts: settledAttempts{registry(fixture)}}
			}},
		{
			name:  "a failed session",
			roles: both,
			err:   errSession,
			opens: 1, registers: true,
			doubles: func(_ *testing.T, fixture *tryVault) tryDoubles {
				return tryDoubles{backend: backend(fixture, errSession, nil)}
			},
		},
		{name: "a session whose lease ended", roles: both, err: context.Canceled, opens: 1, registers: true,
			doubles: func(_ *testing.T, fixture *tryVault) tryDoubles {
				return tryDoubles{backend: backend(fixture, nil, nil), attempts: cancelledAttempts{registry(fixture)}}
			}},
		{
			name:  "a key the library cannot read",
			roles: []transfer.Role{transfer.RoleNew},
			err:   errPublicKey,
			opens: 1, registers: true,
			doubles: func(_ *testing.T, fixture *tryVault) tryDoubles {
				return tryDoubles{backend: backend(fixture, nil, errPublicKey)}
			},
		},
		{
			name:          "an attestation the custodian refuses to sign",
			roles:         both,
			refuseAttests: true,
			err:           errAttest,
			opens:         1,
			registers:     true,
		},
	}

	for _, exit := range exits {
		for _, role := range exit.roles {
			t.Run(exit.name+", "+string(role)+" holder", func(t *testing.T) {
				t.Parallel()

				fixture := newTryVault(t)

				party, quorum := fixture.live.parties[0], fixture.keptQuorum()
				if role == transfer.RoleNew {
					party, quorum = fixture.newcomer, fixture.newQuorum()
				}

				doubles := tryDoubles{}
				if exit.doubles != nil {
					doubles = exit.doubles(t, fixture)
				}

				if exit.refuseAttests {
					doubles.identity = refusingAttestor{party}
				}

				request := fixture.selfTest(quorum)
				if exit.otherKey {
					request.Challenge.PublicKey = otherKey(t)
				}

				if exit.within > 0 {
					request.Attempt.ExpiresAt = fixture.live.now.Add(exit.within)
				}

				run := fixture.run(party, role, doubles)

				ended := make(chan struct{})

				var (
					release func()
					err     error
				)

				go func() {
					defer close(ended)

					_, release, err = run.execution.RunTrySelfTest(t.Context(), request)
				}()

				select {
				case <-ended:
				case <-time.After(10 * time.Second):
					require.FailNow(t, "the run did not end within its attempt's deadline")
				}

				require.Equal(t, exit.registers, release != nil, "the run handed back a release it does not hold")

				if exit.err == nil {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, exit.err)
				}

				require.Len(t, run.custody.taken(), exit.opens, "the run opened another number of shares")
				run.custody.requireZeroed(t)
			})
		}
	}
}
