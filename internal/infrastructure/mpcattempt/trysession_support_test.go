package mpcattempt_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A transfer try of a world's account on its real nodes, each with its own
// database, backend and custodian: L's seat was restored by N, every kept
// holder admitted the try, and each node runs its native half of a
// self-test over its own rows, as the signer process composes it.

// tryWorld is the world, its restoration and the native half of every
// holder of the try's target.
type tryWorld struct {
	world       *transfertest.World
	restoration transfertest.Restoration
	signers     map[ids.SignerID]*trySigner
}

// trySigner is one node's native half: its execution and the registry it
// opens attempts in.
type trySigner struct {
	party     *transfertest.Party
	attempts  *meshAttempts
	execution *mpcattempt.Execution
}

func newTryWorld(t *testing.T) *tryWorld {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	restoration := world.RestoreSeat(t, world.Parties[len(world.Parties)-1])

	for _, kept := range restoration.Kept {
		outcome, err := world.Transfers(t, kept).AdmitManifest(t.Context(),
			world.Admission(restoration.Manifest, restoration.AttemptID))
		require.NoError(t, err)
		require.NotNil(t, outcome.KeyAttestation, "kept holder %s did not admit the try", kept.ID)
	}

	trial := &tryWorld{world: world, restoration: restoration, signers: map[ids.SignerID]*trySigner{}}

	for _, party := range append(slices.Clone(restoration.Kept), restoration.New) {
		attempts := &meshAttempts{directory: world.Directory(), mu: sync.Mutex{}, transport: nil, bindings: nil}
		trial.signers[party.ID] = &trySigner{
			party: party, attempts: attempts,
			execution: mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
				Backend:  nativeBackend{backend: party.Backend},
				Attempts: attempts,
				Bindings: storeBindings{
					accounts: postgres.NewAccountRepo(
						party.Worker,
					),
					versions:  postgres.NewVaultVersionRepo(party.Worker),
					materials: postgres.NewMaterialRepo(party.Worker),
				},
				Tries: storeTries{
					selfTests: postgres.NewSelfTestRepo(party.Worker), tries: postgres.NewTransferRepo(party.Worker),
				},
				Custody:  party.Custodian.Material(),
				Identity: party.Custodian,
				Chains:   transfertest.Chains(),
				Now:      func() time.Time { return time.Now().UTC() },
			}),
		}
	}

	return trial
}

// quorumsWithN are the target's minimal quorums that contain N, each in id
// order.
func (w *tryWorld) quorumsWithN(t *testing.T) [][]ids.SignerID {
	t.Helper()

	minimal, err := w.world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	var quorums [][]ids.SignerID

	for _, quorum := range minimal {
		if !slices.Contains(quorum, w.restoration.New.ID.UUID()) {
			continue
		}

		quorums = append(quorums, signersOf(quorum))
	}

	require.NotEmpty(t, quorums, "no minimal quorum of the target contains N")

	return quorums
}

func signersOf(quorum accessrule.Quorum) []ids.SignerID {
	members := make([]ids.SignerID, len(quorum))
	for i, member := range quorum {
		members[i] = ids.SignerID(member)
	}

	return members
}

// challenge is a fresh challenge of the try under attemptID, as the hub
// names the try: its account, manifest hash and key epoch, and the base
// certificate's key.
func (w *tryWorld) challenge(t *testing.T, attemptID ids.AttemptID) *artifacts.ActivationChallenge {
	t.Helper()

	nonce := make([]byte, activationNonceLen)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	return &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: w.world.Account.ID.UUID(),
		AccountManifestHash: w.restoration.Manifest.Hash(), KeyEpoch: w.restoration.Manifest.KeyEpoch,
		AttemptID: attemptID.UUID(), PublicKey: w.world.Account.Certificate.PublicKey, Nonce: nonce,
	}
}

// selfTest has every member of quorum adopt one self-test of the try and
// begin it, runs every member's native half together over one mesh, ends
// each member's row with what its run returned, and returns the challenge,
// the results and the errors, in quorum order.
func (w *tryWorld) selfTest(
	t *testing.T, quorum []ids.SignerID,
) (*artifacts.ActivationChallenge, []mpc.ActivationResult, []error) {
	t.Helper()

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	challenge := w.challenge(t, attemptID)

	transports := newMesh(quorum)
	requests := make([]mpc.ActivationRequest, len(quorum))

	for i, member := range quorum {
		signer := w.signers[member]
		signer.attempts.use(transports[member])
		requests[i] = mpc.ActivationRequest{
			Attempt: w.adopt(t, signer.party, attemptID, quorum, challenge), Challenge: challenge, Quorum: quorum,
		}
	}

	results := make([]mpc.ActivationResult, len(quorum))
	failures := make([]error, len(quorum))

	run(t, len(quorum), func(i int) {
		results[i], _, failures[i] = w.signers[quorum[i]].execution.RunTrySelfTest(t.Context(), requests[i])
	})

	for i, member := range quorum {
		w.end(t, w.signers[member].party, attemptID, results[i], failures[i])
	}

	return challenge, results, failures
}

// adopt stores a pending self-test of the try for quorum on party, in a
// unit that locks the try's vault row first, begins it, and returns it as
// the store reads it.
func (w *tryWorld) adopt(
	t *testing.T, party *transfertest.Party, attemptID ids.AttemptID, quorum []ids.SignerID,
	challenge *artifacts.ActivationChallenge,
) *account.Attempt {
	t.Helper()

	now := time.Now().UTC()
	request := challenge.Canonical()
	selfTests := postgres.NewSelfTestRepo(party.Worker)

	var stored bool

	err := postgres.NewManager(party.Worker).Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := postgres.NewVaultRepo(party.Worker).GetLockByVaultID(ctx, w.world.VaultID())
		if lockErr != nil {
			return lockErr
		}

		var putErr error

		stored, putErr = selfTests.Put(ctx, transfer.SelfTest{
			AttemptID: attemptID, AccountID: w.world.Account.ID, KeyEpoch: w.restoration.Manifest.KeyEpoch,
			TryAttemptID: w.restoration.AttemptID,
			Quorum:       slices.SortedFunc(slices.Values(quorum), ids.SignerID.Compare),
			RequestBytes: request, RequestHash: sha256Of(request), ExpiresAt: now.Add(2 * time.Minute),
			ParentExpiresAt: now.Add(transfer.MaxSelfTestLifetime), CreatedAt: now,
		})

		return putErr
	})
	require.NoError(t, err)
	require.True(t, stored, "the self-test was stored already")

	begun, err := selfTests.Begin(t.Context(), attemptID, now)
	require.NoError(t, err)
	require.True(t, begun)

	adopted, found, err := selfTests.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.True(t, found)

	return adopted
}

// end ends party's self-test with its run's attestation, or as failed.
func (*tryWorld) end(
	t *testing.T, party *transfertest.Party, attemptID ids.AttemptID, result mpc.ActivationResult, failure error,
) {
	t.Helper()

	selfTests := postgres.NewSelfTestRepo(party.Worker)
	now := time.Now().UTC()

	var (
		ended bool
		err   error
	)

	if failure == nil {
		ended, err = selfTests.Succeed(t.Context(), attemptID, result.Attestation.Canonical,
			sha256Of(result.Attestation.Canonical), now)
	} else {
		ended, err = selfTests.Fail(t.Context(), attemptID, account.AttemptStateFailed, "BACKEND_FAILURE", "", now)
	}

	require.NoError(t, err)
	require.True(t, ended)
}

func sha256Of(value []byte) string {
	digest := sha256.Sum256(value)

	return "sha256:" + hex.EncodeToString(digest[:])
}

// meshAttempts is a node's registry of live attempts over one mesh: it
// resolves peers through the world's honest directory and records every
// binding an attempt was opened under.
type meshAttempts struct {
	directory mpcattempt.Directory

	mu        sync.Mutex
	transport mpcattempt.Transport
	bindings  []mpc.AttemptBinding
}

func (a *meshAttempts) Directory() (mpcattempt.Directory, error) { return a.directory, nil }

func (a *meshAttempts) Open(
	_ context.Context, binding mpc.AttemptBinding, _ pairing.Roster, _ ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.bindings = append(a.bindings, binding)

	return mpcattempt.OpenedAttempt{
		Transport: a.transport, Context: context.Background(), Quiesce: func() {}, Release: func() {},
	}, nil
}

func (a *meshAttempts) use(transport mpcattempt.Transport) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.transport = transport
}

func (a *meshAttempts) taken() []mpc.AttemptBinding {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.bindings)
}

// storeBindings is a node's reads an attempt runs under, from its own
// database, as the signer process composes them.
type storeBindings struct {
	accounts  *postgres.AccountRepo
	versions  *postgres.VaultVersionRepo
	materials *postgres.MaterialRepo
}

func (b storeBindings) Account(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	return b.accounts.GetByAccountID(ctx, accountID)
}

func (b storeBindings) Material(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, bool, error) {
	return b.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

func (b storeBindings) VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error) {
	return b.versions.VersionByHash(ctx, vaultHash)
}

func (b storeBindings) Membership(ctx context.Context, vaultID ids.VaultID) (vault.Membership, bool, error) {
	return b.versions.Membership(ctx, vaultID)
}

func (b storeBindings) RemovedParticipants(
	ctx context.Context,
	vaultID ids.VaultID,
) ([]vault.RemovedParticipant, error) {
	return b.versions.RemovedParticipants(ctx, vaultID)
}

func (b storeBindings) CurrentFinal(ctx context.Context, vaultID ids.VaultID) (vault.Version, bool, error) {
	return b.versions.CurrentFinal(ctx, vaultID)
}

// storeTries is a node's reads of its tries and its restored share.
type storeTries struct {
	selfTests *postgres.SelfTestRepo
	tries     *postgres.TransferRepo
}

func (s storeTries) TryOf(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error) {
	return s.selfTests.TryOf(ctx, attemptID)
}

func (s storeTries) Restored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error) {
	return s.tries.Restored(ctx, accountID)
}
