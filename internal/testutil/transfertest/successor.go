package transfertest

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

const (
	// challengeNonceLen is the length of an activation challenge's nonce.
	challengeNonceLen = 32
	// selfTestDeadline is how far ahead a self-test request's deadline is
	// set, the hub's attempt lifetime.
	selfTestDeadline = 2 * time.Minute
	// meshInboxSize buffers every ordered pair of a quorum: the library
	// sends several messages of a round before any peer reads them.
	meshInboxSize = 64
	// meshTimeout turns a protocol that stopped into a named failure.
	meshTimeout = time.Minute
	// quorumTimeout bounds one quorum's whole self-test.
	quorumTimeout = 2 * time.Minute
)

// Tested is a restored try every holder of its target attested and every
// minimal quorum of the target self-tested, each through the node's own
// services: KeyAttestations is each holder's key attestation as its
// manifest door answers it, by signer, and ActivationTests one test per
// minimal quorum, in the order of the rule's quorums, as a certificate
// carries it.
type Tested struct {
	Restoration

	KeyAttestations map[ids.SignerID]artifact.Signed
	ActivationTests []*artifacts.ActivationTest
}

// Test has every holder of the restored try r attest its key and every
// minimal quorum of the target self-test the try, as an honest hub asks
// them to. Every kept holder admits the try through its manifest door,
// which signs its key attestation; the new holder's door answers the one
// it stored with its restored share. Each quorum then runs one self-test:
// every member admits the hub's request through its own self-test service,
// runs its native half on its own backend over an in-memory mesh, with the
// share the try holds, and stores its result.
func (w *World) Test(t *testing.T, r Restoration) Tested {
	t.Helper()

	tested := Tested{Restoration: r, KeyAttestations: map[ids.SignerID]artifact.Signed{}, ActivationTests: nil}

	for _, holder := range w.Holders() {
		outcome, err := w.Transfers(t, holder).AdmitManifest(t.Context(), w.Admission(r.Manifest, r.AttemptID))
		require.NoError(t, err)
		require.Nil(t, outcome.Refusal, "party %s refused the try's manifest", holder.ID)
		require.NotNil(t, outcome.KeyAttestation, "party %s answered no key attestation", holder.ID)

		tested.KeyAttestations[holder.ID] = artifact.Signed{
			Canonical: outcome.KeyAttestation.Canonical, IdentitySignature: outcome.KeyAttestation.IdentitySignature,
		}
	}

	quorums, err := w.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for _, quorum := range quorums {
		tested.ActivationTests = append(tested.ActivationTests, w.selfTest(t, r, quorum))
	}

	return tested
}

// Draft is the draft of the certificate that continues the world's account
// with the tested try: layout 2, the try's manifest, key epoch, attempt and
// target version, the account's key and address, the base certificate as
// the one it continues, the vault's lineage up to the target, every
// holder's key attestation in signer order and every quorum's activation
// test, and no acceptance.
func (w *World) Draft(t *testing.T, tested Tested) *artifacts.AccountCertificate {
	t.Helper()

	base := w.Account.Certificate
	manifest := tested.Manifest

	draft := &artifacts.AccountCertificate{
		Version:                 artifacts.AccountCertificateVersion2,
		AccountID:               base.AccountID,
		VaultManifest:           w.Current,
		VaultHash:               w.Current.Hash(),
		AccountManifest:         manifest,
		AccountManifestHash:     manifest.Hash(),
		KeyEpoch:                manifest.KeyEpoch,
		DKGAttemptID:            tested.AttemptID.UUID(),
		PublicKey:               base.PublicKey,
		Address:                 base.Address,
		DKGAttestations:         nil,
		ActivationTests:         slices.Clone(tested.ActivationTests),
		Acceptances:             nil,
		CreatedAtUnixMs:         time.Now().UnixMilli(),
		KeyAttestations:         nil,
		PreviousCertificateHash: base.Hash(),
		Lineage:                 slices.Clone(w.lineage),
	}

	for _, holder := range w.Holders() {
		signed, attested := tested.KeyAttestations[holder.ID]
		require.True(t, attested, "party %s attested no key of the try", holder.ID)

		attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
		require.NoError(t, err)

		attestation.IdentitySignature = signed.IdentitySignature
		draft.KeyAttestations = append(draft.KeyAttestations, attestation)
	}

	return draft
}

// selfTest runs one self-test of the try r for quorum and returns it as a
// certificate carries it: the quorum, the challenge's hash, the signature
// the quorum's result party received and every member's attestation.
func (w *World) selfTest(t *testing.T, r Restoration, quorum accessrule.Quorum) *artifacts.ActivationTest {
	t.Helper()

	members := make([]ids.SignerID, len(quorum))
	for i, member := range quorum {
		members[i] = ids.SignerID(member)
	}

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	challenge := w.tryChallenge(t, r, attemptID)
	request := transferservice.SelfTestRequest{
		AttemptID: attemptID, Challenge: challenge.Canonical(), Quorum: members,
		DeadlineUnixMs: time.Now().Add(selfTestDeadline).UnixMilli(),
	}

	transports := newMesh(members)
	parties := make([]*Party, len(members))
	services := make([]*transferservice.SelfTests, len(members))
	runs := make([]mpc.ActivationRequest, len(members))

	for i, member := range members {
		parties[i] = w.partyOf(t, member)
		services[i] = selfTests(t, parties[i])

		admitted, err := services[i].Admit(t.Context(), request)
		require.NoError(t, err)
		require.Nil(t, admitted.Refusal, "party %s refused the self-test", member)
		require.NotNil(t, admitted.Attempt, "party %s did not adopt the self-test: %s", member, admitted.Silent)
		require.NoError(t, services[i].Begin(t.Context(), attemptID))

		runs[i] = mpc.ActivationRequest{Attempt: admitted.Attempt, Challenge: challenge, Quorum: admitted.Quorum}
	}

	results := make([]mpc.ActivationResult, len(members))
	errs := make([]error, len(members))

	runQuorum(t, len(members), func(i int) {
		var release func()

		results[i], release, errs[i] = w.execution(parties[i], transports[members[i]]).
			RunTrySelfTest(t.Context(), runs[i])
		if release != nil {
			release()
		}
	})

	test := &artifacts.ActivationTest{
		QuorumSignerIDs: quorum, ChallengeHash: challenge.Hash(), Signature: nil, Attestations: nil,
	}

	for i, member := range members {
		require.NoError(t, errs[i], "the self-test of party %s", member)

		_, err := services[i].Succeed(t.Context(), attemptID, artifact.Response{
			Canonical: results[i].Attestation.Canonical, IdentitySignature: results[i].Attestation.IdentitySignature,
			QuorumSignature: results[i].QuorumSignature,
		})
		require.NoError(t, err)

		if results[i].QuorumSignature != nil {
			test.Signature = results[i].QuorumSignature
		}

		attestation, err := artifacts.DecodeActivationAttestation(results[i].Attestation.Canonical)
		require.NoError(t, err)

		attestation.IdentitySignature = results[i].Attestation.IdentitySignature
		test.Attestations = append(test.Attestations, attestation)
	}

	require.NotNil(t, test.Signature, "no member of the quorum received the signature")

	return test
}

// tryChallenge is a fresh challenge of the try r under attemptID, as an
// honest hub names it: the try's account, manifest hash and key epoch, and
// the base certificate's key.
func (w *World) tryChallenge(t *testing.T, r Restoration, attemptID ids.AttemptID) *artifacts.ActivationChallenge {
	t.Helper()

	nonce := make([]byte, challengeNonceLen)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	return &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: w.Account.ID.UUID(),
		AccountManifestHash: r.Manifest.Hash(), KeyEpoch: r.Manifest.KeyEpoch, AttemptID: attemptID.UUID(),
		PublicKey: w.Account.Certificate.PublicKey, Nonce: nonce,
	}
}

// partyOf is the world's party with id.
func (w *World) partyOf(t *testing.T, id ids.SignerID) *Party {
	t.Helper()

	index := slices.IndexFunc(w.Parties, func(party *Party) bool { return party.ID == id })
	require.GreaterOrEqual(t, index, 0, "the world made no party %s", id)

	return w.Parties[index]
}

// selfTests composes party's self-tests of transfer tries as the signer
// process does, over its database under the signer process's role. No
// self-test runs outside the ones the fixture runs.
func selfTests(t *testing.T, party *Party) *transferservice.SelfTests {
	t.Helper()

	service, err := transferservice.NewSelfTests(transferservice.SelfTestsParams{
		Manager:      postgres.NewManager(party.Worker),
		Vaults:       postgres.NewVaultRepo(party.Worker),
		Versions:     postgres.NewVaultVersionRepo(party.Worker),
		Accounts:     postgres.NewAccountRepo(party.Worker),
		Materials:    postgres.NewMaterialRepo(party.Worker),
		Certificates: postgres.NewCertificateRepo(party.Worker),
		Histories:    postgres.NewHistoryRepo(party.Worker),
		Tries:        postgres.NewTransferRepo(party.Worker),
		Restores:     postgres.NewTransferRepo(party.Worker),
		SelfTests:    postgres.NewSelfTestRepo(party.Worker),
		Lifecycle:    postgres.NewSelfTestRepo(party.Worker),
		Ceremonies:   postgres.NewCeremonyAttemptRepo(party.Worker),
		Live:         noLiveAttempts{},
		Signer:       party.Custodian,
		Now:          func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)

	return service
}

// execution composes party's native half of an attempt as the signer
// process does, over its own backend, custodian and rows, with its
// transport to the quorum's other members.
func (w *World) execution(party *Party, transport mpcattempt.Transport) *mpcattempt.Execution {
	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  nativeBackend{backend: party.Backend},
		Attempts: meshAttempts{directory: w.Directory(), transport: transport},
		Bindings: attemptBindings{
			VaultVersionRepo: postgres.NewVaultVersionRepo(party.Worker),
			accounts:         postgres.NewAccountRepo(party.Worker), materials: postgres.NewMaterialRepo(party.Worker),
		},
		Tries: tryBindings{
			selfTests: postgres.NewSelfTestRepo(party.Worker), tries: postgres.NewTransferRepo(party.Worker),
		},
		Custody:  party.Custodian.Material(),
		Identity: party.Custodian,
		Chains:   Chains(),
		Now:      func() time.Time { return time.Now().UTC() },
	})
}

// noLiveAttempts is a process that runs no live attempt beyond the one a
// caller runs to its end before the next is asked for.
type noLiveAttempts struct{}

func (noLiveAttempts) Registered(ids.AttemptID) bool { return false }

func (noLiveAttempts) LiveDeadline(ids.AttemptID) (time.Time, bool) { return time.Time{}, false }

// meshAttempts is a node's registry of live attempts over one quorum's
// mesh: it resolves peers through the world's honest directory.
type meshAttempts struct {
	directory mpcattempt.Directory
	transport mpcattempt.Transport
}

func (a meshAttempts) Directory() (mpcattempt.Directory, error) { return a.directory, nil }

func (a meshAttempts) Open(
	ctx context.Context, _ mpc.AttemptBinding, _ pairing.Roster, _ ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	return mpcattempt.OpenedAttempt{
		Transport: a.transport, Context: context.WithoutCancel(ctx), Quiesce: func() {}, Release: func() {},
	}, nil
}

// nativeBackend presents the party's cb-mpc backend as the executor's
// backend, as the signer process's composition joins them.
type nativeBackend struct{ backend *cbmpc.Backend }

func (b nativeBackend) Descriptors() []mpc.Descriptor { return b.backend.Descriptors() }

func (b nativeBackend) CreateShare(
	ctx context.Context, req mpc.CreateShareRequest, transport mpcattempt.Transport,
) (mpc.CreateShareResult, error) {
	return b.backend.CreateShare(ctx, req, transport) //nolint:wrapcheck // a test composition.
}

func (b nativeBackend) SignDigests(
	ctx context.Context, req mpc.SignDigestsRequest, material mpc.Material, transport mpcattempt.Transport,
) ([]chain.Signature, error) {
	return b.backend.SignDigests(ctx, req, material, transport) //nolint:wrapcheck // a test composition.
}

func (b nativeBackend) OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error) {
	return b.backend.OwnPublicShare(ctx, material) //nolint:wrapcheck // a test composition.
}

func (b nativeBackend) PublicKey(ctx context.Context, suite protocol.Suite, material mpc.Material) ([]byte, error) {
	return b.backend.PublicKey(ctx, suite, material) //nolint:wrapcheck // a test composition.
}

// attemptBindings is the party's reads an attempt runs under, from its own
// database, as the signer process composes them.
type attemptBindings struct {
	*postgres.VaultVersionRepo

	accounts  *postgres.AccountRepo
	materials *postgres.MaterialRepo
}

func (b attemptBindings) Account(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	return b.accounts.GetByAccountID(ctx, accountID) //nolint:wrapcheck // a test composition.
}

func (b attemptBindings) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	return b.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch) //nolint:wrapcheck // a test composition.
}

// tryBindings is the party's reads of its tries and its restored share.
type tryBindings struct {
	selfTests *postgres.SelfTestRepo
	tries     *postgres.TransferRepo
}

func (b tryBindings) TryOf(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error) {
	return b.selfTests.TryOf(ctx, attemptID) //nolint:wrapcheck // a test composition.
}

func (b tryBindings) Restored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error) {
	return b.tries.Restored(ctx, accountID) //nolint:wrapcheck // a test composition.
}

var (
	// errMeshPeer is a send to, or a receive from, a party outside the
	// quorum.
	errMeshPeer = errors.New("mesh transport: the party is not a member of the quorum")
	// errMeshStalled is a send or a receive that waited longer than
	// meshTimeout.
	errMeshStalled = errors.New("mesh transport: the peer stopped")
)

// mesh is one member's end of an in-memory transport between the members
// of one quorum, addressed by signer id.
type mesh struct {
	self  ids.SignerID
	inbox map[ids.SignerID]chan []byte
	peers map[ids.SignerID]*mesh
}

func (m *mesh) Send(to ids.SignerID, payload []byte) error {
	peer, known := m.peers[to]
	if !known {
		return werr.Wrapf(errMeshPeer, "%s sends to %s", m.self, to)
	}

	select {
	case peer.inbox[m.self] <- payload:
		return nil
	case <-time.After(meshTimeout):
		return werr.Wrapf(errMeshStalled, "%s sends to %s", m.self, to)
	}
}

func (m *mesh) Receive(from ids.SignerID) ([]byte, error) {
	inbox, known := m.inbox[from]
	if !known {
		return nil, werr.Wrapf(errMeshPeer, "%s receives from %s", m.self, from)
	}

	select {
	case payload := <-inbox:
		return payload, nil
	case <-time.After(meshTimeout):
		return nil, werr.Wrapf(errMeshStalled, "%s receives from %s", m.self, from)
	}
}

// newMesh gives every member a buffered channel per other member, so a
// member may send before its peer reads.
func newMesh(members []ids.SignerID) map[ids.SignerID]*mesh {
	transports := make(map[ids.SignerID]*mesh, len(members))

	for _, member := range members {
		inbox := make(map[ids.SignerID]chan []byte, len(members)-1)

		for _, peer := range members {
			if peer != member {
				inbox[peer] = make(chan []byte, meshInboxSize)
			}
		}

		transports[member] = &mesh{self: member, inbox: inbox, peers: nil}
	}

	for _, transport := range transports {
		transport.peers = transports
	}

	return transports
}

// runQuorum runs fn for every member concurrently and waits for all of
// them: a multi-party computation stops when one side is late, and the
// bounded wait names that as a failure instead of a hung test.
func runQuorum(t *testing.T, members int, fn func(index int)) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)

		var workers sync.WaitGroup

		for index := range members {
			workers.Go(func() { fn(index) })
		}

		workers.Wait()
	}()

	select {
	case <-done:
	case <-time.After(quorumTimeout):
		t.Fatal("the self-test of a quorum never finished")
	}
}
