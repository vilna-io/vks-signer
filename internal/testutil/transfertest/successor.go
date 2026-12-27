package transfertest

import (
	"context"
	"crypto/rand"
	"slices"
	"testing"
	"time"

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
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// selfTestDeadline is how far ahead a self-test request's deadline is set,
// the hub's attempt lifetime.
const selfTestDeadline = 2 * time.Minute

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

// Later is r again as a later try of the account under a fresh attempt:
// the same newcomer, kept holders and seat, and the try's manifest at
// keyEpoch for the current version. No node admits it yet.
func (w *World) Later(r Restoration, keyEpoch uint64) Restoration {
	later := r
	later.Manifest = w.Manifest(keyEpoch)
	later.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))

	return later
}

// Complete has every holder of the current version accept draft through its
// own transfers, a holder of the account at key epoch 0 keeping its
// certificate as history first, and is the final certificate the hub makes
// of their acceptances, in holder order.
func (w *World) Complete(t *testing.T, draft *artifacts.AccountCertificate) *artifacts.AccountCertificate {
	t.Helper()

	acceptances := make([]artifact.Signed, 0, len(w.Holders()))

	for _, holder := range w.Holders() {
		transfers := w.Transfers(t, holder)
		require.NoError(t, transfers.RecordHeld(t.Context(), w.Account.ID, *CertificateFrame(w.Account.Certificate)))

		outcome, err := transfers.AcceptDraft(t.Context(), w.Account.ID, draftFrame(draft))
		require.NoError(t, err)
		require.Nil(t, outcome.Refusal, "party %s refused the draft", holder.ID)
		require.NotNil(t, outcome.Acceptance, "party %s answered the draft with no acceptance", holder.ID)

		signed, err := artifact.Decode(outcome.Acceptance)
		require.NoError(t, err)

		acceptances = append(acceptances, signed)
	}

	return w.Final(t, draft, acceptances...)
}

// draftFrame is the frame the hub announces draft in: its canonical bytes
// and no acceptance.
func draftFrame(draft *artifacts.AccountCertificate) pairing.CertificateFrame {
	return pairing.CertificateFrame{Canonical: draft.Canonical(), Acceptances: nil}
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

	transports := backuptest.NewMesh(members)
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

	backuptest.RunAll(t, len(members), func(i int) {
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

	nonce := make([]byte, backuptest.ActivationNonceLen)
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
