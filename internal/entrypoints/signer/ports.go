package signer

import (
	"context"
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The runtime, the executor and the adapters each declare the narrow port they
// call, in their own vocabulary, so none of them names another's package. The
// adapters below join the two sides at the one place allowed to see both.

// hubDialer is the gRPC adapter as the supervisor's dialer: the adapter returns
// its concrete stream, and the supervisor names it by the methods it calls.
type hubDialer struct{ client *hubclient.Client }

// NewHubDialer presents the gRPC adapter as the supervisor's dialer.
func NewHubDialer(client *hubclient.Client) announcementresponder.Dialer {
	return hubDialer{client: client}
}

func (d hubDialer) Connect(ctx context.Context, endpoint string) (announcementresponder.Stream, error) {
	stream, err := d.client.Connect(ctx, endpoint)
	if err != nil {
		return nil, err //nolint:wrapcheck // the adapter's own wrapped error, passed through unchanged.
	}

	return stream, nil
}

// mpcBackend is the cb-mpc adapter as the executor's backend: both name the
// transport a native call talks through, each as its own interface.
type mpcBackend struct{ backend *cbmpc.Backend }

// NewMPCBackend presents the cb-mpc adapter as the executor's backend.
func NewMPCBackend(backend *cbmpc.Backend) mpcattempt.MPC { return mpcBackend{backend: backend} }

func (b mpcBackend) Descriptors() []mpc.Descriptor { return b.backend.Descriptors() }

func (b mpcBackend) CreateShare(
	ctx context.Context, req mpc.CreateShareRequest, transport mpcattempt.Transport,
) (mpc.CreateShareResult, error) {
	return b.backend.CreateShare(ctx, req, transport) //nolint:wrapcheck // the adapter's own wrapped error.
}

func (b mpcBackend) SignDigests(
	ctx context.Context, req mpc.SignDigestsRequest, material mpc.Material, transport mpcattempt.Transport,
) ([]chain.Signature, error) {
	return b.backend.SignDigests(ctx, req, material, transport) //nolint:wrapcheck // the adapter's own wrapped error.
}

func (b mpcBackend) OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error) {
	return b.backend.OwnPublicShare(ctx, material) //nolint:wrapcheck // the adapter's own wrapped error.
}

func (b mpcBackend) PublicKey(ctx context.Context, suite protocol.Suite, material mpc.Material) ([]byte, error) {
	return b.backend.PublicKey(ctx, suite, material) //nolint:wrapcheck // the adapter's own wrapped error.
}

// nativeAttempts is the runtime's registry of live attempts as the executor's
// registry: the executor asks for an opened attempt and the runtime answers in
// its own type.
type nativeAttempts struct {
	relay *workersannouncementresponder.Relay
}

// NewNativeAttempts presents the runtime's registry as the executor's registry.
func NewNativeAttempts(relay *workersannouncementresponder.Relay) mpcattempt.Attempts {
	return nativeAttempts{relay: relay}
}

func (a nativeAttempts) Directory() (mpcattempt.Directory, error) {
	directory, err := a.relay.Directory()
	if err != nil {
		return nil, err //nolint:wrapcheck // the registry's own wrapped error, passed through unchanged.
	}

	return directory, nil
}

func (a nativeAttempts) Open(
	ctx context.Context, binding mpc.AttemptBinding, roster pairing.Roster, self ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	opened, err := a.relay.Open(ctx, binding, roster, self)

	return mpcattempt.OpenedAttempt{
		Transport: opened.Transport,
		Context:   opened.Context,
		Quiesce:   opened.Quiesce,
		Release:   opened.Release,
	}, err //nolint:wrapcheck // the registry's own wrapped error, passed through unchanged.
}

// backupAccounts is the node's account, share and certificate repositories
// as the backup rounds' account reader: the account row, the sealed share of
// one key epoch and the certificate of one key epoch.
type backupAccounts struct {
	accounts     *postgres.AccountRepo
	materials    *postgres.MaterialRepo
	certificates *postgres.CertificateRepo
}

func (a backupAccounts) GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	return a.accounts.GetByAccountID(ctx, accountID) //nolint:wrapcheck // the repository's own wrapped error.
}

func (a backupAccounts) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	//nolint:wrapcheck // the repository's own wrapped error.
	return a.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

func (a backupAccounts) Certificate(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Certificate, bool, error) {
	//nolint:wrapcheck // the repository's own wrapped error.
	return a.certificates.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

// transfersAdapter is the transfers as the announcement responder's ports: a
// transfer's account manifest reaches the admission through the manifest
// door, naming the base key epoch the frame carried; the hub's abort of an
// attempt reaches the tries as it arrived; a held account's complete
// certificate reaches the record of a try's base as it arrived; a restore
// request reaches the issuer with the session's directory, which the
// responder names in its own vocabulary; and a restore bundle reaches the
// restorer. Each outcome comes back as the service answered it.
type transfersAdapter struct {
	transfers *transferservice.Transfers
}

func (a transfersAdapter) AdmitManifest(
	ctx context.Context, manifest workersannouncementresponder.TransferManifest,
) (transfer.Outcome, error) {
	//nolint:wrapcheck // the service's own wrapped error.
	return a.transfers.AdmitManifest(ctx, transferservice.Admission{
		AccountID: manifest.AccountID, AttemptID: manifest.AttemptID, Manifest: manifest.Manifest,
		BaseKeyEpoch: null.From(manifest.BaseKeyEpoch), Certificate: nil, Proofs: manifest.Proofs,
	})
}

func (a transfersAdapter) Abort(ctx context.Context, abort pairing.CeremonyAbort) error {
	return a.transfers.Abort(ctx, abort) //nolint:wrapcheck // the service's own wrapped error.
}

func (a transfersAdapter) RecordHeld(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) error {
	return a.transfers.RecordHeld(ctx, accountID, frame) //nolint:wrapcheck // the service's own wrapped error.
}

func (a transfersAdapter) AcceptDraft(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Outcome, error) {
	return a.transfers.AcceptDraft(ctx, accountID, frame) //nolint:wrapcheck // the service's own wrapped error.
}

func (a transfersAdapter) Issue(
	ctx context.Context, req pairing.RestoreRequest, directory workersannouncementresponder.Directory,
) (transfer.Outcome, error) {
	//nolint:wrapcheck // the service's own wrapped error.
	return a.transfers.Issue(ctx, req, transferservice.Directory(directory))
}

func (a transfersAdapter) Restore(ctx context.Context, bundle pairing.RestoreBundle) (transfer.Outcome, error) {
	return a.transfers.Restore(ctx, bundle) //nolint:wrapcheck // the service's own wrapped error.
}

// trySelfTests is the self-tests of transfer tries as the announcement
// responder's port: a request reaches the admission as the frame carried it,
// and each answer comes back as the service gave it.
type trySelfTests struct {
	selfTests *transferservice.SelfTests
}

func (a trySelfTests) Admit(
	ctx context.Context, req workersannouncementresponder.TrySelfTestRequest,
) (workersannouncementresponder.TrySelfTestAdmission, error) {
	admitted, err := a.selfTests.Admit(ctx, transferservice.SelfTestRequest{
		AttemptID: req.AttemptID, Challenge: req.Challenge, Quorum: req.Quorum, DeadlineUnixMs: req.DeadlineUnixMs,
	})

	return workersannouncementresponder.TrySelfTestAdmission{
		Attempt: admitted.Attempt, ParentExpiresAt: admitted.ParentExpiresAt, Quorum: admitted.Quorum,
		Refusal: admitted.Refusal, Silent: admitted.Silent,
	}, err //nolint:wrapcheck // the service's own wrapped error.
}

//nolint:revive // the attempt, its cap, whether it is stored, and the failure.
func (a trySelfTests) Attempt(
	ctx context.Context, attemptID ids.AttemptID,
) (*account.Attempt, time.Time, bool, error) {
	return a.selfTests.Attempt(ctx, attemptID) //nolint:wrapcheck // the service's own wrapped error.
}

func (a trySelfTests) Begin(ctx context.Context, attemptID ids.AttemptID) error {
	return a.selfTests.Begin(ctx, attemptID) //nolint:wrapcheck // the service's own wrapped error.
}

func (a trySelfTests) Succeed(
	ctx context.Context, attemptID ids.AttemptID, response artifact.Response,
) (*account.Attempt, error) {
	return a.selfTests.Succeed(ctx, attemptID, response) //nolint:wrapcheck // the service's own wrapped error.
}

func (a trySelfTests) Fail(
	ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code string,
) (bool, error) {
	return a.selfTests.Fail(ctx, attemptID, state, code) //nolint:wrapcheck // the service's own wrapped error.
}

// adoptedAttempts is the attempts the relay answers for when this process
// is not running them: the ceremony attempts first, then the self-tests of
// transfer tries. The rule holds one way only: a self-test never takes an id
// a ceremony attempt holds, but a ceremony attempt is adopted without reading
// the self-tests, so it can later take an id a self-test holds. From then on
// the ceremony's row is the one read for that id, and a later run of the
// self-test is answered, or refused once that row has ended, by it. Both
// attempts are the hub's own, and neither reaches the other's key material.
type adoptedAttempts struct {
	ceremonies workersannouncementresponder.AdoptedAttempts
	selfTests  workersannouncementresponder.AdoptedAttempts
}

func (a adoptedAttempts) Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	attempt, found, err := a.ceremonies.Attempt(ctx, attemptID)
	if err != nil || found {
		return attempt, found, err //nolint:wrapcheck // the service's own wrapped error.
	}

	return a.selfTests.Attempt(ctx, attemptID) //nolint:wrapcheck // the repository's own wrapped error.
}

// backupCustody is the custodian's recovery and material halves as the share
// backups' custody: it seals the node's recovery private keys and opens its
// shares, and reaches no other key.
type backupCustody struct {
	recovery *keyprotector.RecoveryCustodian
	material *keyprotector.MaterialCustodian
}

func (c backupCustody) SealRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	return c.recovery.Seal(ctx, binding, plaintext) //nolint:wrapcheck // the custodian's own wrapped error.
}

func (c backupCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	return c.material.Open(ctx, binding, sealed) //nolint:wrapcheck // the custodian's own wrapped error.
}
