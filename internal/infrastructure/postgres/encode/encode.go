// Package encode maps domain values to generated sqlc parameters.
package encode

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type Encoder struct{}

func New() *Encoder { return &Encoder{} }

func (*Encoder) HubPairingInsert(value *pairing.HubPairing) sqlc.HubPairingInsertParams {
	return sqlc.HubPairingInsertParams{
		HubID: value.HubID.UUID(), IdentityPublicKey: value.IdentityPublicKey,
		IdentityFingerprint: value.IdentityFingerprint, Endpoint: value.Endpoint,
		SessionGeneration: value.SessionGeneration, PairedAt: pgconv.Timestamptz(value.PairedAt),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

// VaultInsert stores a vault row with its first version and, when the row
// holds one, the root entry of that version: a first version of the row's
// vault, the one the row stores.
func (*Encoder) VaultInsert(value *vault.Vault) (sqlc.VaultInsertParams, error) {
	var none sqlc.VaultInsertParams

	if value.RootEntry != nil {
		err := firstVersionOf(value.RootEntry.Manifest, value.VaultID)
		if err != nil {
			return none, err
		}

		if value.RootEntry.Manifest.Hash() != value.VaultHash {
			return none, werr.Wrapf(errorz.StorageFailure, "the root entry is not the first version it is stored with")
		}
	}

	rootEntry, err := rootEntryFor(value.RootEntry)
	if err != nil {
		return none, err
	}

	return sqlc.VaultInsertParams{
		VaultID: value.VaultID.UUID(), VaultHash: value.VaultHash, State: string(value.State),
		ManifestCanonical: value.Manifest.Canonical(), RootEntryCanonical: rootEntry,
		ReceivedAt: pgconv.Timestamptz(value.ReceivedAt), ExpiresAt: pgconv.Timestamptz(value.ExpiresAt),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}, nil
}

func (*Encoder) VaultDecision(value *vault.Vault) sqlc.VaultUpdateDecisionParams {
	params := sqlc.VaultUpdateDecisionParams{
		State:                 string(value.State),
		Decision:              pgconv.TextNullable(null.Null[string]{}),
		DecisionSource:        pgconv.TextNullable(null.Null[string]{}),
		DecisionArtifactBytes: nil,
		DecisionArtifactHash:  pgconv.TextNullable(null.Null[string]{}),
		DecidedAt:             pgconv.TimestamptzNullable(null.Null[time.Time]{}),
		UpdatedAt:             pgconv.Timestamptz(value.UpdatedAt),
		VaultID:               value.VaultID.UUID(),
	}
	if value.Acceptance != nil {
		// The decision word is the state itself: a decided vault is accepted
		// or rejected, and vaults_decision_check admits exactly those two.
		params.Decision = pgconv.Text(string(value.State))
		params.DecisionSource = pgconv.Text(string(value.Acceptance.Source))
		params.DecisionArtifactBytes = value.Acceptance.ArtifactBytes
		params.DecisionArtifactHash = pgconv.Text(value.Acceptance.ArtifactHash)
		params.DecidedAt = pgconv.Timestamptz(value.Acceptance.DecidedAt)
	}

	return params
}

func (*Encoder) AccountInsert(value *account.Account) sqlc.AccountInsertParams {
	return sqlc.AccountInsertParams{
		AccountID: value.AccountID.UUID(), VaultID: value.VaultID.UUID(),
		AddressFormat: string(value.AddressFormat), ChainFamily: string(value.Family),
		Suite: string(value.Suite), KeyEpoch: value.KeyEpoch, State: string(value.State),
		ManifestCanonical: value.Manifest.Canonical(), AccountManifestHash: value.AccountManifestHash,
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

// AccountInsertMoving carries the row of an account the node becomes a
// holder of through a change: provisioning, with the base's key and address.
func (*Encoder) AccountInsertMoving(value *account.Account) sqlc.AccountInsertMovingParams {
	return sqlc.AccountInsertMovingParams{
		AccountID: value.AccountID.UUID(), VaultID: value.VaultID.UUID(),
		AddressFormat: string(value.AddressFormat), ChainFamily: string(value.Family),
		Suite: string(value.Suite), KeyEpoch: value.KeyEpoch,
		ManifestCanonical: value.Manifest.Canonical(), AccountManifestHash: value.AccountManifestHash,
		PublicKey: value.PublicKey, Address: pgconv.TextNullable(value.Address),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

// AccountMoveProvisioning carries the change a provisioning row of a change
// moves onto and the key epoch it expects the row to hold.
func (*Encoder) AccountMoveProvisioning(
	value *account.Account, expectedKeyEpoch int64,
) sqlc.AccountMoveProvisioningParams {
	return sqlc.AccountMoveProvisioningParams{
		KeyEpoch: value.KeyEpoch, ManifestCanonical: value.Manifest.Canonical(),
		AccountManifestHash: value.AccountManifestHash, PublicKey: value.PublicKey,
		Address: pgconv.TextNullable(value.Address), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
		AccountID: value.AccountID.UUID(), ExpectedKeyEpoch: expectedKeyEpoch,
	}
}

func (*Encoder) AccountProjection(value *account.Account) sqlc.AccountUpdateProjectionParams {
	return sqlc.AccountUpdateProjectionParams{
		State:                 string(value.State),
		KeyEpoch:              value.KeyEpoch,
		PublicKey:             value.PublicKey,
		Address:               pgconv.TextNullable(value.Address),
		ActiveCertificateHash: pgconv.TextNullable(value.ActiveCertificateHash),
		FailureCode:           pgconv.TextNullable(value.FailureCode),
		UpdatedAt:             pgconv.Timestamptz(value.UpdatedAt),
		AccountID:             value.AccountID.UUID(),
	}
}

// AccountSwitch carries the state the switch writes onto the account row
// and the state and key epoch it expects the row to hold.
func (*Encoder) AccountSwitch(
	value *account.Account, expectedKeyEpoch int64, expectedState account.State,
) sqlc.AccountSwitchParams {
	return sqlc.AccountSwitchParams{
		KeyEpoch: value.KeyEpoch, ManifestCanonical: value.Manifest.Canonical(),
		AccountManifestHash: value.AccountManifestHash, PublicKey: value.PublicKey,
		Address:               pgconv.TextNullable(value.Address),
		ActiveCertificateHash: pgconv.TextNullable(value.ActiveCertificateHash),
		UpdatedAt:             pgconv.Timestamptz(value.UpdatedAt), AccountID: value.AccountID.UUID(),
		ExpectedKeyEpoch: expectedKeyEpoch, ExpectedState: string(expectedState),
	}
}

func (*Encoder) EpochInsert(value *account.Epoch) sqlc.AccountEpochInsertParams {
	return sqlc.AccountEpochInsertParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch, State: string(value.State),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

func (*Encoder) EpochState(value *account.Epoch) sqlc.AccountEpochUpdateStateParams {
	return sqlc.AccountEpochUpdateStateParams{
		State: string(value.State), FailureCode: pgconv.TextNullable(value.FailureCode),
		FailureDetail: pgconv.TextNullable(value.FailureDetail), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch,
	}
}

func (*Encoder) MaterialInsert(value *account.Material) sqlc.KeyMaterialInsertParams {
	return sqlc.KeyMaterialInsertParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch, State: string(value.State),
		AttemptID: value.AttemptID.UUID(), SealedBytes: value.SealedBytes, SealedHash: value.SealedHash,
		PublicKey: value.PublicKey, OwnPublicShare: value.OwnPublicShare, Suite: string(value.Suite),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

// CertificateAcceptance carries a row that holds the node's acceptance and
// no file. A row without an acceptance is not this statement's to store.
func (*Encoder) CertificateAcceptance(
	value *account.CertificateRow,
) (sqlc.AccountCertificatePutAcceptanceParams, error) {
	if value.Acceptance == nil {
		return sqlc.AccountCertificatePutAcceptanceParams{}, werr.Wrapf(errorz.BackendFailure,
			"a certificate row of account %s to accept carries no acceptance", value.AccountID)
	}

	return sqlc.AccountCertificatePutAcceptanceParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch, VaultID: value.VaultID.UUID(),
		VaultHash: value.VaultHash, CertificateHash: value.CertificateHash,
		AcceptanceBytes: value.Acceptance.Bytes, AcceptanceHash: pgconv.Text(value.Acceptance.Hash),
		AcceptedAt: pgconv.Timestamptz(value.AcceptedAt),
	}, nil
}

// CertificateFinal carries a row that holds the final file and, when the
// node signed one, its stored statement. A row without a file is not this
// statement's to store.
func (*Encoder) CertificateFinal(value *account.CertificateRow) (sqlc.AccountCertificatePutFinalParams, error) {
	if len(value.File) == 0 {
		return sqlc.AccountCertificatePutFinalParams{}, werr.Wrapf(errorz.BackendFailure,
			"a final row of account %s carries no certificate file", value.AccountID)
	}

	params := sqlc.AccountCertificatePutFinalParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch, VaultID: value.VaultID.UUID(),
		VaultHash: value.VaultHash, CertificateHash: value.CertificateHash, CertificateFile: value.File,
		StoredCanonical: nil, StoredSignature: nil, StoredAt: pgconv.Timestamptz(value.StoredAt),
	}

	if value.Stored != nil {
		params.StoredCanonical = value.Stored.Canonical
		params.StoredSignature = value.Stored.Signature
	}

	return params, nil
}

func (*Encoder) AttemptInsert(value *account.Attempt) sqlc.CeremonyAttemptInsertParams {
	return sqlc.CeremonyAttemptInsertParams{
		AttemptID: value.AttemptID.UUID(), AccountID: value.AccountID.UUID(),
		KeyEpoch: value.KeyEpoch, Kind: string(value.Kind), State: string(value.State),
		RequestBytes: value.RequestBytes, RequestHash: value.RequestHash,
		ExpiresAt: pgconv.Timestamptz(value.ExpiresAt), CreatedAt: pgconv.Timestamptz(value.CreatedAt),
		UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

func (*Encoder) AttemptOutcome(value *account.Attempt) sqlc.CeremonyAttemptUpdateOutcomeParams {
	return sqlc.CeremonyAttemptUpdateOutcomeParams{
		State: string(value.State), ResponseBytes: value.ResponseBytes,
		ResponseHash: pgconv.TextNullable(value.ResponseHash), ErrorCode: pgconv.TextNullable(value.ErrorCode),
		ErrorDetail: pgconv.TextNullable(value.ErrorDetail), StartedAt: pgconv.TimestamptzNullable(value.StartedAt),
		EndedAt: pgconv.TimestamptzNullable(value.EndedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
		AttemptID: value.AttemptID.UUID(),
	}
}

func (*Encoder) TransactionInsert(
	value *transactiondomain.Transaction,
) (sqlc.TransactionInsertParams, error) {
	stored, err := json.Marshal(storedView{
		Kind:    string(value.View.Kind),
		Form:    string(value.View.Form),
		Digests: value.View.Digests,
		Body:    value.View.Body,
	})
	if err != nil {
		return sqlc.TransactionInsertParams{}, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"encoding transaction view",
		)
	}

	return sqlc.TransactionInsertParams{
		IntentID: value.IntentID.UUID(), AccountID: value.AccountID.UUID(),
		KeyEpoch: value.KeyEpoch, Kind: string(value.Kind), ChainGid: value.ChainGID,
		State: string(value.State), IntentBytes: value.IntentBytes, IntentHash: value.IntentHash,
		View: json.RawMessage(stored), FailureCode: pgconv.TextNullable(value.FailureCode),
		ReceivedAt: pgconv.Timestamptz(value.ReceivedAt), ExpiresAt: pgconv.Timestamptz(value.ExpiresAt),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}, nil
}

// storedView is this layer's own JSON form of the family's typed view. The
// column is a wire format the postgres layer owns, so the tags live here
// rather than on the domain type — a domain struct shaped for a wire format
// is what the generated-types boundary exists to prevent.
//
// Body is json.RawMessage rather than []byte because it IS a JSON object: the
// family already rendered it in the signer contract's shape, and re-encoding
// it as a base64 string would put a document the contract's decoder must read
// behind an encoding nothing else in the column uses. Digests are bytes and
// stay bytes — base64 array elements, decoded back to the exact messages the
// signing plan asked for rather than to a hex string somebody has to reparse.
//
// The column is JSONB, so what comes back is the same DOCUMENT rather than
// the same byte string: PostgreSQL stores a parsed value and returns it with
// its own key order and spacing. That is the trade the column type is chosen
// for — the view is inspectable and queryable — and it costs nothing this
// product promises: the view is neither a signed artifact nor a terminal
// result, and the digests inside it are JSON strings, which JSONB preserves
// exactly.
type storedView struct {
	Kind    string          `json:"kind"`
	Form    string          `json:"form"`
	Digests [][]byte        `json:"digests"`
	Body    json.RawMessage `json:"body"`
}

func (*Encoder) TransactionDecision(value *transactiondomain.Transaction) sqlc.TransactionUpdateDecisionParams {
	params := sqlc.TransactionUpdateDecisionParams{
		State:                 string(value.State),
		Decision:              pgconv.TextNullable(null.Null[string]{}),
		DecisionSource:        pgconv.TextNullable(null.Null[string]{}),
		DecisionArtifactBytes: nil,
		DecisionArtifactHash:  pgconv.TextNullable(null.Null[string]{}),
		DecidedAt:             pgconv.TimestamptzNullable(null.Null[time.Time]{}),
		UpdatedAt:             pgconv.Timestamptz(value.UpdatedAt),
		IntentID:              value.IntentID.UUID(),
	}
	if value.Decision != nil {
		params.Decision = pgconv.Text(string(value.Decision.Decision))
		params.DecisionSource = pgconv.Text(string(value.Decision.Source))
		params.DecisionArtifactBytes = value.Decision.ArtifactBytes
		params.DecisionArtifactHash = pgconv.Text(value.Decision.ArtifactHash)
		params.DecidedAt = pgconv.Timestamptz(value.Decision.DecidedAt)
	}

	return params
}

// TransactionSigningAttempt repoints a transaction at a signing attempt, and
// carries the attempt it is repointed FROM. The query matches on that value,
// so a row a second writer moved in between matches nothing and the caller
// refuses rather than overwriting a pointer it never read.
func (*Encoder) TransactionSigningAttempt(
	value *transactiondomain.Transaction,
	previous ids.AttemptID,
) sqlc.TransactionUpdateSigningAttemptParams {
	return sqlc.TransactionUpdateSigningAttemptParams{
		SigningAttemptID:  pgconv.UUIDZeroIsNull(value.SigningAttemptID.UUID()),
		UpdatedAt:         pgconv.Timestamptz(value.UpdatedAt),
		IntentID:          value.IntentID.UUID(),
		PreviousAttemptID: pgconv.UUIDZeroIsNull(previous.UUID()),
	}
}

// TransactionParticipation carries only the narrow completion write.
func (*Encoder) TransactionParticipation(
	value *transactiondomain.Transaction,
	attempt ids.AttemptID,
) sqlc.TransactionUpdateParticipationParams {
	return sqlc.TransactionUpdateParticipationParams{
		UpdatedAt: pgconv.Timestamptz(value.UpdatedAt), IntentID: value.IntentID.UUID(),
		SigningAttemptID: pgconv.UUIDZeroIsNull(attempt.UUID()),
	}
}

// TransactionResult takes the attempt separately from the row: value carries
// the pointer the transaction CURRENTLY holds, and what the predicate needs is
// the attempt whose computation produced these bytes. When a replacement was
// adopted in between, the two differ -- which is the whole case the predicate
// exists to refuse.
func (*Encoder) TransactionResult(
	value *transactiondomain.Transaction, attempt ids.AttemptID,
) sqlc.TransactionUpdateResultParams {
	params := sqlc.TransactionUpdateResultParams{
		RawTransaction:     nil,
		TransactionHash:    pgconv.TextNullable(null.Null[string]{}),
		ResultPayloadBytes: nil,
		ResultPayloadHash:  pgconv.TextNullable(null.Null[string]{}),
		ResultForm:         pgconv.TextNullable(null.Null[string]{}),
		UpdatedAt:          pgconv.Timestamptz(value.UpdatedAt),
		IntentID:           value.IntentID.UUID(),
		SigningAttemptID:   pgconv.UUIDZeroIsNull(attempt.UUID()),
	}
	if value.Result != nil {
		params.RawTransaction = value.Result.RawTransaction
		params.TransactionHash = pgconv.Text(value.Result.TransactionHash)
		params.ResultPayloadBytes = value.Result.PayloadBytes
		params.ResultPayloadHash = pgconv.Text(value.Result.PayloadHash)
		params.ResultForm = pgconv.Text(string(value.Result.Form))
	}

	return params
}

// AuditInsert is the row of one audit event. An event names its actor, a
// person or the system; one without a kind the node declares is a fault of
// its caller, refused as an unclassified failure before any row is written.
func (*Encoder) AuditInsert(value *audit.Event) (sqlc.AuditEventInsertParams, error) {
	if !value.ActorKind.IsValid() {
		var none sqlc.AuditEventInsertParams

		return none, werr.Wrapf(
			errorz.BackendFailure, "audit event actor kind %q is not one the node declares", value.ActorKind,
		)
	}

	userID := pgconv.UUIDNullable(null.Null[ids.UserID]{})
	login := pgconv.TextNullable(null.Null[string]{})
	if value.Actor != nil {
		userID = pgconv.UUID(value.Actor.UserID.UUID())
		login = pgconv.Text(value.Actor.LoginSnapshot)
	}

	return sqlc.AuditEventInsertParams{
		ActorKind: string(value.ActorKind), ActorUserID: userID, ActorLoginSnapshot: login,
		EventID: value.EventID.UUID(), SignerID: value.SignerID.UUID(),
		VaultID: pgconv.UUIDNullable(value.VaultID), AccountID: pgconv.UUIDNullable(value.AccountID),
		Sequence: value.Sequence, PreviousEventHash: pgconv.TextNullable(value.PreviousEventHash),
		EventType: string(value.EventType), EventPayloadHash: value.EventPayloadHash,
		CanonicalBytes: value.CanonicalBytes, CanonicalHash: value.CanonicalHash,
		IdentitySignature: value.IdentitySignature,
		CreatedAt:         pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}, nil
}

// AccountID carries an account id argument.
func (*Encoder) AccountID(accountID ids.AccountID) uuid.UUID { return accountID.UUID() }
