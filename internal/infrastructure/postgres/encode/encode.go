// Package encode maps domain values to generated sqlc parameters.
package encode

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type Encoder struct{}

func New() *Encoder { return &Encoder{} }

func (*Encoder) HubPairingInsert(value *pairing.HubPairing) sqlc.HubPairingInsertParams {
	return sqlc.HubPairingInsertParams{
		HubID: value.HubID.UUID(), IdentityPublicKey: value.IdentityPublicKey,
		IdentityFingerprint: value.IdentityFingerprint, Endpoint: value.Endpoint,
		SessionGeneration: value.SessionGeneration, PairedAt: timestamp(value.PairedAt),
		CreatedAt: timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) VaultInsert(value *vault.Vault) sqlc.VaultInsertParams {
	return sqlc.VaultInsertParams{
		VaultID: value.VaultID.UUID(), VaultHash: value.VaultHash, State: string(value.State),
		ManifestCanonical: value.Manifest.Canonical(), ReceivedAt: timestamp(value.ReceivedAt),
		ExpiresAt: timestamp(value.ExpiresAt), CreatedAt: timestamp(value.CreatedAt),
		UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) VaultDecision(value *vault.Vault) sqlc.VaultUpdateDecisionParams {
	params := sqlc.VaultUpdateDecisionParams{
		State: string(value.State), Decision: nullText(), DecisionSource: nullText(),
		DecisionArtifactBytes: nil, DecisionArtifactHash: nullText(),
		DecidedAt: nullTimestamp(), UpdatedAt: timestamp(value.UpdatedAt), VaultID: value.VaultID.UUID(),
	}
	if value.Acceptance != nil {
		// The decision word is the state itself: a decided vault is accepted
		// or rejected, and vaults_decision_check admits exactly those two.
		params.Decision = text(string(value.State))
		params.DecisionSource = text(string(value.Acceptance.Source))
		params.DecisionArtifactBytes = value.Acceptance.ArtifactBytes
		params.DecisionArtifactHash = text(value.Acceptance.ArtifactHash)
		params.DecidedAt = timestamp(value.Acceptance.DecidedAt)
	}

	return params
}

func (*Encoder) AccountInsert(value *account.Account) sqlc.AccountInsertParams {
	return sqlc.AccountInsertParams{
		AccountID: value.AccountID.UUID(), VaultID: value.VaultID.UUID(),
		AddressFormat: string(value.AddressFormat), ChainFamily: string(value.Family),
		Suite: string(value.Suite), KeyEpoch: value.KeyEpoch, State: string(value.State),
		ManifestCanonical: value.Manifest.Canonical(), AccountManifestHash: value.AccountManifestHash,
		CreatedAt: timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) AccountProjection(value *account.Account) sqlc.AccountUpdateProjectionParams {
	return sqlc.AccountUpdateProjectionParams{
		State: string(value.State), KeyEpoch: value.KeyEpoch, PublicKey: value.PublicKey,
		Address: textNull(value.Address), ActiveCertificateHash: textNull(value.ActiveCertificateHash),
		FailureCode: textNull(value.FailureCode),
		UpdatedAt:   timestamp(value.UpdatedAt), AccountID: value.AccountID.UUID(),
	}
}

func (*Encoder) EpochInsert(value *account.Epoch) sqlc.AccountEpochInsertParams {
	return sqlc.AccountEpochInsertParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch, State: string(value.State),
		CreatedAt: timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) EpochState(value *account.Epoch) sqlc.AccountEpochUpdateStateParams {
	return sqlc.AccountEpochUpdateStateParams{
		State: string(value.State), FailureCode: textNull(value.FailureCode),
		FailureDetail: textNull(value.FailureDetail), UpdatedAt: timestamp(value.UpdatedAt),
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch,
	}
}

func (*Encoder) MaterialInsert(value *account.Material) sqlc.KeyMaterialInsertParams {
	return sqlc.KeyMaterialInsertParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch, State: string(value.State),
		SealedBytes: value.SealedBytes, SealedHash: value.SealedHash,
		PublicKey: value.PublicKey, Suite: string(value.Suite), BackendVersion: value.BackendVersion,
		CreatedAt: timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) MaterialState(value *account.Material) sqlc.KeyMaterialUpdateStateParams {
	return sqlc.KeyMaterialUpdateStateParams{
		State: string(value.State), UpdatedAt: timestamp(value.UpdatedAt),
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch,
	}
}

func (*Encoder) CertificateInsert(value *account.Certificate) sqlc.AccountCertificateInsertParams {
	return sqlc.AccountCertificateInsertParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch,
		CertificateBytes: value.CertificateBytes, CertificateHash: value.CertificateHash,
		AcceptanceBytes: value.AcceptanceBytes, AcceptanceHash: value.AcceptanceHash,
		CreatedAt: timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) AttemptInsert(value *account.Attempt) sqlc.CeremonyAttemptInsertParams {
	return sqlc.CeremonyAttemptInsertParams{
		AttemptID: value.AttemptID.UUID(), AccountID: value.AccountID.UUID(),
		KeyEpoch: value.KeyEpoch, Kind: string(value.Kind), State: string(value.State),
		RequestBytes: value.RequestBytes, RequestHash: value.RequestHash,
		ExpiresAt: timestamp(value.ExpiresAt), CreatedAt: timestamp(value.CreatedAt),
		UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func (*Encoder) AttemptOutcome(value *account.Attempt) sqlc.CeremonyAttemptUpdateOutcomeParams {
	return sqlc.CeremonyAttemptUpdateOutcomeParams{
		State: string(value.State), ResponseBytes: value.ResponseBytes,
		ResponseHash: textNull(value.ResponseHash), ErrorCode: textNull(value.ErrorCode),
		ErrorDetail: textNull(value.ErrorDetail), StartedAt: timestampNull(value.StartedAt),
		EndedAt: timestampNull(value.EndedAt), UpdatedAt: timestamp(value.UpdatedAt),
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
		View: json.RawMessage(stored), FailureCode: textNull(value.FailureCode),
		ReceivedAt: timestamp(value.ReceivedAt), ExpiresAt: timestamp(value.ExpiresAt),
		CreatedAt: timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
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
		State: string(value.State), Decision: nullText(), DecisionSource: nullText(),
		DecisionArtifactBytes: nil, DecisionArtifactHash: nullText(),
		DecidedAt: nullTimestamp(), UpdatedAt: timestamp(value.UpdatedAt), IntentID: value.IntentID.UUID(),
	}
	if value.Decision != nil {
		params.Decision = text(string(value.Decision.Decision))
		params.DecisionSource = text(string(value.Decision.Source))
		params.DecisionArtifactBytes = value.Decision.ArtifactBytes
		params.DecisionArtifactHash = text(value.Decision.ArtifactHash)
		params.DecidedAt = timestamp(value.Decision.DecidedAt)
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
		SigningAttemptID:  pgtype.UUID{Bytes: value.SigningAttemptID.UUID(), Valid: !value.SigningAttemptID.IsZero()},
		UpdatedAt:         timestamp(value.UpdatedAt),
		IntentID:          value.IntentID.UUID(),
		PreviousAttemptID: pgtype.UUID{Bytes: previous.UUID(), Valid: !previous.IsZero()},
	}
}

// TransactionParticipation carries only the narrow completion write.
func (*Encoder) TransactionParticipation(
	value *transactiondomain.Transaction,
	attempt ids.AttemptID,
) sqlc.TransactionUpdateParticipationParams {
	return sqlc.TransactionUpdateParticipationParams{
		UpdatedAt: timestamp(value.UpdatedAt), IntentID: value.IntentID.UUID(),
		SigningAttemptID: pgtype.UUID{Bytes: attempt.UUID(), Valid: !attempt.IsZero()},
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
		RawTransaction: nil, TransactionHash: nullText(), ResultPayloadBytes: nil,
		ResultPayloadHash: nullText(), ResultForm: nullText(),
		UpdatedAt: timestamp(value.UpdatedAt), IntentID: value.IntentID.UUID(),
		SigningAttemptID: pgtype.UUID{Bytes: attempt.UUID(), Valid: !attempt.IsZero()},
	}
	if value.Result != nil {
		params.RawTransaction = value.Result.RawTransaction
		params.TransactionHash = text(value.Result.TransactionHash)
		params.ResultPayloadBytes = value.Result.PayloadBytes
		params.ResultPayloadHash = text(value.Result.PayloadHash)
		params.ResultForm = text(string(value.Result.Form))
	}

	return params
}

func (*Encoder) AuditInsert(value *audit.Event) sqlc.AuditEventInsertParams {
	kind := value.ActorKind
	if kind == "" {
		kind = audit.ActorKindHistoricalUnknown
	}
	userID := pgtype.UUID{Bytes: [16]byte{}, Valid: false}
	login := pgtype.Text{String: "", Valid: false}
	if value.Actor != nil {
		userID = pgtype.UUID{Bytes: value.Actor.UserID.UUID(), Valid: true}
		login = text(value.Actor.LoginSnapshot)
	}

	return sqlc.AuditEventInsertParams{
		ActorKind: string(kind), ActorUserID: userID, ActorLoginSnapshot: login,
		EventID: value.EventID.UUID(), SignerID: value.SignerID.UUID(),
		VaultID: uuidNull(value.VaultID), AccountID: uuidNull(value.AccountID),
		Sequence: value.Sequence, PreviousEventHash: textNull(value.PreviousEventHash),
		EventType: string(value.EventType), EventPayloadHash: value.EventPayloadHash,
		CanonicalBytes: value.CanonicalBytes, CanonicalHash: value.CanonicalHash,
		IdentitySignature: value.IdentitySignature,
		CreatedAt:         timestamp(value.CreatedAt), UpdatedAt: timestamp(value.UpdatedAt),
	}
}

func timestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, InfinityModifier: pgtype.Finite, Valid: true}
}

func timestampNull(value null.Null[time.Time]) pgtype.Timestamptz {
	if !value.Valid {
		return nullTimestamp()
	}

	return timestamp(value.Val)
}

func text(value string) pgtype.Text {
	return pgtype.Text{String: value, Valid: true}
}

func textNull(value null.Null[string]) pgtype.Text {
	if !value.Valid {
		return nullText()
	}

	return text(value.Val)
}

func nullTimestamp() pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: time.Time{}, InfinityModifier: pgtype.Finite, Valid: false}
}

func nullText() pgtype.Text {
	return pgtype.Text{String: "", Valid: false}
}

// uuidNull maps an optional domain identifier to its sqlc form; the audit
// event's two optional subjects are the only nullable identifiers the encoder
// carries.
type uuidValuer interface{ UUID() uuid.UUID }

func uuidNull[T uuidValuer](value null.Null[T]) pgtype.UUID {
	if !value.Valid {
		return pgtype.UUID{Bytes: [16]byte{}, Valid: false}
	}

	return pgtype.UUID{Bytes: value.Val.UUID(), Valid: true}
}
