// Package encode maps domain values to generated sqlc parameters.
package encode

import (
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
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

// AccountInsertActive carries a new holder's account row as the switch
// inserts it: every column of the active row, the state named by the
// statement.
func (*Encoder) AccountInsertActive(value *account.Account) sqlc.AccountInsertActiveParams {
	return sqlc.AccountInsertActiveParams{
		AccountID: value.AccountID.UUID(), VaultID: value.VaultID.UUID(),
		AddressFormat: string(value.AddressFormat), ChainFamily: string(value.Family),
		Suite: string(value.Suite), KeyEpoch: value.KeyEpoch,
		ManifestCanonical: value.Manifest.Canonical(), AccountManifestHash: value.AccountManifestHash,
		PublicKey: value.PublicKey, Address: pgconv.TextNullable(value.Address),
		ActiveCertificateHash: pgconv.TextNullable(value.ActiveCertificateHash),
		CreatedAt:             pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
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
		SealedBytes: value.SealedBytes, SealedHash: value.SealedHash,
		PublicKey: value.PublicKey, Suite: string(value.Suite), BackendVersion: value.BackendVersion,
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

func (*Encoder) MaterialState(value *account.Material) sqlc.KeyMaterialUpdateStateParams {
	return sqlc.KeyMaterialUpdateStateParams{
		State: string(value.State), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch,
	}
}

func (*Encoder) CertificateInsert(value *account.Certificate) sqlc.AccountCertificateInsertParams {
	return sqlc.AccountCertificateInsertParams{
		AccountID: value.AccountID.UUID(), KeyEpoch: value.KeyEpoch,
		CertificateBytes: value.CertificateBytes, CertificateHash: value.CertificateHash,
		AcceptanceBytes: value.AcceptanceBytes, AcceptanceHash: value.AcceptanceHash,
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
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

func (*Encoder) AuditInsert(value *audit.Event) sqlc.AuditEventInsertParams {
	kind := value.ActorKind
	if kind == "" {
		kind = audit.ActorKindHistoricalUnknown
	}
	userID := pgconv.UUIDNullable(null.Null[ids.UserID]{})
	login := pgconv.TextNullable(null.Null[string]{})
	if value.Actor != nil {
		userID = pgconv.UUID(value.Actor.UserID.UUID())
		login = pgconv.Text(value.Actor.LoginSnapshot)
	}

	return sqlc.AuditEventInsertParams{
		ActorKind: string(kind), ActorUserID: userID, ActorLoginSnapshot: login,
		EventID: value.EventID.UUID(), SignerID: value.SignerID.UUID(),
		VaultID: pgconv.UUIDNullable(value.VaultID), AccountID: pgconv.UUIDNullable(value.AccountID),
		Sequence: value.Sequence, PreviousEventHash: pgconv.TextNullable(value.PreviousEventHash),
		EventType: string(value.EventType), EventPayloadHash: value.EventPayloadHash,
		CanonicalBytes: value.CanonicalBytes, CanonicalHash: value.CanonicalHash,
		IdentitySignature: value.IdentitySignature,
		CreatedAt:         pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}
}

// issue carries a recovery key issue. An issue starts at 1 and a bigint holds
// at most math.MaxInt64; recovery_keys_issue_check refuses the zero issue.
func issue(value uint64) (int64, error) {
	if value > math.MaxInt64 {
		return 0, werr.Wrapf(errorz.StorageFailure, "recovery key issue %d does not fit a bigint", value)
	}

	return int64(value), nil
}

func issues(values []uint64) ([]int64, error) {
	result := make([]int64, 0, len(values))

	for _, value := range values {
		converted, err := issue(value)
		if err != nil {
			return nil, err
		}

		result = append(result, converted)
	}

	return result, nil
}

func (*Encoder) RecoveryKeyInsert(key backup.OwnKey) (sqlc.RecoveryKeyInsertParams, error) {
	number, err := issue(key.Issue)
	if err != nil {
		return sqlc.RecoveryKeyInsertParams{}, err
	}

	return sqlc.RecoveryKeyInsertParams{
		VaultID: key.VaultID.UUID(), Issue: number, PublicKey: key.PublicKey,
		SealedPrivateKey:      key.Sealed.Encode(),
		AnnouncementCanonical: key.Announcement.Canonical, AnnouncementSignature: key.Announcement.IdentitySignature,
		CreatedAt: pgconv.Timestamptz(key.CreatedAt),
	}, nil
}

// VaultID carries a vault id argument.
func (*Encoder) VaultID(vaultID ids.VaultID) uuid.UUID { return vaultID.UUID() }

// AccountID carries an account id argument.
func (*Encoder) AccountID(accountID ids.AccountID) uuid.UUID { return accountID.UUID() }

// VaultsWithoutKey carries one page of the vaults due a key, after the
// given vault id (the zero id for the first page).
func (*Encoder) VaultsWithoutKey(after ids.VaultID, limit int32) sqlc.RecoveryKeySelectVaultsWithoutParams {
	return sqlc.RecoveryKeySelectVaultsWithoutParams{After: after.UUID(), PageLimit: int64(limit)}
}

// VaultsWithKey carries one page of the vaults with a key, after the given
// vault id (the zero id for the first page).
func (*Encoder) VaultsWithKey(after ids.VaultID, limit int64) sqlc.RecoveryKeySelectVaultsWithParams {
	return sqlc.RecoveryKeySelectVaultsWithParams{After: after.UUID(), PageLimit: limit}
}

func (*Encoder) SeenUpsert(seen backup.SeenKey, updatedAt time.Time) (sqlc.RecoveryKeySeenUpsertParams, error) {
	number, err := issue(seen.Issue)
	if err != nil {
		return sqlc.RecoveryKeySeenUpsertParams{}, err
	}

	held, err := issues(seen.HeldIssues)
	if err != nil {
		return sqlc.RecoveryKeySeenUpsertParams{}, err
	}

	return sqlc.RecoveryKeySeenUpsertParams{
		VaultID: seen.VaultID.UUID(), SignerID: seen.SignerID.UUID(), Issue: number,
		PublicKey: seen.PublicKey, HeldIssues: held,
		AnnouncementCanonical: seen.Announcement.Canonical, AnnouncementSignature: seen.Announcement.IdentitySignature,
		RaisedAt:           pgconv.Timestamptz(seen.RaisedAt),
		ConflictRecordedAt: pgconv.TimestamptzNullable(seen.ConflictRecordedAt),
		UpdatedAt:          pgconv.Timestamptz(updatedAt),
	}, nil
}

func (*Encoder) SeenConflict(
	vaultID ids.VaultID, signerID ids.SignerID, at time.Time,
) sqlc.RecoveryKeySeenMarkConflictParams {
	return sqlc.RecoveryKeySeenMarkConflictParams{
		RecordedAt: pgconv.Timestamptz(at), VaultID: vaultID.UUID(), SignerID: signerID.UUID(),
	}
}

func (*Encoder) BackupAccountUpsert(value backup.AccountRounds, updatedAt time.Time) sqlc.BackupAccountUpsertParams {
	return sqlc.BackupAccountUpsertParams{
		UpdatedAt: pgconv.Timestamptz(updatedAt),
		AccountID: value.AccountID.UUID(), VaultID: value.VaultID.UUID(),
		GreatestRoundID:  value.GreatestRoundID.UUID(),
		ConfirmedRoundID: pgconv.UUIDNullable(value.ConfirmedRoundID),
		ConfirmedTarget:  pgconv.TextNullable(value.ConfirmedTarget),
	}
}

func (*Encoder) RoundKey(accountID ids.AccountID, roundID ids.RoundID) sqlc.BackupRoundFindParams {
	return sqlc.BackupRoundFindParams{AccountID: accountID.UUID(), RoundID: roundID.UUID()}
}

func (*Encoder) RoundKeysKey(accountID ids.AccountID, roundID ids.RoundID) sqlc.BackupRoundKeySelectParams {
	return sqlc.BackupRoundKeySelectParams{AccountID: accountID.UUID(), RoundID: roundID.UUID()}
}

// CopyForRestore names the copy of a seat of an account by its backup hash.
func (*Encoder) CopyForRestore(accountID ids.AccountID, seat, backupHash string) sqlc.BackupCopyFindForRestoreParams {
	return sqlc.BackupCopyFindForRestoreParams{AccountID: accountID.UUID(), Seat: seat, BackupHash: backupHash}
}

// CopyOfSeat names the copies of a seat of an account.
func (*Encoder) CopyOfSeat(accountID ids.AccountID, seat string) sqlc.BackupCopyExistsForSeatParams {
	return sqlc.BackupCopyExistsForSeatParams{AccountID: accountID.UUID(), Seat: seat}
}

// CopiesForInventory names the copies of an account the node holds under a
// vault.
func (*Encoder) CopiesForInventory(
	vaultID ids.VaultID, accountID ids.AccountID,
) sqlc.BackupCopySelectForInventoryParams {
	return sqlc.BackupCopySelectForInventoryParams{AccountID: accountID.UUID(), VaultID: vaultID.UUID()}
}

// RecoveryKeyByIssue names one of the node's own recovery keys of a vault.
// An issue past the range of a bigint is a storage failure: no key is
// stored under one.
func (*Encoder) RecoveryKeyByIssue(vaultID ids.VaultID, number uint64) (sqlc.RecoveryKeyFindByIssueParams, error) {
	value, err := issue(number)
	if err != nil {
		return sqlc.RecoveryKeyFindByIssueParams{}, err
	}

	return sqlc.RecoveryKeyFindByIssueParams{VaultID: vaultID.UUID(), Issue: value}, nil
}

func (*Encoder) CopiesKey(accountID ids.AccountID, roundID ids.RoundID) sqlc.BackupCopySelectParams {
	return sqlc.BackupCopySelectParams{AccountID: accountID.UUID(), RoundID: roundID.UUID()}
}

// RoundInsert carries a round the node starts taking part in, with the
// entries of its key set. Only a started round is inserted: its later states
// are reached by the statements that move it. The key set must be the
// round's own: of its vault and version.
func (*Encoder) RoundInsert(
	round backup.Round,
) (sqlc.BackupRoundInsertParams, []sqlc.BackupRoundKeyInsertParams, error) {
	switch {
	case round.State != backup.RoundStateStarted || round.Attestation != nil || round.Result != nil:
		return sqlc.BackupRoundInsertParams{}, nil, werr.Wrapf(errorz.StorageFailure,
			"a round is stored started, not %q", round.State)
	case round.KeySet.VaultHash != round.VaultHash || round.KeySet.VaultID != round.VaultID.UUID():
		return sqlc.BackupRoundInsertParams{}, nil, werr.Wrapf(errorz.StorageFailure,
			"the key set is not of the round's vault version")
	}

	params := sqlc.BackupRoundInsertParams{
		AccountID: round.AccountID.UUID(), RoundID: round.RoundID.UUID(), VaultID: round.VaultID.UUID(),
		VaultHash: round.VaultHash, KeySetHash: round.KeySet.Hash(), CertificateHash: round.CertificateHash,
		CertificateFile: round.CertificateFile, OwnCopyCanonical: nil, OwnCopySignature: nil,
		StartedAt: pgconv.Timestamptz(round.StartedAt),
	}
	if round.OwnCopy != nil {
		params.OwnCopyCanonical = round.OwnCopy.Canonical
		params.OwnCopySignature = round.OwnCopy.IdentitySignature
	}

	keys := make([]sqlc.BackupRoundKeyInsertParams, 0, len(round.KeySet.Entries))

	for _, entry := range round.KeySet.Entries {
		number, err := issue(entry.Issue)
		if err != nil {
			return sqlc.BackupRoundInsertParams{}, nil, err
		}

		keys = append(keys, sqlc.BackupRoundKeyInsertParams{
			AccountID: round.AccountID.UUID(), RoundID: round.RoundID.UUID(), Seat: entry.Seat,
			SignerID: entry.SignerID, Issue: number, PublicKey: entry.PublicKey,
		})
	}

	return params, keys, nil
}

func (*Encoder) CountUnconfirmed(
	accountID ids.AccountID, vaultHash, certificateHash string,
) sqlc.BackupRoundCountUnconfirmedParams {
	return sqlc.BackupRoundCountUnconfirmedParams{
		AccountID: accountID.UUID(), VaultHash: vaultHash, CertificateHash: certificateHash,
	}
}

func (*Encoder) RoundAttest(
	accountID ids.AccountID, roundID ids.RoundID, attestation backup.Signed, at time.Time,
) sqlc.BackupRoundAttestParams {
	return sqlc.BackupRoundAttestParams{
		AttestationCanonical: attestation.Canonical, AttestationSignature: attestation.IdentitySignature,
		AttestedAt: pgconv.Timestamptz(at), AccountID: accountID.UUID(), RoundID: roundID.UUID(),
	}
}

// CopyInsert carries a verified copy of a round, stored at the instant given.
// A copy names the round it is stored for.
func (*Encoder) CopyInsert(
	accountID ids.AccountID, roundID ids.RoundID, value backup.Copy, storedAt time.Time,
) (sqlc.BackupCopyInsertParams, error) {
	if value.AccountID != accountID || value.RoundID != roundID {
		return sqlc.BackupCopyInsertParams{}, werr.Wrapf(errorz.StorageFailure,
			"a copy of another round is not stored with this one")
	}

	return sqlc.BackupCopyInsertParams{
		AccountID: accountID.UUID(), RoundID: roundID.UUID(), Seat: value.Seat, SignerID: value.SignerID.UUID(),
		BackupHash: value.BackupHash, OwnPublicShare: value.OwnPublicShare,
		Canonical: value.Artifact.Canonical, IdentitySignature: value.Artifact.IdentitySignature,
		StoredAt: pgconv.Timestamptz(storedAt),
	}, nil
}

func (*Encoder) RoundConfirm(
	accountID ids.AccountID, roundID ids.RoundID, result []backup.SignedAttestation, confirmedAt time.Time,
) (sqlc.BackupRoundConfirmParams, error) {
	encoded, err := backup.EncodeResult(result)
	if err != nil {
		return sqlc.BackupRoundConfirmParams{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"encoding the round's result")
	}

	return sqlc.BackupRoundConfirmParams{
		ResultCanonical: encoded, ConfirmedAt: pgconv.Timestamptz(confirmedAt),
		AccountID: accountID.UUID(), RoundID: roundID.UUID(),
	}, nil
}

func (*Encoder) DeleteOlderCopies(
	accountID ids.AccountID, roundID ids.RoundID, seats []string,
) sqlc.BackupCopyDeleteOlderParams {
	return sqlc.BackupCopyDeleteOlderParams{AccountID: accountID.UUID(), Seats: seats, RoundID: roundID.UUID()}
}

func (*Encoder) DeleteEmptyRounds(accountID ids.AccountID, keep ids.RoundID) sqlc.BackupRoundDeleteEmptyParams {
	return sqlc.BackupRoundDeleteEmptyParams{AccountID: accountID.UUID(), Keep: keep.UUID()}
}

func (*Encoder) PinInsert(pin backup.Pin) sqlc.BackupPinInsertParams {
	return sqlc.BackupPinInsertParams{
		AccountID: pin.AccountID.UUID(), Seat: pin.Seat, OwnPublicShare: pin.OwnPublicShare,
		PinnedAt: pgconv.Timestamptz(pin.PinnedAt),
	}
}

func (*Encoder) PinMismatch(accountID ids.AccountID, seat string, at time.Time) sqlc.BackupPinMarkMismatchParams {
	return sqlc.BackupPinMarkMismatchParams{RecordedAt: pgconv.Timestamptz(at), AccountID: accountID.UUID(), Seat: seat}
}
