// Package decode explicitly maps generated sqlc rows into domain-owned values.
package decode

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type Decoder struct{}

func New() *Decoder { return &Decoder{} }

// isJSONNull reports whether raw is the JSON null literal, which is what an
// absent body is stored as. Bytes rather than a decode: the value is already
// raw, and json.Unmarshal into an interface would allocate to answer a
// question about four bytes.
func isJSONNull(raw json.RawMessage) bool {
	return len(raw) == 0 || string(raw) == "null"
}

// storedView mirrors the encoder's own JSON form of the family's typed view.
// The two are two statements of one column's shape, and they live on their
// own sides of the layer for the reason the encoder's doc comment gives: the
// column is the postgres layer's wire format, not the domain's.
type storedView struct {
	Kind    string          `json:"kind"`
	Form    string          `json:"form"`
	Digests [][]byte        `json:"digests"`
	Body    json.RawMessage `json:"body"`
}

func (*Decoder) HubPairing(row sqlc.HubPairing) *pairing.HubPairing {
	return &pairing.HubPairing{
		HubID: ids.HubID(row.HubID), IdentityPublicKey: bytes.Clone(row.IdentityPublicKey),
		IdentityFingerprint: row.IdentityFingerprint, Endpoint: row.Endpoint,
		SessionGeneration: row.SessionGeneration, PairedAt: pgconv.UTC(row.PairedAt),
		CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}
}

func (*Decoder) Vault(row sqlc.Vault) (*vault.Vault, error) {
	manifest, err := artifacts.DecodeVaultManifest(bytes.Clone(row.ManifestCanonical))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored vault manifest")
	}
	if row.FinalSequence < 0 || row.FinalSequence > vault.MaxSequence {
		return nil, werr.Wrapf(errorz.StorageFailure,
			"stored vault final sequence %d is out of range", row.FinalSequence)
	}
	result := &vault.Vault{
		VaultID: ids.VaultID(row.VaultID), State: vault.State(row.State),
		VaultHash: row.VaultHash, Manifest: *manifest,
		ReceivedAt: pgconv.UTC(row.ReceivedAt), ExpiresAt: pgconv.UTC(row.ExpiresAt),
		DecidedAt: pgconv.UTCNullable(row.DecidedAt), Acceptance: nil,
		CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
		FinalSequence: uint64(row.FinalSequence), Membership: vault.Membership(row.Membership),
		RestoredFromBackup: row.RestoredFromBackup, RootEntry: nil,
	}
	if row.RootEntryCanonical != nil {
		result.RootEntry, err = storedEntry(row.RootEntryCanonical, row.VaultHash)
		if err != nil {
			return nil, werr.Wrapf(err, "decoding stored root entry")
		}
	}
	if row.Decision.Valid {
		result.Acceptance = &vault.StoredAcceptance{
			Source:        vault.DecisionSource(row.DecisionSource.String),
			ArtifactBytes: bytes.Clone(row.DecisionArtifactBytes),
			ArtifactHash:  row.DecisionArtifactHash.String,
			DecidedAt:     pgconv.UTC(row.DecidedAt),
		}
	}

	return result, nil
}

func (d *Decoder) Vaults(rows []sqlc.Vault) ([]*vault.Vault, error) {
	result := make([]*vault.Vault, 0, len(rows))
	for _, row := range rows {
		value, err := d.Vault(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}

	return result, nil
}

func (*Decoder) Account(row sqlc.Account) (*account.Account, error) {
	manifest, err := artifacts.DecodeAccountManifest(bytes.Clone(row.ManifestCanonical))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored account manifest")
	}

	return &account.Account{
		AccountID:             ids.AccountID(row.AccountID),
		VaultID:               ids.VaultID(row.VaultID),
		AddressFormat:         protocol.AddressFormat(row.AddressFormat),
		Family:                protocol.Family(row.ChainFamily),
		Suite:                 protocol.Suite(row.Suite),
		KeyEpoch:              row.KeyEpoch,
		State:                 account.State(row.State),
		Manifest:              *manifest,
		AccountManifestHash:   row.AccountManifestHash,
		PublicKey:             bytes.Clone(row.PublicKey),
		Address:               textNull(row.Address),
		ActiveCertificateHash: textNull(row.ActiveCertificateHash),
		FailureCode:           textNull(row.FailureCode),
		CreatedAt:             pgconv.UTC(row.CreatedAt),
		UpdatedAt:             pgconv.UTC(row.UpdatedAt),
	}, nil
}

func (d *Decoder) Accounts(rows []sqlc.Account) ([]*account.Account, error) {
	result := make([]*account.Account, 0, len(rows))
	for _, row := range rows {
		value, err := d.Account(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}

	return result, nil
}

func (*Decoder) Epoch(row sqlc.AccountEpoch) *account.Epoch {
	return &account.Epoch{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: row.KeyEpoch,
		State: account.EpochState(row.State), FailureCode: textNull(row.FailureCode),
		FailureDetail: textNull(row.FailureDetail), CreatedAt: pgconv.UTC(row.CreatedAt),
		UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}
}

func (d *Decoder) Epochs(rows []sqlc.AccountEpoch) []*account.Epoch {
	result := make([]*account.Epoch, 0, len(rows))
	for _, row := range rows {
		result = append(result, d.Epoch(row))
	}

	return result
}

func (*Decoder) Attempt(row sqlc.CeremonyAttempt) *account.Attempt {
	return &account.Attempt{
		AttemptID:     ids.AttemptID(row.AttemptID),
		AccountID:     ids.AccountID(row.AccountID),
		KeyEpoch:      row.KeyEpoch,
		Kind:          account.AttemptKind(row.Kind),
		State:         account.AttemptState(row.State),
		RequestBytes:  bytes.Clone(row.RequestBytes),
		RequestHash:   row.RequestHash,
		ResponseBytes: bytes.Clone(row.ResponseBytes),
		ResponseHash:  textNull(row.ResponseHash),
		ErrorCode:     textNull(row.ErrorCode),
		ErrorDetail:   textNull(row.ErrorDetail),
		ExpiresAt:     pgconv.UTC(row.ExpiresAt),
		StartedAt:     pgconv.UTCNullable(row.StartedAt),
		EndedAt:       pgconv.UTCNullable(row.EndedAt),
		CreatedAt:     pgconv.UTC(row.CreatedAt),
		UpdatedAt:     pgconv.UTC(row.UpdatedAt),
	}
}

func (d *Decoder) Attempts(rows []sqlc.CeremonyAttempt) []*account.Attempt {
	result := make([]*account.Attempt, 0, len(rows))
	for _, row := range rows {
		result = append(result, d.Attempt(row))
	}

	return result
}

func (*Decoder) Certificate(row sqlc.AccountCertificate) *account.Certificate {
	return &account.Certificate{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: row.KeyEpoch,
		CertificateBytes: bytes.Clone(row.CertificateBytes), CertificateHash: row.CertificateHash,
		AcceptanceBytes: bytes.Clone(row.AcceptanceBytes), AcceptanceHash: row.AcceptanceHash,
		CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}
}

func (*Decoder) Material(row sqlc.KeyMaterial) *account.Material {
	return &account.Material{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: row.KeyEpoch,
		State:       account.MaterialState(row.State),
		SealedBytes: bytes.Clone(row.SealedBytes), SealedHash: row.SealedHash,
		PublicKey: bytes.Clone(row.PublicKey), Suite: protocol.Suite(row.Suite),
		BackendVersion: row.BackendVersion, CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}
}

func (*Decoder) Transaction(row sqlc.Transaction) (*transactiondomain.Transaction, error) {
	var stored storedView
	err := json.Unmarshal(row.View, &stored)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored transaction view")
	}

	// A row refused at ingress carries no view at all: the announce path
	// inserts it before the family is asked, so
	// what was stored is the zero StoredView, whose nil Body the encoder
	// wrote as JSON null. json.RawMessage reads that back as the four bytes
	// "null" rather than as nothing, which would give "no view" two spellings
	// — one going in and another coming out. Normalising here is what keeps
	// StoredView's own emptiness the single answer every reader above tests.
	if isJSONNull(stored.Body) {
		stored.Body = nil
	}

	result := &transactiondomain.Transaction{
		IntentID: ids.IntentID(row.IntentID), AccountID: ids.AccountID(row.AccountID),
		KeyEpoch: row.KeyEpoch, Kind: protocol.IntentKind(row.Kind), ChainGID: row.ChainGid,
		State: transactiondomain.State(row.State), Decision: nil,
		IntentBytes: bytes.Clone(row.IntentBytes), IntentHash: row.IntentHash,
		View: transactiondomain.StoredView{
			Kind: protocol.IntentKind(stored.Kind), Form: chain.Form(stored.Form),
			Digests: stored.Digests, Body: stored.Body,
		},
		SigningAttemptID: attemptIDValue(row.SigningAttemptID), Result: nil,
		FailureCode: textNull(row.FailureCode), FailureDetail: textNull(row.FailureDetail),
		ReceivedAt: pgconv.UTC(row.ReceivedAt), ExpiresAt: pgconv.UTC(row.ExpiresAt),
		CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}
	if row.Decision.Valid {
		result.Decision = &transactiondomain.StoredDecision{
			Decision:      transactiondomain.Decision(row.Decision.String),
			Source:        transactiondomain.DecisionSource(row.DecisionSource.String),
			ArtifactBytes: bytes.Clone(row.DecisionArtifactBytes),
			ArtifactHash:  row.DecisionArtifactHash.String,
			DecidedAt:     pgconv.UTC(row.DecidedAt),
		}
	}
	if row.TransactionHash.Valid {
		result.Result = &transactiondomain.StoredResult{
			RawTransaction: bytes.Clone(row.RawTransaction), TransactionHash: row.TransactionHash.String,
			PayloadBytes: bytes.Clone(row.ResultPayloadBytes), PayloadHash: row.ResultPayloadHash.String,
			Form: chain.Form(row.ResultForm.String),
		}
	}

	return result, nil
}

func (d *Decoder) Transactions(rows []sqlc.Transaction) ([]*transactiondomain.Transaction, error) {
	result := make([]*transactiondomain.Transaction, 0, len(rows))
	for _, row := range rows {
		value, err := d.Transaction(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}

	return result, nil
}

func (*Decoder) AuditEvent(row sqlc.AuditEvent) *audit.Event {
	var actor *audit.Actor
	if row.ActorUserID.Valid {
		actor = &audit.Actor{
			UserID:        ids.UserID(row.ActorUserID.Bytes),
			LoginSnapshot: row.ActorLoginSnapshot.String,
		}
	}

	return &audit.Event{
		ActorKind: audit.ActorKind(row.ActorKind), Actor: actor,
		EventID: ids.EventID(row.EventID), SignerID: ids.SignerID(row.SignerID),
		VaultID: vaultIDNull(row.VaultID), AccountID: accountIDNull(row.AccountID),
		Sequence: row.Sequence, PreviousEventHash: textNull(row.PreviousEventHash),
		EventType: audit.EventType(row.EventType), EventPayloadHash: row.EventPayloadHash,
		CanonicalBytes: bytes.Clone(row.CanonicalBytes), CanonicalHash: row.CanonicalHash,
		IdentitySignature: bytes.Clone(row.IdentitySignature),
		CreatedAt:         pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}
}

func (d *Decoder) AuditEvents(rows []sqlc.AuditEvent) []*audit.Event {
	result := make([]*audit.Event, 0, len(rows))
	for _, row := range rows {
		result = append(result, d.AuditEvent(row))
	}

	return result
}

func textNull(value pgtype.Text) null.Null[string] {
	if !value.Valid {
		return null.Null[string]{}
	}

	return null.From(value.String)
}

func attemptIDValue(value pgtype.UUID) ids.AttemptID {
	if !value.Valid {
		return ids.AttemptID{}
	}

	return ids.AttemptID(value.Bytes)
}

func attemptIDNull(value pgtype.UUID) null.Null[ids.AttemptID] {
	if !value.Valid {
		return null.Null[ids.AttemptID]{}
	}

	return null.From(ids.AttemptID(value.Bytes))
}

func vaultIDNull(value pgtype.UUID) null.Null[ids.VaultID] {
	if !value.Valid {
		return null.Null[ids.VaultID]{}
	}

	return null.From(ids.VaultID(value.Bytes))
}

func accountIDNull(value pgtype.UUID) null.Null[ids.AccountID] {
	if !value.Valid {
		return null.Null[ids.AccountID]{}
	}

	return null.From(ids.AccountID(value.Bytes))
}

// issue reads a stored recovery key issue, which recovery_keys_issue_check
// keeps at 1 or more.
func issue(value int64) (uint64, error) {
	if value < 1 {
		return 0, werr.Wrapf(errorz.StorageFailure, "stored recovery key issue %d is out of range", value)
	}

	return uint64(value), nil
}

func issues(values []int64) ([]uint64, error) {
	result := make([]uint64, 0, len(values))

	for _, value := range values {
		converted, err := issue(value)
		if err != nil {
			return nil, err
		}

		result = append(result, converted)
	}

	return result, nil
}

func signed(canonical, signature []byte) backup.Signed {
	return backup.Signed{Canonical: bytes.Clone(canonical), IdentitySignature: bytes.Clone(signature)}
}

// signedOrNil reads an optional signed pair; the shape checks keep both
// columns set or both NULL.
func signedOrNil(canonical, signature []byte) *backup.Signed {
	if canonical == nil {
		return nil
	}

	pair := signed(canonical, signature)

	return &pair
}

func (*Decoder) RecoveryKey(row sqlc.RecoveryKey) (backup.OwnKey, error) {
	number, err := issue(row.Issue)
	if err != nil {
		return backup.OwnKey{}, err
	}

	sealed, err := secret.DecodeSealed(row.SealedPrivateKey)
	if err != nil {
		return backup.OwnKey{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding sealed recovery key")
	}

	return backup.OwnKey{
		VaultID: ids.VaultID(row.VaultID), Issue: number, PublicKey: bytes.Clone(row.PublicKey), Sealed: sealed,
		Announcement: signed(row.AnnouncementCanonical, row.AnnouncementSignature),
		CreatedAt:    pgconv.UTC(row.CreatedAt),
	}, nil
}

func (*Decoder) Issues(rows []int64) ([]uint64, error) {
	return issues(rows)
}

func (*Decoder) VaultIDs(rows []uuid.UUID) []ids.VaultID {
	result := make([]ids.VaultID, 0, len(rows))
	for _, row := range rows {
		result = append(result, ids.VaultID(row))
	}

	return result
}

func (*Decoder) SeenKeys(rows []sqlc.RecoveryKeysSeen) ([]backup.SeenKey, error) {
	result := make([]backup.SeenKey, 0, len(rows))

	for _, row := range rows {
		number, err := issue(row.Issue)
		if err != nil {
			return nil, err
		}

		held, err := issues(row.HeldIssues)
		if err != nil {
			return nil, err
		}

		result = append(result, backup.SeenKey{
			VaultID: ids.VaultID(row.VaultID), SignerID: ids.SignerID(row.SignerID), Issue: number,
			PublicKey: bytes.Clone(row.PublicKey), HeldIssues: held,
			Announcement:       signed(row.AnnouncementCanonical, row.AnnouncementSignature),
			RaisedAt:           pgconv.UTC(row.RaisedAt),
			ConflictRecordedAt: pgconv.UTCNullable(row.ConflictRecordedAt),
		})
	}

	return result, nil
}

// HeldIssues reads the held issues of the announcements seen in a vault and
// the issues of the node's own keys there, under self.
func (*Decoder) HeldIssues(
	seen []sqlc.RecoveryKeySeenSelectHeldRow, self ids.SignerID, own []int64,
) (backup.HeldIssues, error) {
	held := make(backup.HeldIssues, len(seen)+1)

	for _, row := range seen {
		values, err := issues(row.HeldIssues)
		if err != nil {
			return nil, err
		}

		held[ids.SignerID(row.SignerID)] = values
	}

	if len(own) > 0 {
		values, err := issues(own)
		if err != nil {
			return nil, err
		}

		held[self] = values
	}

	return held, nil
}

func (*Decoder) BackupAccount(row sqlc.BackupAccount) backup.AccountRounds {
	result := backup.AccountRounds{
		AccountID: ids.AccountID(row.AccountID), VaultID: ids.VaultID(row.VaultID),
		GreatestRoundID:  ids.RoundID(row.GreatestRoundID),
		ConfirmedRoundID: null.Null[ids.RoundID]{},
		ConfirmedTarget:  null.Null[string]{},
	}
	if row.ConfirmedRoundID.Valid {
		result.ConfirmedRoundID = null.From(ids.RoundID(row.ConfirmedRoundID.Bytes))
		result.ConfirmedTarget = null.From(row.ConfirmedTarget.String)
	}

	return result
}

// keySet rebuilds a round's recovery key set from its entries and refuses it
// unless its hash is the one stored with the round: an entry rewritten after
// the round was stored changes the set the round names.
func keySet(
	vaultID uuid.UUID, vaultHash, storedHash string, rows []sqlc.BackupRoundKey,
) (artifacts.RecoveryKeySet, error) {
	set := artifacts.RecoveryKeySet{
		VaultID: vaultID, VaultHash: vaultHash,
		Entries: make([]artifacts.RecoveryKeySetEntry, 0, len(rows)),
	}

	for _, row := range rows {
		number, err := issue(row.Issue)
		if err != nil {
			return artifacts.RecoveryKeySet{}, err
		}

		set.Entries = append(set.Entries, artifacts.RecoveryKeySetEntry{
			Seat: row.Seat, SignerID: row.SignerID, Issue: number, PublicKey: bytes.Clone(row.PublicKey),
		})
	}

	if set.Hash() != storedHash {
		return artifacts.RecoveryKeySet{}, werr.Wrapf(errorz.StorageFailure,
			"the stored key set of a round does not have the hash stored with it")
	}

	return set, nil
}

func (*Decoder) Round(row sqlc.BackupRound, keys []sqlc.BackupRoundKey) (backup.Round, error) {
	state, err := backup.ParseRoundState(row.State)
	if err != nil {
		return backup.Round{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding round state")
	}

	set, err := keySet(row.VaultID, row.VaultHash, row.KeySetHash, keys)
	if err != nil {
		return backup.Round{}, err
	}

	var result []backup.SignedAttestation
	if row.ResultCanonical != nil {
		result, err = backup.DecodeResult(row.ResultCanonical)
		if err != nil {
			return backup.Round{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding round result")
		}
	}

	return backup.Round{
		AccountID: ids.AccountID(row.AccountID), RoundID: ids.RoundID(row.RoundID), VaultID: ids.VaultID(row.VaultID),
		VaultHash: row.VaultHash, KeySet: set, CertificateHash: row.CertificateHash,
		CertificateFile: bytes.Clone(row.CertificateFile), State: state,
		OwnCopy:     signedOrNil(row.OwnCopyCanonical, row.OwnCopySignature),
		Attestation: signedOrNil(row.AttestationCanonical, row.AttestationSignature),
		Result:      result,
		StartedAt:   pgconv.UTC(row.StartedAt), AttestedAt: pgconv.UTCNullable(row.AttestedAt),
		ConfirmedAt: pgconv.UTCNullable(row.ConfirmedAt),
	}, nil
}

func (*Decoder) Copies(rows []sqlc.BackupCopy) []backup.Copy {
	result := make([]backup.Copy, 0, len(rows))
	for _, row := range rows {
		result = append(result, backup.Copy{
			AccountID: ids.AccountID(row.AccountID), RoundID: ids.RoundID(row.RoundID), Seat: row.Seat,
			SignerID: ids.SignerID(row.SignerID), BackupHash: row.BackupHash,
			OwnPublicShare: bytes.Clone(row.OwnPublicShare), Artifact: signed(row.Canonical, row.IdentitySignature),
			StoredAt: pgconv.UTC(row.StoredAt),
		})
	}

	return result
}

// InventoryEntries is the copies an inventory lists, each by its seat and
// backup hash, in the order they were read.
func (*Decoder) InventoryEntries(rows []sqlc.BackupCopySelectForInventoryRow) []pairing.InventoryEntry {
	result := make([]pairing.InventoryEntry, 0, len(rows))
	for _, row := range rows {
		result = append(result, pairing.InventoryEntry{Seat: row.Seat, BackupHash: row.BackupHash})
	}

	return result
}

func (*Decoder) Pins(rows []sqlc.BackupPin) []backup.Pin {
	result := make([]backup.Pin, 0, len(rows))
	for _, row := range rows {
		result = append(result, backup.Pin{
			AccountID: ids.AccountID(row.AccountID), Seat: row.Seat, OwnPublicShare: bytes.Clone(row.OwnPublicShare),
			PinnedAt: pgconv.UTC(row.PinnedAt), MismatchRecordedAt: pgconv.UTCNullable(row.MismatchRecordedAt),
		})
	}

	return result
}

// roundKey names one round of one account.
type roundKey struct {
	account uuid.UUID
	round   uuid.UUID
}

// ConfirmedRounds joins the confirmed rounds of a vault with their key sets
// and the seats of the copies the node holds of them, and refuses a round
// whose key set does not have the hash stored with it.
func (*Decoder) ConfirmedRounds(
	vaultID ids.VaultID,
	rounds []sqlc.BackupRoundSelectConfirmedByVaultRow,
	keys []sqlc.BackupRoundKey,
	seats []sqlc.BackupCopySelectConfirmedSeatsByVaultRow,
) ([]backup.ConfirmedRound, error) {
	keysOf := make(map[roundKey][]sqlc.BackupRoundKey, len(rounds))
	for _, row := range keys {
		key := roundKey{account: row.AccountID, round: row.RoundID}
		keysOf[key] = append(keysOf[key], row)
	}

	seatsOf := make(map[roundKey][]string, len(rounds))
	for _, row := range seats {
		key := roundKey{account: row.AccountID, round: row.RoundID}
		seatsOf[key] = append(seatsOf[key], row.Seat)
	}

	result := make([]backup.ConfirmedRound, 0, len(rounds))

	for _, row := range rounds {
		key := roundKey{account: row.AccountID, round: row.RoundID}

		set, err := keySet(vaultID.UUID(), row.VaultHash, row.KeySetHash, keysOf[key])
		if err != nil {
			return nil, err
		}

		result = append(result, backup.ConfirmedRound{
			AccountID: ids.AccountID(row.AccountID), RoundID: ids.RoundID(row.RoundID), VaultHash: row.VaultHash,
			Keys: set.Entries, Seats: seatsOf[key], CertificateHash: row.CertificateHash,
			CertificateFile: bytes.Clone(row.CertificateFile),
		})
	}

	return result, nil
}
