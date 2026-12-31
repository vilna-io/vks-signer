// Package decode explicitly maps generated sqlc rows into domain-owned values.
package decode

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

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
		RootEntry: nil,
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

// Certificate decodes one certificate row. The table's checks hold the
// acceptance columns null together and the stored statement beside a file.
func (*Decoder) Certificate(row sqlc.AccountCertificate) *account.CertificateRow {
	value := &account.CertificateRow{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: row.KeyEpoch, VaultID: ids.VaultID(row.VaultID),
		VaultHash: row.VaultHash, CertificateHash: row.CertificateHash, File: bytes.Clone(row.CertificateFile),
		Acceptance: nil, Stored: nil, AcceptedAt: time.Time{}, StoredAt: time.Time{},
	}

	if row.AcceptanceBytes != nil {
		value.Acceptance = &account.SignedBytes{
			Bytes: bytes.Clone(row.AcceptanceBytes), Hash: row.AcceptanceHash.String,
		}
		value.AcceptedAt = pgconv.UTC(row.AcceptedAt)
	}

	if row.StoredCanonical != nil {
		value.Stored = &account.SignedArtifact{
			Canonical: bytes.Clone(row.StoredCanonical), Signature: bytes.Clone(row.StoredSignature),
		}
	}

	if row.CertificateFile != nil {
		value.StoredAt = pgconv.UTC(row.StoredAt)
	}

	return value
}

func (*Decoder) Material(row sqlc.KeyMaterial) *account.Material {
	return &account.Material{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: row.KeyEpoch,
		State: account.MaterialState(row.State), AttemptID: ids.AttemptID(row.AttemptID),
		SealedBytes: bytes.Clone(row.SealedBytes), SealedHash: row.SealedHash,
		PublicKey: bytes.Clone(row.PublicKey), OwnPublicShare: bytes.Clone(row.OwnPublicShare),
		Suite: protocol.Suite(row.Suite), CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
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
