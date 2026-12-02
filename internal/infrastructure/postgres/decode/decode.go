// Package decode explicitly maps generated sqlc rows into domain-owned values.
package decode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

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
		HubID: ids.HubIDFromUUID(row.HubID), IdentityPublicKey: bytes.Clone(row.IdentityPublicKey),
		IdentityFingerprint: row.IdentityFingerprint, Endpoint: row.Endpoint,
		SessionGeneration: row.SessionGeneration, PairedAt: row.PairedAt.Time,
		CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}
}

func (*Decoder) Vault(row sqlc.Vault) (*vault.Vault, error) {
	manifest, err := artifacts.DecodeVaultManifest(bytes.Clone(row.ManifestCanonical))
	if err != nil {
		return nil, fmt.Errorf("decoding stored vault manifest: %w: %w", errorz.StorageFailure, err)
	}
	result := &vault.Vault{
		VaultID: ids.VaultIDFromUUID(row.VaultID), State: vault.State(row.State),
		VaultHash: row.VaultHash, Manifest: *manifest,
		ReceivedAt: row.ReceivedAt.Time, ExpiresAt: row.ExpiresAt.Time,
		DecidedAt: timestampPointer(row.DecidedAt), Acceptance: nil,
		CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}
	if row.Decision.Valid {
		result.Acceptance = &vault.StoredAcceptance{
			Source:        vault.DecisionSource(row.DecisionSource.String),
			ArtifactBytes: bytes.Clone(row.DecisionArtifactBytes),
			ArtifactHash:  row.DecisionArtifactHash.String,
			DecidedAt:     row.DecidedAt.Time,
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
		return nil, fmt.Errorf("decoding stored account manifest: %w: %w", errorz.StorageFailure, err)
	}

	return &account.Account{
		AccountID:             ids.AccountIDFromUUID(row.AccountID),
		VaultID:               ids.VaultIDFromUUID(row.VaultID),
		AddressFormat:         protocol.AddressFormat(row.AddressFormat),
		Family:                protocol.Family(row.ChainFamily),
		Suite:                 protocol.Suite(row.Suite),
		KeyEpoch:              row.KeyEpoch,
		State:                 account.State(row.State),
		Manifest:              *manifest,
		AccountManifestHash:   row.AccountManifestHash,
		PublicKey:             bytes.Clone(row.PublicKey),
		Address:               textPointer(row.Address),
		ActiveCertificateHash: textPointer(row.ActiveCertificateHash),
		FailureCode:           textPointer(row.FailureCode),
		CreatedAt:             row.CreatedAt.Time,
		UpdatedAt:             row.UpdatedAt.Time,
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
		AccountID: ids.AccountIDFromUUID(row.AccountID), KeyEpoch: row.KeyEpoch,
		State: account.EpochState(row.State), FailureCode: textPointer(row.FailureCode),
		FailureDetail: textPointer(row.FailureDetail), CreatedAt: row.CreatedAt.Time,
		UpdatedAt: row.UpdatedAt.Time,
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
		AttemptID:     ids.AttemptIDFromUUID(row.AttemptID),
		AccountID:     ids.AccountIDFromUUID(row.AccountID),
		KeyEpoch:      row.KeyEpoch,
		Kind:          account.AttemptKind(row.Kind),
		State:         account.AttemptState(row.State),
		RequestBytes:  bytes.Clone(row.RequestBytes),
		RequestHash:   row.RequestHash,
		ResponseBytes: bytes.Clone(row.ResponseBytes),
		ResponseHash:  textPointer(row.ResponseHash),
		ErrorCode:     textPointer(row.ErrorCode),
		ErrorDetail:   textPointer(row.ErrorDetail),
		ExpiresAt:     row.ExpiresAt.Time,
		StartedAt:     timestampPointer(row.StartedAt),
		EndedAt:       timestampPointer(row.EndedAt),
		CreatedAt:     row.CreatedAt.Time,
		UpdatedAt:     row.UpdatedAt.Time,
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
		AccountID: ids.AccountIDFromUUID(row.AccountID), KeyEpoch: row.KeyEpoch,
		CertificateBytes: bytes.Clone(row.CertificateBytes), CertificateHash: row.CertificateHash,
		AcceptanceBytes: bytes.Clone(row.AcceptanceBytes), AcceptanceHash: row.AcceptanceHash,
		CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}
}

func (*Decoder) Material(row sqlc.KeyMaterial) *account.Material {
	return &account.Material{
		AccountID: ids.AccountIDFromUUID(row.AccountID), KeyEpoch: row.KeyEpoch,
		State:       account.MaterialState(row.State),
		SealedBytes: bytes.Clone(row.SealedBytes), SealedHash: row.SealedHash,
		PublicKey: bytes.Clone(row.PublicKey), Suite: protocol.Suite(row.Suite),
		BackendVersion: row.BackendVersion, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}
}

func (*Decoder) Transaction(row sqlc.Transaction) (*transactiondomain.Transaction, error) {
	var stored storedView
	err := json.Unmarshal(row.View, &stored)
	if err != nil {
		return nil, fmt.Errorf("decoding stored transaction view: %w: %w", errorz.StorageFailure, err)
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
		IntentID: ids.IntentIDFromUUID(row.IntentID), AccountID: ids.AccountIDFromUUID(row.AccountID),
		KeyEpoch: row.KeyEpoch, Kind: protocol.IntentKind(row.Kind), ChainGID: row.ChainGid,
		State: transactiondomain.State(row.State), Decision: nil,
		IntentBytes: bytes.Clone(row.IntentBytes), IntentHash: row.IntentHash,
		View: transactiondomain.StoredView{
			Kind: protocol.IntentKind(stored.Kind), Form: chain.Form(stored.Form),
			Digests: stored.Digests, Body: stored.Body,
		},
		SigningAttemptID: attemptIDValue(row.SigningAttemptID), Result: nil,
		FailureCode: textPointer(row.FailureCode), FailureDetail: textPointer(row.FailureDetail),
		ReceivedAt: row.ReceivedAt.Time, ExpiresAt: row.ExpiresAt.Time,
		CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}
	if row.Decision.Valid {
		result.Decision = &transactiondomain.StoredDecision{
			Decision:      transactiondomain.Decision(row.Decision.String),
			Source:        transactiondomain.DecisionSource(row.DecisionSource.String),
			ArtifactBytes: bytes.Clone(row.DecisionArtifactBytes),
			ArtifactHash:  row.DecisionArtifactHash.String,
			DecidedAt:     row.DecidedAt.Time,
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
			UserID:        ids.UserIDFromUUID(row.ActorUserID.Bytes),
			LoginSnapshot: row.ActorLoginSnapshot.String,
		}
	}

	return &audit.Event{
		ActorKind: audit.ActorKind(row.ActorKind), Actor: actor,
		EventID: ids.EventIDFromUUID(row.EventID), SignerID: ids.SignerIDFromUUID(row.SignerID),
		VaultID: vaultIDPointer(row.VaultID), AccountID: accountIDPointer(row.AccountID),
		Sequence: row.Sequence, PreviousEventHash: textPointer(row.PreviousEventHash),
		EventType: row.EventType, EventPayloadHash: row.EventPayloadHash,
		CanonicalBytes: bytes.Clone(row.CanonicalBytes), CanonicalHash: row.CanonicalHash,
		IdentitySignature: bytes.Clone(row.IdentitySignature),
		CreatedAt:         row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}
}

func (d *Decoder) AuditEvents(rows []sqlc.AuditEvent) []*audit.Event {
	result := make([]*audit.Event, 0, len(rows))
	for _, row := range rows {
		result = append(result, d.AuditEvent(row))
	}

	return result
}

func textPointer(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	result := value.String

	return &result
}

func timestampPointer(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time

	return &result
}

func attemptIDValue(value pgtype.UUID) ids.AttemptID {
	if !value.Valid {
		return ids.AttemptID{}
	}

	return ids.AttemptIDFromUUID(value.Bytes)
}

func vaultIDPointer(value pgtype.UUID) *ids.VaultID {
	if !value.Valid {
		return nil
	}
	result := ids.VaultIDFromUUID(value.Bytes)

	return &result
}

func accountIDPointer(value pgtype.UUID) *ids.AccountID {
	if !value.Valid {
		return nil
	}
	result := ids.AccountIDFromUUID(value.Bytes)

	return &result
}
