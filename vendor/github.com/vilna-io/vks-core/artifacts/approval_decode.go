package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// DecodeTransactionApproval decodes TransactionApproval.Canonical bytes.
//
// IdentitySignature always comes back nil: it is not part of Canonical (the
// signature stands over these very bytes, so including it would be
// circular) -- the caller sets it from wherever it travelled alongside the
// canonical bytes before calling Verify.
//
// It validates nothing beyond the shape of the encoding: a decoded approval
// is untrusted input that has been parsed, not one that has been accepted
// or even verified. Verify is the caller's next call, and Validate after
// that.
//
// Version is the one exception, and it is not a validation. The field order
// read below is version 1's field order, so continuing past a foreign
// version would decode later fields into the wrong Go fields and hand the
// caller a plausible-looking approval nobody actually signed. It refuses
// with ErrUnsupported, the same code every sibling decoder in
// this package uses for the same condition.
//
// Input arrives from an untrusted signer, relayed by an untrusted hub, so
// nothing here panics: every malformed shape is an ErrInvalid
// error.
func DecodeTransactionApproval(canonicalBytes []byte) (*TransactionApproval, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a transaction approval: %w", ErrInvalid, err)
	}

	var a TransactionApproval

	err = decodeApprovalHeader(dec, &a)
	if err != nil {
		return nil, err
	}

	err = decodeApprovalBody(dec, &a)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing the transaction approval decode: %w", ErrInvalid, err)
	}

	return &a, nil
}

// decodeApprovalHeader reads TransactionApproval's version and its three
// identifier fields -- signer_id, account_id and intent_id, in that order --
// into a. Version is checked here, not merely read: the field order the rest
// of this decode relies on is version 1's, so a foreign version must stop
// the decode before any later field is misread into the wrong Go field.
func decodeApprovalHeader(dec *canonical.Decoder, a *TransactionApproval) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the transaction approval version: %w", ErrInvalid, err)
	}

	if version != ApprovalVersion {
		return fmt.Errorf(
			"%w: transaction approval version %d, want %d", ErrUnsupported, version, ApprovalVersion)
	}

	// The constant, not the variable just proved equal to it: what this
	// field ends up holding is this package's own value, and naming it says
	// so (the same convention every decoder in this package follows).
	a.Version = ApprovalVersion

	a.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return err
	}

	a.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	a.IntentID, err = decodeUUIDField(dec, "intent_id")
	if err != nil {
		return err
	}

	return nil
}

// decodeApprovalBody reads TransactionApproval's remaining fields --
// intent_hash, account_manifest_hash, key_epoch, decision and
// decided_at_unix_ms, in that order -- into a.
// Split from decodeApprovalHeader purely to keep DecodeTransactionApproval's
// own error-check count from growing one-for-one with the number of fields
// this artifact carries; there is nothing conceptually separate about where
// the split falls.
func decodeApprovalBody(dec *canonical.Decoder, a *TransactionApproval) error {
	intentHash, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading intent_hash: %w", ErrInvalid, err)
	}

	a.IntentHash = intentHash

	accountManifestHash, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrInvalid, err)
	}

	a.AccountManifestHash = accountManifestHash

	keyEpoch, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}

	a.KeyEpoch = keyEpoch

	decision, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading decision: %w", ErrInvalid, err)
	}

	a.Decision = Decision(decision)

	decidedAtUnixMs, err := dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading decided_at_unix_ms: %w", ErrInvalid, err)
	}

	a.DecidedAtUnixMs = decidedAtUnixMs

	return nil
}
