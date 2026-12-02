package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/protocol"
)

// DecodeTransactionIntent reverses TransactionIntent.Canonical. It rejects
// unsupported versions and malformed encodings but does not validate the intent;
// callers must run Validate before use.
//
// Payload is copied so the caller may safely reuse the input buffer.
func DecodeTransactionIntent(canonicalBytes []byte) (*TransactionIntent, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a transaction intent: %w", ErrInvalid, err)
	}

	var t TransactionIntent

	err = decodeIntentHeader(dec, &t)
	if err != nil {
		return nil, err
	}

	err = decodeIntentBody(dec, &t)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing the transaction intent decode: %w", ErrInvalid, err)
	}

	return &t, nil
}

// decodeIntentHeader reads TransactionIntent's version and its two
// identifier fields -- intent_id and account_id, in that order -- into t.
// Version is checked here, not merely read: the field order the rest of
// this decode relies on is version 1's, so a foreign version must stop the
// decode before any later field is misread into the wrong Go field.
func decodeIntentHeader(dec *canonical.Decoder, t *TransactionIntent) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the transaction intent version: %w", ErrInvalid, err)
	}

	if version != IntentVersion {
		return fmt.Errorf(
			"%w: transaction intent version %d, want %d", ErrUnsupported, version, IntentVersion)
	}

	// The constant, not the variable just proved equal to it: what this
	// field ends up holding is this package's own value, the convention
	// every decoder in this package follows.
	t.Version = IntentVersion

	t.IntentID, err = decodeUUIDField(dec, "intent_id")
	if err != nil {
		return err
	}

	t.AccountID, err = decodeUUIDField(dec, "account_id")

	return err
}

// decodeIntentBody reads TransactionIntent's remaining fields --
// account_manifest_hash, key_epoch, chain_gid, kind, payload,
// created_at_unix_ms and expires_at_unix_ms, in that order -- into t. Split
// from decodeIntentHeader purely to keep DecodeTransactionIntent's own
// error-check count from growing one-for-one with the number of fields this
// artifact carries.
func decodeIntentBody(dec *canonical.Decoder, t *TransactionIntent) error {
	accountManifestHash, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrInvalid, err)
	}

	t.AccountManifestHash = accountManifestHash

	keyEpoch, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}

	t.KeyEpoch = keyEpoch

	chainGID, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading chain_gid: %w", ErrInvalid, err)
	}

	t.ChainGID = chainGID

	kind, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading kind: %w", ErrInvalid, err)
	}

	t.Kind = protocol.IntentKind(kind)

	payload, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading payload: %w", ErrInvalid, err)
	}

	t.Payload = cloneBytes(payload)

	createdAtUnixMs, err := dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading created_at_unix_ms: %w", ErrInvalid, err)
	}

	t.CreatedAtUnixMs = createdAtUnixMs

	expiresAtUnixMs, err := dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading expires_at_unix_ms: %w", ErrInvalid, err)
	}

	t.ExpiresAtUnixMs = expiresAtUnixMs

	return nil
}
