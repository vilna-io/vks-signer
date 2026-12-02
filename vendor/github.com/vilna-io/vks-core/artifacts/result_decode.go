package artifacts

import (
	"bytes"
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// DecodeTransactionResult reverses TransactionResult.Canonical without
// interpreting or normalizing RawTransaction.
func DecodeTransactionResult(canonicalBytes []byte) (*TransactionResult, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a transaction result: %w", ErrInvalid, err)
	}

	var result TransactionResult
	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading transaction result version: %w", ErrInvalid, err)
	}
	if version != TransactionResultVersion {
		return nil, fmt.Errorf(
			"%w: transaction result version %d, want %d", ErrUnsupported, version, TransactionResultVersion)
	}
	result.Version = TransactionResultVersion

	err = decodeTransactionResultIDs(dec, &result)
	if err != nil {
		return nil, err
	}
	err = decodeTransactionResultBody(dec, &result)
	if err != nil {
		return nil, err
	}
	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: finishing the transaction result decode: %w", ErrInvalid, err)
	}

	return &result, nil
}

func decodeTransactionResultIDs(dec *canonical.Decoder, result *TransactionResult) error {
	var err error
	result.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}
	result.IntentID, err = decodeUUIDField(dec, "intent_id")
	if err != nil {
		return err
	}
	result.IntentHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading intent_hash: %w", ErrInvalid, err)
	}
	result.AttemptID, err = decodeUUIDField(dec, "attempt_id")

	return err
}

func decodeTransactionResultBody(dec *canonical.Decoder, result *TransactionResult) error {
	var err error
	result.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrInvalid, err)
	}
	result.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}
	raw, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading raw_transaction: %w", ErrInvalid, err)
	}
	result.RawTransaction = bytes.Clone(raw)
	result.TransactionHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading transaction_hash: %w", ErrInvalid, err)
	}

	return nil
}
