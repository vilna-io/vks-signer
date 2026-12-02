package tron

import (
	"fmt"
	"time"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
)

// MaxExpiration is the widest expiration window a Tron node accepts: a
// transaction whose expiration_unix_ms lands more than 24 hours past its
// timestamp_unix_ms is refused by java-tron outright. It bounds both the
// intents DecodeIntent's callers may rebuild and the deadlines Deadline
// reports.
const MaxExpiration = 24 * time.Hour

// refBlockBytesLen and refBlockHashLen are the fixed sizes of the two
// ref-block fields: the referenced block's 2-byte height tail and its
// 8-byte hash tail, both as getnowblock reports them.
const (
	refBlockBytesLen = 2
	refBlockHashLen  = 8
)

// intentVersion is the only TxIntent wire version DecodeIntent accepts.
const intentVersion uint64 = 1

// TxIntent is the structured transaction a Tron intent carries: a plain TRX
// transfer from the account the signing plan names. It is the hub's payload
// byte-for-byte, and the signer rebuilds the transaction from it rather than
// trusting anyone's digest.
type TxIntent struct {
	To     string // Base58Check, 21 bytes with the 0x41 prefix
	Amount uint64 // the transfer amount in sun; rebuildIntent refuses zero

	// RefBlockBytes and RefBlockHash pin the block the transaction must land
	// after: java-tron drops a transaction whose referenced block has left
	// its recent-blocks window. Both are fixed size, checked at decode.
	RefBlockBytes    []byte
	RefBlockHash     []byte
	TimestampUnixMs  int64 // ms; copied into raw_data exactly as the intent carries it
	ExpirationUnixMs int64 // ms; TimestampUnixMs < this <= TimestampUnixMs + MaxExpiration
}

// EncodeIntent serializes t with the canonical package -- the same encoder
// every VKS security artifact hashes through, so the payload has a stable
// hash. It performs no business validation: a zero amount or a window
// outside MaxExpiration are shapes rebuildIntent refuses, on the decoded
// value, right before anything is signed. Encoding a struct that will later
// fail validation is not itself an error.
func EncodeIntent(t TxIntent) ([]byte, error) {
	payload := canonical.New().
		Uint64(intentVersion).
		String(t.To).
		Uint64(t.Amount).
		Bytes(t.RefBlockBytes).
		Bytes(t.RefBlockHash).
		Int64(t.TimestampUnixMs).
		Int64(t.ExpirationUnixMs).
		Finish()
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("encoding intent payload: %w", err)
	}

	return payload, nil
}

// DecodeIntent reverses EncodeIntent. It rejects a payload declaring any
// version other than intentVersion, a ref-block field of any length but its
// fixed wire size, and -- via Decoder.Finish -- a payload with an unread
// field or trailing bytes: shapes that mean the payload was not produced by
// EncodeIntent, or that this package's read order has drifted from its
// write order. The two ref-block lengths are constants of the wire shape, so
// the decoder is their single enforcement point; rebuildIntent (describe.go)
// states the invariants decoding cannot see -- amount, recipient, window.
func DecodeIntent(payload []byte) (TxIntent, error) {
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return TxIntent{}, fmt.Errorf("decoding intent payload: %w", err)
	}
	dec, err := canonical.NewDecoder(payload)
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: decoding TxIntent: %w", chain.ErrIntentInvalid, err)
	}

	err = decodeIntentVersion(dec)
	if err != nil {
		return TxIntent{}, err
	}

	var t TxIntent

	t.To, err = dec.String()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading to: %w", chain.ErrIntentInvalid, err)
	}

	t.Amount, err = dec.Uint64()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading amount: %w", chain.ErrIntentInvalid, err)
	}

	err = decodeRefBlock(dec, &t)
	if err != nil {
		return TxIntent{}, err
	}

	t.TimestampUnixMs, err = dec.Int64()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading timestamp_unix_ms: %w", chain.ErrIntentInvalid, err)
	}

	t.ExpirationUnixMs, err = dec.Int64()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading expiration_unix_ms: %w", chain.ErrIntentInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: finishing TxIntent decode: %w", chain.ErrIntentInvalid, err)
	}

	return t, nil
}

func decodeIntentVersion(dec *canonical.Decoder) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading TxIntent version: %w", chain.ErrIntentInvalid, err)
	}
	if version != intentVersion {
		return fmt.Errorf("%w: unsupported TxIntent version %d, want %d",
			chain.ErrIntentInvalid, version, intentVersion)
	}

	return nil
}

// decodeRefBlock reads the two fixed-length fields EncodeIntent writes after
// Amount, and refuses any other length than the wire's: a 2-byte height
// tail and an 8-byte hash tail, each a slice of the referenced block.
func decodeRefBlock(dec *canonical.Decoder, t *TxIntent) error {
	var err error

	t.RefBlockBytes, err = dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading ref_block_bytes: %w", chain.ErrIntentInvalid, err)
	}

	if len(t.RefBlockBytes) != refBlockBytesLen {
		return fmt.Errorf("%w: ref_block_bytes is %d bytes, want %d",
			chain.ErrIntentInvalid, len(t.RefBlockBytes), refBlockBytesLen)
	}

	t.RefBlockHash, err = dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading ref_block_hash: %w", chain.ErrIntentInvalid, err)
	}

	if len(t.RefBlockHash) != refBlockHashLen {
		return fmt.Errorf("%w: ref_block_hash is %d bytes, want %d",
			chain.ErrIntentInvalid, len(t.RefBlockHash), refBlockHashLen)
	}

	return nil
}
