package tron

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// maxExpirationMs is MaxExpiration in the unit intents carry their
// timestamps in.
const maxExpirationMs = int64(MaxExpiration / time.Millisecond)

// rebuildIntent decodes i's payload and re-states every invariant a usable
// Tron transfer carries, in the order a reader meets them. Prepare, View
// and Deadline all go through it: one function, one place where a payload
// stops being bytes and becomes a transaction this package is willing to
// put a signature into.
//
// The ref-block lengths are not re-checked here: they are constants of the
// wire shape, and DecodeIntent refuses anything else (see intent.go).
func rebuildIntent(kind protocol.IntentKind, payload []byte) (TxIntent, error) {
	if kind != ActionTransfer.Kind() {
		return TxIntent{}, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, kind)
	}

	t, err := DecodeIntent(payload)
	if err != nil {
		return TxIntent{}, err
	}

	return validateNativeIntent(t)
}

func validateNativeIntent(t TxIntent) (TxIntent, error) {
	if t.Amount == 0 {
		return TxIntent{}, fmt.Errorf("%w: amount must be positive", chain.ErrIntentInvalid)
	}

	if t.Amount > math.MaxInt64 {
		return TxIntent{}, fmt.Errorf("%w: amount %d exceeds int64", chain.ErrIntentInvalid, t.Amount)
	}

	err := validateExpirationWindow(t)
	if err != nil {
		return TxIntent{}, err
	}

	// The recipient is validated by parsing it back to its raw form: the
	// only proof a Base58Check string names an address is that it decodes
	// to one.
	_, err = AddressBytes(t.To)
	if err != nil {
		return TxIntent{}, err
	}

	return t, nil
}

// validateExpirationWindow refuses a window java-tron will not honour:
// expiration not past timestamp, a timestamp before the epoch, or a window
// wider than MaxExpiration. The epoch case is not pedantry: with
// timestamp_unix_ms allowed negative, the width subtraction below could
// overflow, and a node's own clock check is the last thing an intent
// should rely on.
func validateExpirationWindow(t TxIntent) error {
	switch {
	case t.TimestampUnixMs < 0:
		return fmt.Errorf("%w: timestamp_unix_ms %d is before the epoch",
			ErrExpirationInvalid, t.TimestampUnixMs)
	case t.ExpirationUnixMs <= t.TimestampUnixMs:
		return fmt.Errorf("%w: expiration_unix_ms %d is not past timestamp_unix_ms %d",
			ErrExpirationInvalid, t.ExpirationUnixMs, t.TimestampUnixMs)
	case t.ExpirationUnixMs-t.TimestampUnixMs > maxExpirationMs:
		return fmt.Errorf("%w: window is %d ms, want at most %d ms",
			ErrExpirationInvalid, t.ExpirationUnixMs-t.TimestampUnixMs, maxExpirationMs)
	default:
		return nil
	}
}

// validateAccount checks acc before the transaction it will end up in a
// plan or a view alongside is ever built. The check is the seam's shared
// chain.ValidateAccount: the suite must be the one the account's format
// derives from the protocol table (a Schnorr-suite account shares this
// curve with the ECDSA suite Tron needs, and only the exact comparison
// refuses it), and the public key must be a well-formed secp256k1 point.
// Prepare, Assemble and View all reach it (Prepare and Assemble via
// rebuildTransaction, View by calling Prepare first), so a manager is never
// shown a preview for an account whose signing would then fail.
func validateAccount(acc chain.Account) error {
	err := chain.ValidateAccount(acc)
	if err != nil {
		return fmt.Errorf("validating the account: %w", err)
	}

	return nil
}

// admitAccount checks format and network before rebuilding. Tron raw_data has
// no chain identifier, so payload validation cannot replace network admission.
func admitAccount(acc chain.Account, chainGID string) error {
	//nolint:wrapcheck // the gate's error is the seam's own complete refusal; this binding forwards it verbatim so every door answers identically
	return chain.AdmitAccount(Family{}, acc, chainGID)
}

// networkName returns the display form View's network field reports:
// "Nile (tron:3448148188)". A chain id this package does not carry names
// itself -- the field shows exactly what the intent declared, never a
// friendlier name invented for it.
func networkName(gid string) string {
	ns, _, ok := strings.Cut(gid, ":")
	if !ok || ns != tronNamespace {
		return gid
	}

	for _, n := range tronNetworks() {
		if n.gid == gid {
			return fmt.Sprintf("%s (%s)", n.name, n.gid)
		}
	}

	return gid
}
