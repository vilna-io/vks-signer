package bitcoin

import (
	"encoding/hex"
	"errors"
	"fmt"

	btcaddress "github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	stdbitcoin "github.com/vilna-io/cryptostd/bitcoin"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// inputKind names which of the two script kinds this package signs against
// an account's inputs are. The kind fixes three things at once: the BIP-143
// scriptCode the signature task will build, the witness discount the size
// estimate applies, and which of the account's own scripts the change
// output uses.
type inputKind int

const (
	kindP2WPKH inputKind = iota
	kindP2SHP2WPKH
)

// ownScripts is everything one public key gives rise to on SegWit Bitcoin:
// the compressed key, its hash160, the P2WPKH scriptPubKey (which is also
// the witness program and the P2SH redeem script) and the P2SH-P2WPKH
// scriptPubKey that commits to it.
type ownScripts struct {
	compressed []byte
	keyHash    []byte
	p2wpkh     []byte
	p2shP2wpkh []byte
	redeem     []byte
}

// newOwnScripts derives the account's SegWit scripts from its public key. The
// P2SH variant is the nested pay-to-witness-public-key-hash form
// (BIP-141's "P2SH-P2WPKH"): its redeem script is the P2WPKH scriptPubKey
// itself, so one hash commits to the key twice over.
//
// The key was validated against its suite by chain.ValidateAccount on every
// path in, so ParsePubKey below is the last refusal standing, not the
// first: it keeps the seam's sentinel on the one malformed key a caller
// could still name.
func newOwnScripts(pub []byte) (ownScripts, error) {
	key, err := btcec.ParsePubKey(pub)
	if err != nil {
		return ownScripts{}, fmt.Errorf("%w: %w", chain.ErrPublicKeyMalformed, err)
	}

	compressed := key.SerializeCompressed()
	keyHash := btcaddress.Hash160(compressed)

	witness, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_0).
		AddData(keyHash).
		Script()
	if err != nil {
		return ownScripts{}, fmt.Errorf("%w: building the P2WPKH script: %w", chain.ErrPublicKeyMalformed, err)
	}

	redeemHash := btcaddress.Hash160(witness)

	p2sh, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_HASH160).
		AddData(redeemHash).
		AddOp(txscript.OP_EQUAL).
		Script()
	if err != nil {
		return ownScripts{}, fmt.Errorf("%w: building the P2SH-P2WPKH script: %w", chain.ErrPublicKeyMalformed, err)
	}

	return ownScripts{
		compressed: compressed,
		keyHash:    keyHash,
		p2wpkh:     witness,
		p2shP2wpkh: p2sh,
		redeem:     witness,
	}, nil
}

// scriptOf returns the account's own output script for one input kind: the
// P2WPKH witness program, or the P2SH-P2WPKH script hash form. It is what
// the change output carries and what every input's scriptPubKey must equal.
func (s ownScripts) scriptOf(kind inputKind) []byte {
	if kind == kindP2SHP2WPKH {
		return s.p2shP2wpkh
	}

	return s.p2wpkh
}

// DeriveAddress returns the account's address in its own format: P2WPKH
// (bech32) or P2SH-P2WPKH (base58), each in the mainnet or the shared
// testnet encoding. The format carries the network; one
// account carries one format, and one account has one address -- the same
// key derives four addresses only because it can found four accounts.
//
// The format gate is this family's served-set: P2TR belongs to the same
// protocol family in the enum but signs under the Schnorr suite and derives
// no address here, and a P2WSH account cannot exist at all (a script
// format derives no single-key suite). The suite-vs-format agreement and
// the key's shape are chain.ValidateAccount's.
func DeriveAddress(acc chain.Account) (string, error) {
	kind, kindErr := servedInputKind(acc)
	if kindErr != nil {
		return "", kindErr
	}

	err := validateAccount(acc)
	if err != nil {
		return "", err
	}

	net, ok := networkForFormat(acc.Format)
	if !ok {
		return "", fmt.Errorf("%w: format %q carries no address encoding",
			chain.ErrUnsupportedAddressFormat, acc.Format)
	}

	addr, err := stdbitcoin.FromPublicKey(net, encodingOf(kind), hex.EncodeToString(acc.PublicKey))
	if err != nil {
		if errors.Is(err, stdbitcoin.ErrInvalidPublicKey) {
			return "", fmt.Errorf("%w: %w", chain.ErrPublicKeyMalformed, err)
		}

		return "", fmt.Errorf("%w: deriving the %s address: %w",
			chain.ErrUnsupportedAddressFormat, acc.Format, err)
	}

	return addr.String(), nil
}

// encodingOf names the cryptostd address format one input kind is paid to:
// the P2WPKH witness program as bech32, or the P2SH-P2WPKH script hash as
// base58. cryptostd's P2SH constant means exactly the nested SegWit form
// FromPublicKey derives from a single key, which is the only P2SH this
// family serves.
func encodingOf(kind inputKind) stdbitcoin.Format {
	if kind == kindP2SHP2WPKH {
		return stdbitcoin.P2SH
	}

	return stdbitcoin.P2WPKH
}

// ScriptPubKeyOf returns the P2WPKH or P2SH-P2WPKH script for the account's
// format. Input ownership requires an exact match to this script.
func ScriptPubKeyOf(acc chain.Account) ([]byte, error) {
	kind, kindErr := servedInputKind(acc)
	if kindErr != nil {
		return nil, kindErr
	}

	err := validateAccount(acc)
	if err != nil {
		return nil, err
	}

	own, err := newOwnScripts(acc.PublicKey)
	if err != nil {
		return nil, err
	}

	if kind == kindP2WPKH {
		return own.p2wpkh, nil
	}

	return own.p2shP2wpkh, nil
}

// servedInputKind resolves the one input kind the account's format derives,
// or names the refusal: a format this family does not serve. It is the
// served-format gate of DeriveAddress, ScriptPubKeyOf and the rebuild path,
// stated once because all three answer the same question.
func servedInputKind(acc chain.Account) (inputKind, error) {
	kind, ok := inputKindForFormat(acc.Format)
	if !ok {
		return kindP2WPKH, fmt.Errorf("%w: format %q derives no SegWit inputs here",
			chain.ErrUnsupportedAddressFormat, acc.Format)
	}

	return kind, nil
}

// ScriptForAddress turns a recipient address into the scriptPubKey an
// output to it carries. The format fixes only the network: any address type
// that decodes on that network is accepted, because a recipient is free to
// be paid the way they asked to be paid -- SegWit, legacy or Taproot. The
// one exception is P2PK, which scriptForAddressOn refuses.
func ScriptForAddress(address string, f protocol.AddressFormat) ([]byte, error) {
	if _, ok := inputKindForFormat(f); !ok {
		return nil, chain.ErrUnsupportedAddressFormat
	}

	net, ok := networkForFormat(f)
	if !ok {
		return nil, chain.ErrUnsupportedAddressFormat
	}

	return scriptForAddressOn(address, net)
}

// scriptForAddressOn decodes address under net and builds its scriptPubKey.
// The network comparison is the load-bearing check: cryptostd's Parse
// refuses a string that is not for the network its prefix names (a regtest
// bcrt1 address, say) and labels the rest by that prefix, and this
// comparison is what stops a testnet recipient under a mainnet format and
// the reverse -- paying such an address burns the money.
//
// Reject bare serialized public keys before btcutil treats them as P2PK
// recipients: they are not addresses. Return fixed causes because parser
// errors may expose the supplied key or recipient in logs.
func scriptForAddressOn(address string, net stdbitcoin.Network) ([]byte, error) {
	if isBarePublicKey(address) {
		return nil, fmt.Errorf("%w: the recipient is a bare public key (P2PK) output, not an address",
			chain.ErrRecipientInvalid)
	}

	parsed, err := stdbitcoin.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding the recipient address failed", chain.ErrRecipientInvalid)
	}

	if parsed.Network() != net {
		return nil, fmt.Errorf("%w: the recipient address is not an address on %s",
			chain.ErrRecipientInvalid, networkLabel(net))
	}

	script, err := parsed.ScriptPubKey()
	if err != nil {
		// Do not expose recipient bytes through a dependency's error text.
		return nil, fmt.Errorf("%w: the recipient address does not encode a payable script",
			chain.ErrRecipientInvalid)
	}

	return script, nil
}

// isBarePublicKey detects hex-encoded compressed or uncompressed public keys.
// Checksummed base58 and bech32 addresses do not have these hex shapes.
func isBarePublicKey(s string) bool {
	if len(s) != 66 && len(s) != 130 {
		return false
	}

	_, err := hex.DecodeString(s)

	return err == nil
}

// networkForFormat maps an address format onto the network its addresses
// are encoded under: the two mainnet formats to Mainnet, the two -testnet
// formats to Testnet. It returns false for a format it does not name --
// every caller has already gated the format through servedInputKind or
// inputKindForFormat, so the two rows are the whole answer. If-chains rather
// than a switch over protocol.AddressFormat: a switch would have to name all
// thirteen declared formats to fall through to the same refusal.
//
// Testnet stands for the shared testnet address encoding: testnet3,
// testnet4 and signet all encode addresses identically (bech32 hrp "tb",
// the same version bytes), so the -testnet formats need no finer map. Which
// of the three a chain id names is paramsFor's decision, not this one's.
func networkForFormat(format protocol.AddressFormat) (stdbitcoin.Network, bool) {
	if format == protocol.AddressFormatP2WPKH || format == protocol.AddressFormatP2SH {
		return stdbitcoin.Mainnet, true
	}

	if format == protocol.AddressFormatP2WPKHTestnet || format == protocol.AddressFormatP2SHTestnet {
		return stdbitcoin.Testnet, true
	}

	return stdbitcoin.Mainnet, false
}

// servedNetworks is every network cryptostd distinguishes for address
// encoding, mainnet and the shared testnet one -- the two values
// networkForFormat can answer, listed once for callers that must try both.
func servedNetworks() []stdbitcoin.Network {
	return []stdbitcoin.Network{stdbitcoin.Mainnet, stdbitcoin.Testnet}
}

// networkLabel is the word a refusal shows for a network; it repeats no
// payload content.
func networkLabel(net stdbitcoin.Network) string {
	if net == stdbitcoin.Testnet {
		return "testnet"
	}

	return mainnetName
}

// validateAccount checks acc before the transaction it will end up in a
// view (or, in the signing task, a plan) alongside is ever built.
// The check is the seam's shared chain.ValidateAccount: the suite must be
// the one the account's format derives from the protocol table (a
// Schnorr-suite account shares this curve with the ECDSA suite the SegWit
// formats need, and only the exact comparison refuses it), and the public
// key must be a well-formed secp256k1 point. DeriveAddress, ScriptPubKeyOf,
// View and Prepare all go through it. Which formats this family serves
// at all is the served-format gate each caller runs first, beside the input
// ownership the format decides.
func validateAccount(acc chain.Account) error {
	err := chain.ValidateAccount(acc)
	if err != nil {
		return fmt.Errorf("validating the account: %w", err)
	}

	return nil
}
