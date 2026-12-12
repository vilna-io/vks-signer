package bitcoin

import (
	"encoding/hex"
	"errors"
	"strings"

	btcaddress "github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
)

// Network represents Bitcoin network.
type Network uint8

// Format represents Bitcoin address format.
type Format uint8

const (
	Mainnet Network = iota
	Testnet
)

const (
	P2PKH Format = iota
	P2SH
	P2WPKH
	P2WSH
	P2TR
)

var (
	ErrInvalidAddress   = errors.New("invalid address")
	ErrInvalidPublicKey = errors.New("invalid public key")
)

// Address holds normalized Bitcoin address data (network + format + payload).
// payload is ScriptAddress()/witness program: 20 bytes for P2PKH/P2SH/P2WPKH, 32 bytes for P2WSH/P2TR.
type Address struct {
	net        Network
	format     Format
	payload    [32]byte
	payloadLen uint8 // 20 or 32
}

//nolint:gochecknoglobals
var (
	mainnet = &chaincfg.MainNetParams
	testnet = &chaincfg.TestNet3Params
)

// Parse parses a Bitcoin address string and detects network + format in a single pass.
// Network is selected by prefix routing to avoid ambiguity. Bech32 may be all
// lower or all upper case (BIP-173); base58 is case-sensitive as always.
func Parse(address string) (Address, error) {
	if len(address) == 0 {
		return Address{}, ErrInvalidAddress
	}

	var params *chaincfg.Params
	switch address[0] {
	case '1', '3', 'b', 'B': // mainnet legacy + bech32 (bc1... / BC1...)
		params = mainnet
	case 'm', 'n', '2', 't', 'T': // testnet legacy + bech32 (tb1... / TB1...)
		params = testnet
	default:
		return Address{}, ErrInvalidAddress
	}

	decoded, err := btcaddress.DecodeAddress(address, params)
	if err != nil {
		return Address{}, errors.Join(ErrInvalidAddress, err)
	}

	// btcutil decodes a bech32 string under any params and keeps the HRP it
	// saw, so a regtest bcrt1 address decodes under mainnet routing. The
	// address must belong to the network its prefix routed it to.
	if !decoded.IsForNet(params) {
		return Address{}, ErrInvalidAddress
	}

	// address/v2 decodes every 20-byte witness program as P2WPKH and drops the
	// witness version, so a v1 20-byte program would come back as a v0 address
	// paying a different script. A decoding that does not encode back to its
	// input lost information; bech32 case is not part of the address.
	if !strings.EqualFold(decoded.EncodeAddress(), address) {
		return Address{}, ErrInvalidAddress
	}

	return fromBTCUtil(decoded, networkFromParams(params))
}

// FromPayload builds an Address from payload bytes with explicit network and format.
// payload is ScriptAddress()/witness program: 20 bytes for P2PKH/P2SH/P2WPKH, 32 bytes for P2WSH/P2TR.
func FromPayload(net Network, format Format, payload []byte) (Address, error) {
	want := payloadLenFor(format)
	if want == 0 || len(payload) != want {
		return Address{}, ErrInvalidAddress
	}

	var addr Address
	addr.net = net
	addr.format = format
	addr.payloadLen = uint8(want)
	copy(addr.payload[:], payload)

	return addr, nil
}

// UnsafeFromPayload builds an Address without validation; it panics if len(payload) < required.
// Use only with trusted sources (e.g. DB invariants).
func UnsafeFromPayload(net Network, format Format, payload []byte) Address {
	want := payloadLenFor(format)
	if want == 0 {
		panic(ErrInvalidAddress)
	}
	var addr Address
	addr.net = net
	addr.format = format
	addr.payloadLen = uint8(want)
	copy(addr.payload[:], payload[:want])

	return addr
}

// Network returns the detected/assigned network.
func (a Address) Network() Network { return a.net }

// Format returns the detected/assigned address format.
func (a Address) Format() Format { return a.format }

// Payload returns a view into the internal payload bytes (20 or 32 bytes).
// Do not modify the returned slice.
func (a Address) Payload() []byte {
	n := int(a.payloadLen)
	if n != 20 && n != 32 {
		return nil
	}

	return a.payload[:n]
}

// PayloadCopy returns a copy of payload bytes.
func (a Address) PayloadCopy() []byte {
	p := a.Payload()
	if p == nil {
		return nil
	}
	cp := make([]byte, len(p))
	copy(cp, p)

	return cp
}

// String returns the canonical encoded address string.
// It panics only if the Address has an invalid internal state (should not happen for valid constructors).
func (a Address) String() string {
	s, err := a.ToString()
	if err != nil {
		panic(err)
	}

	return s
}

// ToString encodes the Address back into a string.
func (a Address) ToString() (string, error) {
	btcAddr, err := a.toBTCUtilAddress()
	if err != nil {
		return "", err
	}

	return btcAddr.EncodeAddress(), nil
}

// ScriptPubKey returns the locking script (scriptPubKey) used to send
// funds to this address. The script is determined entirely by the
// address (net + format + payload) — every UTXO of an address shares
// the same scriptPubKey, so callers can derive once per address.
func (a Address) ScriptPubKey() ([]byte, error) {
	btcAddr, err := a.toBTCUtilAddress()
	if err != nil {
		return nil, err
	}

	script, err := txscript.PayToAddrScript(btcAddr)
	if err != nil {
		return nil, errors.Join(ErrInvalidAddress, err)
	}

	return script, nil
}

func (a Address) toBTCUtilAddress() (btcaddress.Address, error) {
	params := paramsFor(a.net)

	payload := a.Payload()
	if payload == nil {
		return nil, ErrInvalidAddress
	}

	var (
		btcAddr btcaddress.Address
		err     error
	)

	switch a.format {
	case P2PKH:
		btcAddr, err = btcaddress.NewAddressPubKeyHash(payload, params)
	case P2SH:
		btcAddr, err = btcaddress.NewAddressScriptHashFromHash(payload, params)
	case P2WPKH:
		btcAddr, err = btcaddress.NewAddressWitnessPubKeyHash(payload, params)
	case P2WSH:
		btcAddr, err = btcaddress.NewAddressWitnessScriptHash(payload, params)
	case P2TR:
		btcAddr, err = btcaddress.NewAddressTaproot(payload, params)
	default:
		return nil, ErrInvalidAddress
	}

	if err != nil {
		return nil, errors.Join(ErrInvalidAddress, err)
	}

	return btcAddr, nil
}

func fromBTCUtil(addr btcaddress.Address, net Network) (Address, error) {
	var out Address
	out.net = net

	switch t := addr.(type) {
	case *btcaddress.AddressPubKeyHash:
		out.format = P2PKH
		out.payloadLen = 20
		copy(out.payload[:], t.ScriptAddress())

		return out, nil

	case *btcaddress.AddressScriptHash:
		out.format = P2SH
		out.payloadLen = 20
		copy(out.payload[:], t.ScriptAddress())

		return out, nil

	case *btcaddress.AddressWitnessPubKeyHash:
		out.format = P2WPKH
		out.payloadLen = 20
		copy(out.payload[:], t.ScriptAddress())

		return out, nil

	case *btcaddress.AddressWitnessScriptHash:
		out.format = P2WSH
		out.payloadLen = 32
		copy(out.payload[:], t.ScriptAddress())

		return out, nil

	case *btcaddress.AddressTaproot:
		out.format = P2TR
		out.payloadLen = 32
		copy(out.payload[:], t.ScriptAddress())

		return out, nil

	default:
		return Address{}, ErrInvalidAddress
	}
}

func payloadLenFor(f Format) int {
	switch f {
	case P2PKH, P2SH, P2WPKH:
		return 20
	case P2WSH, P2TR:
		return 32
	default:
		return 0
	}
}

func networkFromParams(p *chaincfg.Params) Network {
	if p == testnet {
		return Testnet
	}

	return Mainnet
}

func paramsFor(n Network) *chaincfg.Params {
	switch n {
	case Mainnet:
		return mainnet
	case Testnet:
		return testnet
	default:
		panic("unknown network")
	}
}

// FromPublicKey derives a Bitcoin address from a hex-encoded secp256k1 public key.
// Accepts compressed (33 bytes) or uncompressed (65 bytes), with or without "0x" prefix.
func FromPublicKey(net Network, format Format, hexPubKey string) (Address, error) {
	pub, err := parseSecp256k1Hex(hexPubKey)
	if err != nil {
		return Address{}, err
	}

	params := paramsFor(net)
	hash := btcaddress.Hash160(pub.SerializeCompressed())

	var btcAddr btcaddress.Address

	switch format { //nolint:exhaustive // P2WSH handled by default
	case P2PKH:
		btcAddr, err = btcaddress.NewAddressPubKeyHash(hash, params)
	case P2SH:
		var witnessProgram []byte

		witnessProgram, err = txscript.NewScriptBuilder().
			AddOp(txscript.OP_0).AddData(hash).Script()
		if err != nil {
			return Address{}, ErrInvalidPublicKey
		}

		btcAddr, err = btcaddress.NewAddressScriptHash(witnessProgram, params)
	case P2WPKH:
		btcAddr, err = btcaddress.NewAddressWitnessPubKeyHash(hash, params)
	case P2TR:
		// BIP-86: tweak the internal key with no script tree (key-path only).
		tweakedKey := txscript.ComputeTaprootKeyNoScript(pub)
		btcAddr, err = btcaddress.NewAddressTaproot(schnorr.SerializePubKey(tweakedKey), params)
	default: // P2WSH and unknown formats not supported for single-key derivation.
		return Address{}, ErrInvalidPublicKey
	}

	if err != nil {
		return Address{}, ErrInvalidPublicKey
	}

	return fromBTCUtil(btcAddr, net)
}

func parseSecp256k1Hex(rawHexKey string) (*btcec.PublicKey, error) {
	hexKey := strings.TrimPrefix(rawHexKey, "0x")

	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	pub, err := btcec.ParsePubKey(b)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	return pub, nil
}
