// Package protocol defines the typed wire vocabulary for suites, schemes,
// curves, chain families, address formats and intent kinds.
package protocol

import (
	"slices"

	"github.com/vilna-io/cryptostd/caip"
)

// SignerProtocolVersion identifies the typed hub-to-signer application
// protocol carried by enrollment, hello and relay-envelope artifacts.
//
//go:generate go tool go-enum --values --template ../configs/go-enum-header.tmpl
type SignerProtocolVersion uint64

// SignerProtocolV1 is a signer protocol version this module refuses.
//
// Deprecated: protocol 1 is refused. Use SignerProtocolV2 to produce a body
// and SupportsSignerProtocol to check one.
const SignerProtocolV1 SignerProtocolVersion = 1

// SignerProtocolV2 is the only supported signer protocol version.
const SignerProtocolV2 SignerProtocolVersion = 2

// Suite identifies a cryptographic suite: a combination of curve, signature
// scheme, and protocol implementation. Three suites are declared from the
// start, not one: only the first is implemented, the other two exist so the
// formats table can name what a format's signatures are made under instead
// of the interface silently denying it.
/*
ENUM(
CBMPCEcdsaMPACv1=cb-mpc/ecdsa-mp-ac/v1,
CBMPCEddsaMPACv1=cb-mpc/eddsa-mp-ac/v1,
CBMPCSchnorrMPACv1=cb-mpc/schnorr-mp-ac/v1
).
*/
type Suite string

// Curve identifies a cryptographic curve.
/*
ENUM(
Secp256k1=secp256k1,
Ed25519=ed25519
).
*/
type Curve string

// Scheme identifies a signature scheme.
/*
ENUM(
ECDSAMPC=ecdsa_mpc,
EdDSAMPC=eddsa_mpc,
SchnorrMPC=schnorr_mpc
).
*/
type Scheme string

// Family identifies a blockchain network family.
/*
ENUM(
EVM=evm,
Bitcoin=bitcoin,
Tron=tron,
Solana=solana
).
*/
type Family string

// AddressFormat identifies the account's address encoding and network category.
// The same key can derive different addresses under different formats.
/*
ENUM(
EVM=evm,
Solana=solana,
Tron=tron,
P2PKH=p2pkh,
P2SH=p2sh,
P2WPKH=p2wpkh,
P2WSH=p2wsh,
P2TR=p2tr,
P2PKH-testnet=p2pkh-testnet,
P2SH-testnet=p2sh-testnet,
P2WPKH-testnet=p2wpkh-testnet,
P2WSH-testnet=p2wsh-testnet,
P2TR-testnet=p2tr-testnet
).
*/
type AddressFormat string

// IntentKind names a transaction action. Each chain family defines and lists its
// supported actions; this shared type checks only that the name is nonempty.
type IntentKind string

// IsValid reports whether k is non-empty. It does not, and cannot, say
// whether any family accepts k -- that closed set lives in the family's own
// package (chain.Family.Actions, and each family's own Action enum), not
// here. An empty kind is the one shape this module still refuses on sight:
// artifacts.TransactionIntent.Validate and every family's NewIntent both
// rely on it.
func (k IntentKind) IsValid() bool { return k != "" }

// Suites lists every declared suite. It exists so tests can iterate the set
// rather than restate it: a suite added to the vocabulary but not covered by
// CurveOf is caught by TestSuitesIsComplete.
//
// Deprecated: use SuiteValues, which the generator derives from the ENUM
// block. Kept as an alias for one release while consumers are translated.
func Suites() []Suite { return SuiteValues() }

// AddressFormats lists every declared address format, in the order Vilna's
// enum declares them. Mapping-completeness tests iterate it.
//
// Deprecated: use AddressFormatValues, which the generator derives from the
// ENUM block. Kept as an alias for one release while consumers are
// translated.
func AddressFormats() []AddressFormat { return AddressFormatValues() }

// SignerProtocolVersions lists every supported signer protocol version. It
// is the one list SupportsSignerProtocol checks against, so a new version is
// added here only.
func SignerProtocolVersions() []SignerProtocolVersion {
	return []SignerProtocolVersion{SignerProtocolV2}
}

// SupportsSignerProtocol reports whether v is a supported signer protocol
// version. Every check of a protocol number goes through it.
func SupportsSignerProtocol(v SignerProtocolVersion) bool {
	return slices.Contains(SignerProtocolVersions(), v)
}

// CurveOf reports which curve a suite is built on. Adding a suite without
// adding it here is a compile-time-invisible bug, which is why the test
// enumerates every declared suite.
func CurveOf(s Suite) (Curve, bool) {
	switch s {
	case SuiteCBMPCEcdsaMPACv1, SuiteCBMPCSchnorrMPACv1:
		return CurveSecp256k1, true
	case SuiteCBMPCEddsaMPACv1:
		return CurveEd25519, true
	}

	return "", false
}

// SchemeOf reports the signature scheme a suite implements.
func SchemeOf(s Suite) (Scheme, bool) {
	switch s {
	case SuiteCBMPCEcdsaMPACv1:
		return SchemeECDSAMPC, true
	case SuiteCBMPCEddsaMPACv1:
		return SchemeEdDSAMPC, true
	case SuiteCBMPCSchnorrMPACv1:
		return SchemeSchnorrMPC, true
	}

	return "", false
}

// FamilyOf reports the blockchain family an address format belongs to. The
// answer is the formats table's row, so a format the ENUM block knows but
// the table does not cannot pass the exhaustive linter, let alone this
// function.
func FamilyOf(format AddressFormat) (Family, bool) {
	spec, ok := formats[format]

	return spec.Family, ok
}

// SuiteOf reports the suite an address format nominally needs. Nominally,
// because which formats a family actually serves is that family's own
// answer; this is the table's own statement of which scheme a format's
// signatures are made under.
//
// Script formats return false: P2WSH addresses a script, not a single public key,
// so no single-key suite can derive it.
func SuiteOf(format AddressFormat) (Suite, bool) {
	spec, ok := formats[format]
	if !ok || spec.Suite == "" {
		return "", false
	}

	return spec.Suite, true
}

// NamespaceOf reports the CAIP-2 namespace the chain ids of a format's
// family carry. Every declared format has a table row, so the answer is
// only ever empty for a value that is not a declared format at all.
func NamespaceOf(format AddressFormat) string {
	return formats[format].Namespace
}

// FamilyOfChainGID maps a CAIP-2 chain id to its family by namespace alone.
// The id must parse as CAIP-2 (caip.ParseChainID); the reference is not
// validated further here: which references a format admits is the family
// package's Networks table.
func FamilyOfChainGID(chainGID string) (Family, bool) {
	id, err := caip.ParseChainID(chainGID)
	if err != nil {
		return "", false
	}

	family, ok := namespaces[id.Namespace]

	return family, ok
}

// FamiliesOn lists the chain families a curve can serve.
func FamiliesOn(c Curve) []Family {
	switch c {
	case CurveSecp256k1:
		return []Family{FamilyEVM, FamilyBitcoin, FamilyTron}
	case CurveEd25519:
		return []Family{FamilySolana}
	}

	return nil
}
