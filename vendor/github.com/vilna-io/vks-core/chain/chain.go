// Package chain defines chain-family interfaces for address derivation,
// intent preparation, network membership, deadlines, review and assembly.
package chain

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vilna-io/vks-core/protocol"
)

// The seam's errors are sentinels: a caller branches with errors.Is, and a
// family wraps its own cause behind them where it has one. None of them
// carries a code -- classification into an HTTP problem or a relay protocol
// error is the calling process's job, not this module's.
var (
	// ErrSignatureCountMismatch, ErrSignatureIndexUnknown and
	// ErrSignatureIndexDuplicated are the three ways a set of signatures can
	// fail to answer a plan. They are three sentinels rather than one
	// because on Bitcoin the middle case has no symptom: a duplicated index
	// has the right slice length and spends the wrong input.
	ErrSignatureCountMismatch   = errors.New("signature count does not match the signing plan")
	ErrSignatureIndexUnknown    = errors.New("signature answers a request the plan does not contain")
	ErrSignatureIndexDuplicated = errors.New("two signatures answer the same request")

	// ErrUnsupportedAddressFormat means this family does not serve that
	// address format at all.
	ErrUnsupportedAddressFormat = errors.New("address format is not supported by this family")

	// ErrSuiteMismatch means the account's suite is not the one the
	// operation requires -- an ECDSA account asked for a Taproot address,
	// for instance.
	ErrSuiteMismatch = errors.New("the account's suite is not the one this operation requires")

	// ErrKindUnsupported means the family does not implement that intent
	// kind. Only Solana has nonce_init; every other family refuses it.
	ErrKindUnsupported = errors.New("intent kind is not supported by this family")

	// ErrChainGIDUnsupported means the chain id is outside the account's
	// network set: the wrong namespace, or a reference the format does not
	// admit. It is what a family answers when a mainnet account is handed a
	// testnet chain id, which is exactly the mistake that costs money.
	ErrChainGIDUnsupported = errors.New("chain id is not one this account may be used on")
)

// Account is the account as a chain family sees it. Not secret, and never
// key material: only what DKG published.
//
// Format is the account's address format and is carried here, not passed
// beside the account: one account has one format, and half the seam's
// questions -- which suite the signatures are made under, which networks the
// account may be used on, which single address it owns -- are functions of
// that format before any family is consulted. NewAccount derives Suite from
// it and ValidateAccount re-checks the pair; nothing downstream is asked to
// trust that they agree.
//
// It is a parameter of the whole seam rather than of Assemble alone, because
// three of the four families cannot compute a signing message without it --
// Bitcoin's BIP-143 scriptCode is HASH160(pubkey), Solana's message carries
// the fee payer's key, Tron's raw transaction carries owner_address. EVM
// alone can prepare without it, and for the same reason EVM alone needs a
// parity bit at assembly: its sender is recovered from the signature, not
// stated in the payload.
//
// Consequence worth naming: with the key here, the signer derives the sender
// from its own DKG result instead of accepting it from an untrusted hub.
type Account struct {
	Format    protocol.AddressFormat
	Suite     protocol.Suite // the suite Format derives; see NewAccount
	PublicKey []byte         // SEC1 uncompressed for secp256k1; 32 raw bytes for ed25519
}

// NewAccount builds the one account a format and a public key define: the
// suite comes from the protocol table's row for the format, and the key must
// be a well-formed key of that suite. An account that does not pass here has
// no business reaching a family, a ceremony or storage.
//
// ErrUnsupportedAddressFormat covers both a string that is not a declared
// format and a declared script format (P2WSH and its testnet twin): neither
// derives a single-key suite, so neither can found an account.
// ErrPublicKeyMalformed wraps the profile's own ErrKeyMalformed, which stays
// reachable through errors.Is.
func NewAccount(format protocol.AddressFormat, pub []byte) (Account, error) {
	suite, ok := protocol.SuiteOf(format)
	if !ok {
		return Account{}, fmt.Errorf("%w: format %q derives no single-key suite", ErrUnsupportedAddressFormat, format)
	}

	err := suiteProfile(format, suite).ValidatePublicKey(pub)
	if err != nil {
		return Account{}, fmt.Errorf("%w: validating the account's public key: %w", ErrPublicKeyMalformed, err)
	}

	return Account{Format: format, Suite: suite, PublicKey: pub}, nil
}

// Intent describes what to sign as a structured payload, not a caller-supplied
// digest. Each chain family derives its own signing requests.
//
// The family is not a field. It is read off ChainGID's CAIP-2 namespace
// (protocol.FamilyOfChainGID), so an intent cannot name one family and a
// chain id belonging to another.
type Intent struct {
	ChainGID string // CAIP-2, e.g. "eip155:11155111"
	Kind     protocol.IntentKind
	Payload  []byte // family-specific canonical encoding
}

// SigningRequest names one message a signing ceremony must produce a
// signature over, and what that message covers.
//
// Message rather than a fixed-size digest: for the ECDSA families it is a
// 32-byte digest, but Ed25519 hashes internally, so Solana signs the
// serialised message in full. Which lengths a suite admits is the MPC
// backend's rule, not this struct's.
type SigningRequest struct {
	Index   int
	Message []byte
	Label   string // what this covers, for the operator: "input 0", "transaction"
}

// SigningPlan is a list because Bitcoin signs each input separately. EVM,
// Tron and Solana produce exactly one entry; designing for one would make
// Bitcoin impossible to add without reworking the ceremony, the attestations
// and the schema.
//
// Account travels with the requests so a plan built for one account can
// never be assembled with another account's signatures.
type SigningPlan struct {
	Account  Account
	Requests []SigningRequest
}

// Signature answers exactly one SigningRequest. Value's encoding is fixed by
// the suite, not by this package: DER SEQUENCE{r,s} for
// cb-mpc/ecdsa-mp-ac/v1, 64-byte R||S for cb-mpc/eddsa-mp-ac/v1.
//
// Index is explicit rather than positional. Bitcoin signs one message per
// input, and a silently reordered slice would produce a transaction that
// spends the wrong input perfectly correctly -- a bug with no symptom until
// the money moves.
type Signature struct {
	Index int
	Value []byte
}

// Assembled is a struct rather than two positional returns because the
// second value is not the same thing everywhere: EVM's is a transaction
// hash, Bitcoin's a txid distinct from its wtxid, Solana's the first
// signature itself.
//
// Form distinguishes a broadcast-ready transaction from an ingredient consumed
// by a sponsor's envelope. It agrees with the intent's Params.Form.
type Assembled struct {
	Form Form
	Raw  []byte
	TxID string
}

// NetworkSet is the set of chain ids one address format may be used on.
//
// An empty References list means every chain in the namespace, which is how
// EVM says it has no opinion about the reference without enumerating every
// chain id that exists. It does NOT mean every chain: the namespace still
// has to match, or a Bitcoin chain id would satisfy an EVM account.
type NetworkSet struct {
	Namespace  string
	References []string
}

// Contains reports whether chainGID is in the set. A chain id with no
// reference is in no set at all: "eip155" names a namespace, not a chain.
func (n NetworkSet) Contains(chainGID string) bool {
	if n.Namespace == "" {
		return false
	}

	ns, ref, ok := strings.Cut(chainGID, ":")
	if !ok || ns != n.Namespace || ref == "" {
		return false
	}

	if len(n.References) == 0 {
		return true
	}

	return slices.Contains(n.References, ref)
}

// Family implements one blockchain family's address derivation, network
// membership, intent construction, deadline, a manager's view and
// transaction assembly.
//
// The suite a format's signatures are made under is deliberately absent: it
// is a fact of the protocol vocabulary (protocol.SuiteOf), derived for the
// caller by NewAccount and re-checked by ValidateAccount. A family never
// again receives a suite as a parameter whose agreement with the format it
// must itself police.
type Family interface {
	ID() protocol.Family

	// Actions lists the intent kinds accepted by NewIntent without requiring
	// callers to import concrete payload types. A family with no supported
	// actions returns nil.
	Actions() []protocol.IntentKind

	// Networks reports the chain ids an account of this address format may
	// be used on. It is the only place that knows a mainnet format from its
	// testnet twin, since both derive an address and both name the same
	// suite. Two doors check an intent's chain id against it: Set.Resolve
	// at the caller's door, and the family's own admission on every path
	// that takes an Account -- a direct Prepare call with no Resolve in
	// front of it does not bypass the split. Both doors run the one shared
	// gate, AdmitAccount; a family implements nothing of the policy itself.
	Networks(f protocol.AddressFormat) (NetworkSet, bool)

	// DeriveAddress uses the account's address format, which fixes its network
	// distinction; no separate chain or format argument is needed.
	DeriveAddress(acc Account) (string, error)

	// NewIntent accepts only concrete Params types owned by this family and
	// returns ErrParamsForeign otherwise. It derives the payload network from
	// chainGID so the wrapper and payload cannot disagree.
	//
	// Refusals: ErrParamsForeign for foreign params; ErrKindUnsupported for
	// a kind the family does not implement; ErrChainGIDUnsupported for a
	// chain id from another namespace. Which references a format admits is
	// Networks' answer, checked by Set.Resolve before NewIntent is reached.
	NewIntent(chainGID string, p Params) (Intent, error)

	// DecodeParams structurally recovers owned parameters without an account,
	// clock, RPC or signing eligibility check. Historical expiry is allowed.
	DecodeParams(i Intent) (Params, error)

	// Deadline reports the moment, in Unix milliseconds, past which the
	// network itself will no longer accept this intent -- Tron's expiration,
	// Solana's blockhash validity -- and false when the family imposes none.
	// The hub shortens an intent's own window with it; it never lengthens
	// one.
	Deadline(i Intent, createdAtUnixMs int64) (int64, bool)

	Prepare(acc Account, i Intent) (SigningPlan, error)

	// View returns the preparation digests in signing order and a JSON Body
	// matching the signer contract for i.Kind. It rejects unsupported kinds
	// with ErrKindUnsupported, as Prepare does.
	View(acc Account, i Intent) (View, error)

	// Assemble verifies signatures against the plan and intent before producing
	// anything broadcastable, independently of the signature producer's checks.
	Assemble(i Intent, plan SigningPlan, sigs []Signature) (Assembled, error)
}

// CheckCoverage reports whether sigs answer plan.Requests exactly once each.
// It lives here rather than in every family because getting it wrong is the
// same mistake everywhere, and on Bitcoin it is a mistake with no symptom: a
// duplicated index has the right slice length and spends the wrong input.
func CheckCoverage(plan SigningPlan, sigs []Signature) error {
	if len(sigs) != len(plan.Requests) {
		return ErrSignatureCountMismatch
	}

	want := make(map[int]struct{}, len(plan.Requests))
	for _, request := range plan.Requests {
		want[request.Index] = struct{}{}
	}

	seen := make(map[int]struct{}, len(sigs))

	for _, sig := range sigs {
		if _, ok := want[sig.Index]; !ok {
			return ErrSignatureIndexUnknown
		}

		if _, dup := seen[sig.Index]; dup {
			return ErrSignatureIndexDuplicated
		}

		seen[sig.Index] = struct{}{}
	}

	return nil
}
