// Package mpc defines the shared contracts for native attempt execution.
//
// Kind: composition package.
//
// Workers own attempt identity, persistence, and outcomes; adapters own native
// computation and relay traffic. These domain types connect them without coupling
// either implementation to the other.
//
// ValidateSignable centralizes quorum validation for adapters and vault ingress.
// Requests identify their protocol suite explicitly rather than relying on a
// backend default.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrForbiddenQuorum, ErrManifestMismatch,
// ErrAccessRuleInvalid, ErrSuiteUnsupported, ErrMaterialUnusable, ErrLibraryFailed,
// ErrVersionLeft.
package mpc

import (
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// Descriptor names one exact protocol a build speaks.
//
// A build declares a LIST of these (the backend's Descriptors method), not a
// single one: an account manifest names the suite its key is produced under,
// and a signer that could only report one suite could never tell a manifest
// it cannot serve apart from one it can.
//
// Suite is what an account manifest names, and the only field a manifest is
// matched against. Scheme and Curve are the ones the suite selects, Backend
// names the implementation and Version describes the build; the hello reports
// all of them, and none of them decides whether an account runs.
type Descriptor struct {
	Suite   protocol.Suite
	Scheme  protocol.Scheme
	Curve   protocol.Curve
	Backend string
	Version string
}

// Material is decrypted key material with an explicit lifetime.
//
// Material a backend RETURNS belongs to the caller, which seals it and calls
// Zero. Material PASSED to a backend is borrowed for the call: the backend
// neither retains nor zeroes it.
type Material = *secret.Buf

// CreateShareRequest is one signer's side of a key generation: the party set,
// the vault version the key is generated under, and the suite that decides
// which protocol actually runs.
//
// Version is the whole vault manifest rather than its access rule, because the
// backend validates the version before it reads the rule, and refuses a
// roster member the version does not name. Roster lists signer ids in
// ascending order of their bytes; each must be a participant of Version, and
// the backend names it artifacts.PartyName of its id.
//
// Suite is mandatory. It is not derived from the backend's own build, because
// a build that links more than one suite has no single answer to derive, and a
// share generated under a suite the account manifest did not name is a share
// no verifier can check.
type CreateShareRequest struct {
	Self    ids.SignerID
	Roster  []ids.SignerID
	Version artifacts.VaultManifest
	Suite   protocol.Suite
}

// CreateShareResult is what a completed key generation leaves this signer
// holding: the sealed-to-be share, the account's public key and the session
// id the library returned for the run.
//
// PublicKey carries the encoding the suite's own key profile defines —
// uncompressed SEC1 for the secp256k1 suites, 32 raw bytes for the ed25519
// one — so the field cannot name one encoding for every suite.
//
// LibrarySessionID is 32 bytes, equal at every party of one run; the key
// attestation carries it so a verifier can tell that the holders' shares
// came out of one run.
type CreateShareResult struct {
	Material         Material
	PublicKey        []byte
	LibrarySessionID []byte
}

// SignDigestsRequest is one signer's side of a signing ceremony.
//
// Requests carry MESSAGES rather than fixed-size digests: the ECDSA suites
// sign a 32-byte digest, while an ed25519 suite hashes internally and signs
// the serialised message in full. Which lengths a suite admits is the
// backend's rule, checked per scheme before a single frame is sent.
type SignDigestsRequest struct {
	Self   ids.SignerID
	Quorum []ids.SignerID
	// Version is the vault version the account's key belongs to. Its access
	// rule, over the party names of its participants, is what the material's
	// header is compared against, and a quorum member takes the party name of
	// its own id.
	Version artifacts.VaultManifest
	// Suite is what the signed ACCOUNT MANIFEST declares this account's key
	// was generated under.
	Suite protocol.Suite
	// MaterialSuite is what the material row this ceremony opened its share
	// from says the share was sealed under, and it must come from that row and
	// from nowhere else. It is authenticated: the row's suite is bound into
	// the AAD the share is sealed under, so a rewritten one stops the material
	// opening at all.
	//
	// The share framing carries no suite. Compare the manifest's declared
	// suite with the material row's authenticated suite and refuse a mismatch.
	MaterialSuite protocol.Suite
	Requests      []chain.SigningRequest
}

// ChangeAccessRequest is one signer's side of a change of access: the share
// of an account key moves from the parties of OldVersion to those of
// NewVersion, and the account keeps its public key.
//
// Every field comes from the node's own verified records except Quorum, the
// set T the hub named. OldVersion is the vault version of the account's base
// certificate, NewVersion the node's current final version; between them may
// lie any number of versions. Roster is NewVersion's participants in
// ascending order of their id bytes, and every one of them is a party of the
// run. Quorum is strictly ascending, made of participants of both versions,
// and authorised by OldVersion's rule: its members re-share their old shares.
type ChangeAccessRequest struct {
	Self       ids.SignerID
	Roster     []ids.SignerID
	Quorum     []ids.SignerID
	OldVersion artifacts.VaultManifest
	NewVersion artifacts.VaultManifest
	Suite      protocol.Suite
}

// ChangeAccessResult is what a completed change of access leaves this signer
// holding: its new share under the new version, the account's public key, the
// public part of the new share and the session id the library returned.
//
// PublicKey is in the encoding of the suite's key profile and OwnPublicShare
// passed the profile's share check. LibrarySessionID is 32 bytes, equal at
// every party of one run; the key attestation of the new share carries it.
type ChangeAccessResult struct {
	Material         Material
	PublicKey        []byte
	OwnPublicShare   []byte
	LibrarySessionID []byte
}

// AttemptBinding is everything an inbound envelope must agree with to belong
// to one live attempt, and everything an outbound one is stamped with. Every
// field comes from what this signer committed — the adopted attempt row and
// the account manifest it names — and none of it from a Hub announcement.
type AttemptBinding struct {
	AttemptID           ids.AttemptID
	AccountID           ids.AccountID
	AccountManifestHash string
	KeyEpoch            uint64
	Suite               protocol.Suite
	Kind                account.AttemptKind
	ExpiresAtUnixMs     int64
}

// DKGRequest is one adopted key-generation attempt and the account manifest
// the Hub announced it under.
//
// The manifest travels with the attempt AND is checked against the one this
// signer stored: a key generation runs from the announced frame, so without
// the comparison a drifted announcement would resolve peers against one
// manifest and stamp every envelope with another hash.
type DKGRequest struct {
	Attempt  *account.Attempt
	Manifest *artifacts.AccountManifest
}

// DKGResult is what a finished key generation produced: this signer's own
// attestation over the result, and the sealed share to persist beside it.
// Both are stored in one transaction with the attempt's terminal state, and
// the attestation bytes are what every later announcement resends.
type DKGResult struct {
	Attestation artifact.Signed
	Material    *account.Material
}

// ChangeRun is one admitted run of a change of access and what it runs
// under, every part of it from the node's own records: the run's row; the
// account manifest the run was admitted under, whose bytes its request
// holds; the final certificate of the base key epoch; OldVersion, the vault
// version that certificate stands in, and NewVersion, the node's current
// final version, which the manifest names; and Quorum, the set T exactly as
// the run's stored request holds it, in the hub's order and never sorted
// here. Stays reports whether the node holds a share of the account under
// the base, which it passes to the run; a holder new to the account passes
// none.
type ChangeRun struct {
	Attempt    *account.Attempt
	Manifest   *artifacts.AccountManifest
	Base       *artifacts.AccountCertificate
	OldVersion artifacts.VaultManifest
	NewVersion artifacts.VaultManifest
	Quorum     []ids.SignerID
	Stays      bool
}

// ChangeResult is what a finished change of access produced: this signer's
// key attestation of the new share, and the new share sealed, pending, to
// persist beside it.
type ChangeResult struct {
	Attestation artifact.Signed
	Material    *account.Material
}

// ActivationRequest is one adopted activation attempt: the challenge the Hub
// issued and the minimal quorum it named, in the Hub's order. Under is what a
// self-test above key epoch zero runs under, from the node's own records, and
// nil for the self-test of a key generation, which runs under the account's
// own row.
type ActivationRequest struct {
	Attempt   *account.Attempt
	Challenge *artifacts.ActivationChallenge
	Quorum    []ids.SignerID
	Under     *SelfTestUnder
}

// SelfTestUnder is what the self-test of a change's new shares runs under:
// the change run whose share it tests, the account manifest of that run and
// the vault version that manifest names.
type SelfTestUnder struct {
	Run      ids.AttemptID
	Manifest *artifacts.AccountManifest
	Version  artifacts.VaultManifest
}

// ActivationResult is what a finished self-test produced. QuorumSignature is
// set only by the designated result party of the quorum; its absence elsewhere
// is expected and is not a failure.
type ActivationResult struct {
	Attestation     artifact.Signed
	QuorumSignature []byte
}

// SigningRequest is one adopted signing attempt: the approved intent and the
// quorum asked to sign it.
type SigningRequest struct {
	Attempt *account.Attempt
	Intent  *artifacts.TransactionIntent
	Quorum  []ids.SignerID
}

// SigningResult is what a finished signature produced.
//
// Completed is false for a participant that took part but is not the
// designated result party: only that party returns the immutable raw
// transaction result payload, and a participant
// that answered with an empty result would be claiming a signature it did not
// assemble.
type SigningResult struct {
	Completed bool
	// Result is the exact canonical TransactionResult and carries no identity
	// signature: the result payload is not a signed decision artifact,
	// and the relay message carries the
	// canonical bytes alone.
	Result          []byte
	RawTransaction  []byte
	TransactionHash string
	// Form is what RawTransaction IS, as the chain family that assembled it
	// reported (chain.Assembled.Form): a broadcast-ready transaction, or an
	// ingredient a sponsor's envelope will later consume. It travels with the
	// result rather than being re-derived downstream, because the family is
	// the only party that knows — the same intent produces either form
	// depending on who pays the gas.
	//
	// Empty for a participant whose Completed is false: that signer assembled
	// nothing and has no form to report.
	Form chain.Form
}
