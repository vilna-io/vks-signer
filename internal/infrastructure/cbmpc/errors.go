package cbmpc

import (
	"errors"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// Errors this package reports.
//
// The first set is what the adapter refuses on its own; the second is
// cb-mpc's own outcome, mapped onto sentinels so that a caller can tell a
// refusal from a broken wire without importing cb-mpc-go -- which only this
// package may do.
//
// # Why these are plain identity sentinels
//
// None of them is an errorz value: nothing outside this package's own tests
// and workers/announcementresponder's native-execution classification ever branches on one,
// and neither of those crosses an HTTP boundary. errors.Is against the
// sentinel below IS the classification -- there is no second code to keep in
// step with it, and no table to drift one line at a time.
//
// Two of these ALSO carry a second identity, at the one construction site in
// backendError below rather than on the var itself: ErrRefusedByBackend
// additionally wraps mpc.ErrForbiddenQuorum, and ErrKeyMaterialMismatch
// additionally wraps mpc.ErrPublicKeyMismatch, except for a change of access,
// whose failures wrap mpc.ErrLibraryFailed instead. These are the shared,
// cross-package tags workers/announcementresponder's classifyExecution reads without
// importing this package at all -- the architecture boundary this package's
// own .go-arch-lint.yml component draws (workers may not depend on
// infrastructure/cbmpc).
var (
	// ErrInvalidRoster means the party list or the job around it is malformed:
	// empty, duplicated, carrying the nil signer id, missing self, naming a
	// signer that is no participant of the vault version, or missing a
	// transport; for a change of access also a roster other than the new
	// version's participants in ascending order, or a quorum that is empty or
	// not strictly ascending.
	//
	// Not a "caller sent a bad argument" refusal: by the time a roster reaches
	// this package it was built from a manifest this signer already validated,
	// so a roster that is wrong here is this node's own wiring rather than
	// anything a peer sent.
	ErrInvalidRoster = errors.New("cbmpc: invalid party roster")

	// ErrNotAParty means a signer in the signing quorum, or in the quorum of a
	// change of access, is not a participant of the vault version (of both
	// versions, for a change). Same family as ErrInvalidRoster and
	// for the same reason: the set of parties this node was handed does not
	// describe the vault it was asked to act in.
	ErrNotAParty = errors.New("cbmpc: signer is not a party of this access rule")

	// ErrInvalidAccess means the vault version the access structure comes from
	// is invalid, the access structure does not describe the roster it was
	// given, its threshold is out of range, or it authorizes a quorum too small
	// for any signing session to run.
	//
	// An invalid vault version is refused with this sentinel joined to
	// vks-core's own error, before anything else is read from the version. A
	// change of access whose quorum the old version's rule does not authorise
	// is refused with it too.
	//
	// Of its other two paths, on the first -- Backend.PublicKey's coherence guard,
	// always wrapped inside ErrInvalidBlob -- no access rule was supplied by
	// anyone: what is incoherent is a header read off this signer's own disk.
	//
	// The second is CreateShare's mpc.ValidateSignable guard, and there a
	// rule really was supplied, so the order matters: the domain error
	// (mpc.ErrAccessRuleInvalid) is wrapped FIRST and this sentinel second,
	// which leaves errors.Is(err, mpc.ErrAccessRuleInvalid) as the answer a
	// caller checking THAT distinction reads, while this sentinel stays in the
	// chain for anything branching on the adapter-local identity instead. That
	// matches the roster check beside it, which propagates vks-core's own
	// accessrule.Validate error rather than relabelling it.
	ErrInvalidAccess = errors.New("cbmpc: invalid access structure")

	// ErrInvalidBlob means the key material is unreadable -- either this
	// package's framing around it or the backend's own blob inside it.
	ErrInvalidBlob = errors.New("cbmpc: invalid key material")

	// ErrNoRequests means a signing request carried nothing to sign. It is a
	// caller's mistake rather than a protocol outcome: every party in a quorum
	// runs the same loop, so an empty list is a ceremony that produces nothing
	// while looking like a success.
	ErrNoRequests = errors.New("cbmpc: a signing request carried nothing to sign")

	// ErrInvalidMessage means a signing request carries a message the suite's
	// scheme does not sign -- today, anything other than a 32-byte digest for
	// the ECDSA suites.
	//
	// It is refused before a job exists rather than passed on: cb-mpc takes a
	// byte slice and reads the first 32 of it, so a longer message would be
	// signed truncated and a shorter one would read past what the caller
	// meant. Either way the signature is over something nobody intended, and
	// it verifies perfectly against that something.
	ErrInvalidMessage = errors.New("cbmpc: a signing request carries a message this suite does not sign")

	// ErrInvalidRequestIndex means a signing request list does not number its
	// messages the way an assembled transaction needs: two requests share an
	// index, or one carries a negative one.
	//
	// Every signature this adapter returns is numbered by the INDEX its
	// request carried, and the chain family assembles the transaction by
	// matching those numbers against its own plan. Two requests sharing an
	// index therefore produce two signatures the family cannot tell apart: it
	// takes whichever it meets, and on Bitcoin -- where each input is signed
	// separately -- that spends the wrong input perfectly correctly. Refused
	// before a job exists, because by the time the signatures come back the
	// protocol has already run over both messages.
	ErrInvalidRequestIndex = errors.New("cbmpc: a signing request list does not number its messages")

	// ErrSignatureRouting means cb-mpc handed the finished signature to a
	// different party than this adapter's callers are told to expect.
	//
	// It is a guard on an upstream contract rather than on this repository's
	// own code: SignDigests documents that quorum[0] alone ends up holding the
	// signatures, and the adapter tests pin that routing. A cb-mpc bump that
	// changed it would otherwise surface as a run that quietly produced no
	// signature anywhere.
	ErrSignatureRouting = errors.New("cbmpc: the finished signature went to an unexpected party")

	// ErrRefusedByBackend means cb-mpc itself stopped the run: not the
	// adapter, not the transport, not the caller's arguments.
	//
	// The refusal of an unauthorised quorum arrives here. It is
	// E_INSUFFICIENT, raised by key_share_mp_t::to_additive_share when
	// ac.enough_for_quorum() says no -- before a single message is sent. But
	// cb-mpc-go collapses E_CRYPTO, E_GENERAL, E_UNINITIALIZED, E_INSUFFICIENT
	// and ECDSA2PBitLeak into one category and does not export the numeric
	// code, and its transport bridge additionally returns E_INSUFFICIENT on a
	// failed malloc, so this sentinel cannot be narrowed to "unauthorised" alone.
	//
	// What it does prove is the negative that matters: the run failed inside
	// the protocol, not because the network dropped and not because an
	// argument was malformed. A caller that needs more should pair it with
	// evidence of its own -- that no message was exchanged, or that the same
	// quorum plus the mandatory party succeeds.
	//
	// It stays NARROW on purpose. A category cb-mpc-go might add later falls
	// through to ErrBackendUnclassified, so a new native outcome cannot silently
	// acquire protocol-refusal semantics.
	ErrRefusedByBackend = errors.New("cbmpc: backend refused the protocol run")

	// ErrKeyMaterialMismatch classifies ErrInvalidParameter only for operations
	// that pass an existing key blob. Other arguments are built and validated by
	// the adapter; DKG passes no blob and maps invalid parameters to
	// ErrBackendUnclassified instead.
	//
	// Another party's material triggers this classification before any frame is
	// sent. It does not cover every material mismatch: the same party's material
	// from another account can pass the name check and fail later with a protocol
	// error, reported as ErrRefusedByBackend.
	ErrKeyMaterialMismatch = errors.New("cbmpc: the key material does not belong to this ceremony")

	// ErrTransport means the run failed at the wire: the Transport returned an
	// error, or the backend considered it closed. The Transport's own error is
	// kept in the chain, so errors.Is against it still works.
	//
	// A cancelled context arrives HERE rather than as a bare ctx.Err(), and the
	// cancellation SURVIVES: transportShim hands cb-mpc an error wrapping
	// context.Canceled, cb-mpc reports a network failure back across the CGO
	// boundary, and cb-mpc-go's categorizedError keeps the Go callback's error
	// VALUE as its detail rather than only its text -- so errors.Is(err,
	// context.Canceled) answers true after the native round trip. A ceremony
	// whose context ends while it still waits for the library gate is
	// reported the same way.
	//
	// This paragraph shipped with the opposite claim once and was measured
	// false, which is why TestACancelledCeremonyKeepsItsCancellation pins it
	// against the real library instead of stating it here. Anything a later
	// task would build a discriminator on belongs in a test.
	ErrTransport = errors.New("cbmpc: transport failure")

	// ErrBackendUnclassified means cb-mpc-go reported a failure in a category
	// this adapter does not recognise.
	//
	// It exists so that an unknown native category is loud rather than either
	// silent or mislabelled, and gives callers a stable branch for that case:
	// without it, the honest choices are an uncoded error or stretching
	// ErrRefusedByBackend to cover it, which would destroy the one thing that
	// sentinel proves.
	ErrBackendUnclassified = errors.New("cbmpc: the backend failed in a category this adapter does not classify")

	// errNoSerialize is Blob.MarshalJSON's refusal. It is a programming
	// mistake rather than a ceremony outcome and no caller branches on it.
	errNoSerialize = errors.New("cbmpc: key material must not be serialized")
)

// mpcOperation names one call this adapter makes into cb-mpc, and it is a type
// rather than a string so that backendError can ask something about the call
// site instead of matching on prose.
type mpcOperation string

const (
	opKeygen         mpcOperation = "keygen"
	opSign           mpcOperation = "sign"
	opPublicKey      mpcOperation = "public key"
	opOwnPublicShare mpcOperation = "own public share"
	opChangeAccess   mpcOperation = "change of access"
)

// passesKeyMaterial reports whether this call hands cb-mpc a key blob, which is
// what decides whether an invalid-parameter refusal may be read as "this is not
// this ceremony's key material" (see ErrKeyMaterialMismatch).
//
// It is a whitelist rather than a test against opKeygen, so that an operation
// added later defaults to the weaker, true claim: a new call site has to say
// that it passes a blob before its refusals can be labelled as being about one.
// A change of access passes the old key blob of every holder of the old
// version, so its refusal is labelled as being about key material too; what
// it never claims is a public key mismatch (changeFailure).
func (o mpcOperation) passesKeyMaterial() bool {
	return o == opSign || o == opPublicKey || o == opChangeAccess
}

// runsUnderARule reports whether a protocol failure of this call may be the
// access structure refusing a quorum (mpc.ErrForbiddenQuorum). The read of a
// share's own public part runs no quorum, so its protocol failure carries no
// such tag; a change of access runs its quorum under the old version's rule.
func (o mpcOperation) runsUnderARule() bool {
	return o == opKeygen || o == opSign || o == opPublicKey || o == opChangeAccess
}

// backendError maps cb-mpc's error categories onto this package's sentinels.
// The original error stays in the chain: nothing is summarised away, and
// cb-mpc-go's errors carry an operation name, a fixed message and a numeric
// code rather than any buffer.
//
// The mapping is by ERROR TYPE and never by message text. cb-mpc-go's
// categories are exported sentinels; its messages are not part of any contract
// and its native half prints a numeric code whose meaning it does not export.
//
// Two rows ask WHICH call is reporting. The invalid-parameter row: what that
// category means depends on which arguments the call passed, and the DKG
// passes no key blob. And the protocol-failure row, which tags a refusal of a
// quorum only for the calls that run under an access rule. Every other row is
// the same answer whoever asks. Apart from the two protocol-failure rows,
// which the operation splits, the order of the cases is not significant:
// cb-mpc-go's categorizeError picks exactly one category per error. A change
// of access is mapped by changeFailure.
func backendError(operation mpcOperation, err error) error {
	if operation == opChangeAccess {
		return changeFailure(err)
	}

	return categoryError(operation, err)
}

// changeFailure is backendError for a change of access. Every failure the
// library reports of the run carries mpc.ErrLibraryFailed beside the row's
// own sentinel, and none carries mpc.ErrPublicKeyMismatch: an argument the
// library refuses says nothing about the account's key, and the one
// statement a change makes about that key is the node's own comparison of
// the new share's key with the base certificate's. Only a failure at the
// wire stays what it is: the run's transport ended under it.
func changeFailure(err error) error {
	if errors.Is(err, cbmpc.ErrInvalidParameter) {
		return werr.Wrapf(errors.Join(ErrKeyMaterialMismatch, mpc.ErrLibraryFailed, err), "%s", opChangeAccess)
	}

	mapped := categoryError(opChangeAccess, err)
	if errors.Is(mapped, ErrTransport) {
		return mapped
	}

	return werr.Wrap(errors.Join(mpc.ErrLibraryFailed, mapped))
}

// categoryError is the mapping of backendError by category.
func categoryError(operation mpcOperation, err error) error {
	switch {
	case errors.Is(err, cbmpc.ErrNetworkFailure), errors.Is(err, cbmpc.ErrTransportClosed):
		return werr.Wrapf(errors.Join(ErrTransport, err), "%s", operation)
	case errors.Is(err, cbmpc.ErrInvalidKeyShare), errors.Is(err, cbmpc.ErrInvalidData):
		return werr.Wrapf(errors.Join(ErrInvalidBlob, err), "%s", operation)
	case errors.Is(err, cbmpc.ErrProtocolFailure) && operation.runsUnderARule():
		// Expose E_INSUFFICIENT through the domain tag so workers can classify an
		// access refusal without importing the concrete native adapter.
		return werr.Wrapf(errors.Join(ErrRefusedByBackend, mpc.ErrForbiddenQuorum, err), "%s", operation)
	case errors.Is(err, cbmpc.ErrProtocolFailure):
		return werr.Wrapf(errors.Join(ErrRefusedByBackend, err), "%s", operation)
	case errors.Is(err, cbmpc.ErrInvalidParameter) && operation.passesKeyMaterial():
		return werr.Wrapf(
			errors.Join(ErrKeyMaterialMismatch, mpc.ErrPublicKeyMismatch, err),
			"%s",
			operation,
		)
	default:
		return werr.Wrapf(errors.Join(ErrBackendUnclassified, err), "%s", operation)
	}
}
