package mpc

import "errors"

// Sentinels shared by this package, the cbmpc adapter and the mpcattempt
// execution seam. None of these classify an HTTP response — no manager-facing
// surface ever reads one of these codes — so they are plain identity
// sentinels rather than errorz values: what every consumer needs is
// errors.Is, not a public code, a Kind or a curated detail.

// ErrForbiddenQuorum identifies a refusal by cb-mpc's access-structure
// protocol, not an adapter policy check. It narrows ErrRefusedByBackend for
// callers that must classify the refusal without importing the native adapter.
var ErrForbiddenQuorum = errors.New("mpc: the access structure refused this quorum")

// ErrManifestMismatch marks a refusal that the key material, the access
// structure or the accepted manifests disagree with the ceremony they are
// being used in — the header on a share does not name the rule or the suite it
// was sealed under, or the material a request carries is not the one a running
// attempt's account manifest describes. It is attempt-terminal and never retried
// (workers/announcementresponder's classifyExecution treats it as permanent), because
// nothing about a mismatched identity repairs itself.
var ErrManifestMismatch = errors.New("mpc: key material or manifest does not match this ceremony")

// ErrAccessRuleInvalid marks a rule ValidateSignable refused: it describes a
// vault vks-core's own accessrule.Validate accepts but no signing session
// could ever run in, because its smallest authorized quorum is a single
// signer.
var ErrAccessRuleInvalid = errors.New("mpc: the access rule authorizes no signing quorum")

// ErrSuiteUnsupported marks a request naming a protocol suite this build does
// not link. It is refused BEFORE a single frame is sent, on every path that
// takes a suite: a signer that started a ceremony it cannot finish would have
// peers waiting on messages that are never coming, and a share generated under
// the wrong suite is a share no verifier can check.
//
// It is attempt-terminal and permanent. Which suites a build speaks is a
// property of the binary, so no retry of the same request reaches a different
// answer.
var ErrSuiteUnsupported = errors.New("mpc: this build does not implement the requested protocol suite")

// ErrMaterialUnusable marks key material this signer holds but may not use
// for the attempt kind asking for it — absent entirely, or in a state
// (QUARANTINED, RETIRED, or PENDING for a signing attempt) the requested kind
// never admits. It is attempt-terminal and permanent in the same way
// ErrManifestMismatch is: no retry repairs a share that is the wrong shape
// for the work asked of it.
var ErrMaterialUnusable = errors.New("mpc: the key material may not be used by this kind of attempt")

// ErrPublicKeyMismatch marks a key that disagrees with the one it must equal:
// key material the backend refused as not belonging to the ceremony, or an
// activation challenge naming a public key other than the one this signer
// generated. It is attempt-terminal: no retry makes two keys equal.
var ErrPublicKeyMismatch = errors.New("mpc: a public key disagrees with the one it must equal")

// ErrLibraryFailed marks a run the library itself ended with a failure of its
// own -- it refused an argument, failed the protocol or reported a category
// the adapter does not classify -- as opposed to a transport that ended
// under it. It is attempt-terminal: the node records the run library_failed.
// It says nothing about any public key, which is what keeps it apart from
// ErrPublicKeyMismatch.
var ErrLibraryFailed = errors.New("mpc: the library failed the run")

// ErrVersionLeft marks a run of a vault version the node has left: the
// node's current final version of the vault is another, and a run under the
// version it left is ended rather than continued. It is attempt-terminal:
// the node records the run version_left.
var ErrVersionLeft = errors.New("mpc: the node has left the vault version of the run")
