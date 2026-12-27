package account

import "errors"

// The account vocabulary the signer's control plane answers with. Each one
// maps to a different V1 protocol error at the transport boundary, so they are
// sentinels in the domain rather than strings compared at the edge: the
// application service that decides which situation this is and the worker that
// decides which code the Hub is told may not import one another.
var (
	// ErrManifestFamilyUnknown reports an account manifest whose family this
	// signer does not declare. It is unreachable for a manifest that passed
	// vks-core's own Validate; carrying it keeps NewAccount's refusal a named error
	// rather than a panic on the family lookup.
	ErrManifestFamilyUnknown = errors.New("account manifest names an unknown chain family")

	// ErrInvalidAttempt, ErrInvalidEpoch and ErrInvalidMaterial report input a
	// constructor will not turn into an entity: each names a rule the table's
	// own constraints already hold, so a refused value could never have been
	// stored.
	ErrInvalidAttempt  = errors.New("a ceremony attempt cannot be built from this input")
	ErrInvalidEpoch    = errors.New("an account epoch cannot be built from this input")
	ErrInvalidMaterial = errors.New("key material cannot be built from this input")

	// ErrAttemptNotFound reports an attempt identifier this signer never
	// adopted.
	ErrAttemptNotFound = errors.New("no such ceremony attempt")

	// ErrAttemptConflict reports the Hub reusing one attempt identifier for
	// different immutable input. It is never a benign duplicate: attempts are
	// monotonic-terminal and one identifier names one piece of work.
	ErrAttemptConflict = errors.New("this attempt identifier was reused for different input")

	// ErrAttemptNotRemintable rejects a replacement identifier while an attempt
	// is live or when its terminal reason does not permit replacement.
	ErrAttemptNotRemintable = errors.New("this attempt cannot be replaced by a fresh identifier")

	// ErrAttemptStillLive distinguishes a temporary conflict with a live sibling
	// from a permanent remint refusal. It accompanies ErrAttemptNotRemintable so
	// callers can retain the adoption refusal while choosing a retryable response.
	ErrAttemptStillLive = errors.New("another attempt for this account epoch is still live")

	// ErrCertificateConflict reports a second, different certificate for one
	// account epoch. Certificates are append-only by (account, epoch) and are
	// never overwritten.
	ErrCertificateConflict = errors.New("this account epoch already carries a different certificate")

	// ErrMaterialUnusable reports material that is absent or no longer
	// activatable. Uncertain or partial key material is quarantined and never
	// activated.
	ErrMaterialUnusable = errors.New("this account epoch has no activatable key material")

	// ErrCertificateInvalid reports a certificate that failed its own
	// verification. Nothing is stored and no acceptance is signed.
	ErrCertificateInvalid = errors.New("this account certificate did not verify")

	// ErrUncappedDeadline reports a caller judging an attempt against a Hub
	// announcement with no parent window to cap it.
	//
	// It is a caller defect rather than a Hub one, and it fails loudly because
	// the alternative is silent: the announcement would simply be honoured,
	// and an attempt would be held open past the vault or intent it runs
	// under — the exact thing the cap exists to prevent.
	// An empty announcement needs no cap and is not affected.
	ErrUncappedDeadline = errors.New("an announced deadline was supplied with no parent window to cap it")

	// ErrTransferEpochRefused reports a transfer whose key epoch is not above
	// both the base's epoch and the node's mark, lies more than
	// TransferEpochWindow above the greater of them, or cannot be stored.
	// Nothing was admitted.
	ErrTransferEpochRefused = errors.New("the transfer's key epoch is outside the epochs this node admits")

	// ErrNoCertifiedState reports a caller asking for the current certificate
	// among none.
	ErrNoCertifiedState = errors.New("there is no certificate to take as current")

	// ErrCertificatesConflict reports two states of one account at one key
	// epoch that differ: two certificates, or one certificate at two indexes of
	// the node's chain. The node accepts one certificate per account and epoch,
	// and a certificate names one version, so meeting either is a defect of its
	// own storage.
	ErrCertificatesConflict = errors.New("one key epoch carries two different certified states")

	// ErrSwitchRefused reports a state the account row cannot move to: one
	// of another account, vault, address format or suite, or, for an active
	// row, one at a key epoch that is not above the row's.
	ErrSwitchRefused = errors.New("the account cannot move to this state")
)
