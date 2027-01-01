package mpcattempt

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Execution is the native half of an adopted attempt: the cb-mpc job and the
// relay traffic it needs, and nothing else.
//
// It writes no attempt row, no material row and no audit event. The worker
// around it owns all three, which is what keeps "what this signer committed"
// and "what this process is computing" apart: the first survives a restart,
// the second never does.
type Execution struct {
	backend  MPC
	attempts Attempts
	bindings Bindings
	custody  MaterialCustody
	identity Attestor
	chains   chain.Set
	now      func() time.Time
}

// Directory is the untrusted discovery half of the Hub channel: it answers
// with public keys and nothing else, and every bundle it returns is checked
// against the accepted vault manifest's own fingerprints by pairing.VerifyRoster
// before a single byte is sealed to it.
type Directory interface {
	ResolveSigners(ctx context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error)
}

// Transport carries protocol messages between parties.
//
// Implementations buffer by sender and end a blocked call at the attempt's
// lease, not at a deadline of their own: the deadline is one, shared with the
// Hub, which extends it as the attempt makes progress, and a native MPC call
// invokes these methods from work that cannot be interrupted and passes them
// no context of its own, so the lease is the only bound a Receive waits on.
// Payload bytes must never be logged.
type Transport interface {
	Send(to ids.SignerID, payload []byte) error
	Receive(from ids.SignerID) ([]byte, error)
}

// OpenedAttempt binds native transport to the attempt's lifetime and registry slot.
// Context follows the lease and process drain, not the requesting session.
//
// Quiesce must run when the native call returns, even on failure. It stops the
// transport, lease and context so completed computations cannot accept envelopes.
// Release only frees the registry slot and waits until outcome handling finishes,
// preventing a competing run while the caller is still recording the result.
type OpenedAttempt struct {
	Transport Transport
	// Context is the run's own, not a request-scoped value passed through by
	// convention — this is exactly the field a native attempt execution
	// needs a context.Context struct field for.
	Context context.Context //nolint:containedctx // the run's own lifetime; see the type doc above.
	// Quiesce ends this run's own live shape -- unblocks anything still
	// waiting on it, stops its lease timer, cancels Context -- the instant
	// the native call that used them returns. The caller runs it under its
	// own defer, at that exact point, win or lose; it is never held open
	// past it.
	Quiesce func()
	// Release frees the registry slot after the caller finishes outcome handling.
	Release func()
}

// Attempts is the process-owned registry of live native attempts, as this
// adapter uses it: a place to register one attempt's transport, and the live
// session's directory to resolve its participants through.
//
// It is a port rather than an import because the registry belongs to the
// runtime — an ordinary disconnect does not destroy a running computation, so
// it outlives every session, and it is the runtime that knows when.
type Attempts interface {
	Directory() (Directory, error)
	// Open returns the attempt's transport, context and lifecycle callbacks.
	// Run methods use that context, defer Quiesce, and return Release to the
	// caller. Dropping the requesting session must not cancel native work.
	Open(
		ctx context.Context, binding mpc.AttemptBinding, roster pairing.Roster, self ids.SignerID,
	) (OpenedAttempt, error)
}

// MPC is the crypto backend as this package uses it. It is the ONE seam here
// that names the cb-mpc adapter's own vocabulary, and it does so because the
// adapter's request types are its own: an interface restating them would be a
// second copy of a shape whose whole point is that there is one.
//
// Descriptors is plural because a build may link more than one suite, and
// every call below carries the suite the account manifest declared: this
// package never lets the backend pick.
type MPC interface {
	Descriptors() []mpc.Descriptor
	CreateShare(
		ctx context.Context, req mpc.CreateShareRequest, transport Transport,
	) (mpc.CreateShareResult, error)
	SignDigests(
		ctx context.Context, req mpc.SignDigestsRequest, m mpc.Material, transport Transport,
	) ([]chain.Signature, error)
	// ChangeAccess runs this signer's side of a change of access. old is the
	// share the node holds under the old version, borrowed and never zeroed
	// by the backend, or nil for a holder new to the account; the result's
	// material belongs to the caller.
	ChangeAccess(
		ctx context.Context, req mpc.ChangeAccessRequest, old mpc.Material, transport Transport,
	) (mpc.ChangeAccessResult, error)
	// OwnPublicShare reports the public part of this signer's own share, the
	// compressed point its key attestation names. The material is borrowed.
	OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error)
	// PublicKey reports the account's public key held in the material, in
	// the encoding of suite's key profile. The material is borrowed.
	PublicKey(ctx context.Context, suite protocol.Suite, material mpc.Material) ([]byte, error)
}

// Bindings is what an adopted attempt runs under, as this signer committed it:
// the account it belongs to, the vault version that authorised that account,
// and the sealed share of its epoch. All three are reads — nothing here
// mutates any of them.
//
// Two manifests rather than one, because the model splits them: a vault says
// who may sign and in what combination, an account says which key in which
// address format. An attempt needs the roster and the access rule from the
// first and the suite, epoch and address format from the second.
type Bindings interface {
	VersionReader
	SeatReader
	CurrentVersionReader

	Account(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	Material(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Material, bool, error)
}

// SeatReader is what decides whether this signer may take part in a key
// generation, a self-test or a change run of a vault at all, beyond the
// version the session runs under: whether it still holds a seat in the
// vault, and the participants it knows a version of the vault removed. A
// signature reads neither.
type SeatReader interface {
	Membership(ctx context.Context, vaultID ids.VaultID) (vault.Membership, bool, error)
	RemovedParticipants(ctx context.Context, vaultID ids.VaultID) ([]vault.RemovedParticipant, error)
}

// CurrentVersionReader reads the vault's current final version, the only
// one a key is generated under.
type CurrentVersionReader interface {
	CurrentFinal(ctx context.Context, vaultID ids.VaultID) (vault.Version, bool, error)
}

// VersionReader resolves a vault version by its hash: the first version from
// the vault row, a later one from the versions the node stored. The hash is
// the one thing an account manifest names, and the version it resolves to is
// the one the account was created under, whatever version of the vault is
// final now.
type VersionReader interface {
	VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error)
}

// MaterialCustody is the dedicated account-share capability: it seals and
// opens only with the complete typed binding, and cannot name identity
// ciphertext.
type MaterialCustody interface {
	Seal(
		ctx context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf,
	) (secret.Sealed, error)
	Open(
		ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
	) (*secret.Buf, error)
}

// Attestor is the identity capability an attempt's own statements need: who
// this signer is, and one signature per attestation domain. It cannot sign a
// manager decision, a session hello or an audit link.
//
// SignKeyAttestation builds the signed attestation itself: the identity key
// the attestation carries is the one that signs it, and only the custodian
// holds that key.
type Attestor interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignKeyAttestation(ctx context.Context, value artifacts.KeyAttestation) (artifact.Signed, error)
	SignActivationAttestation(
		ctx context.Context, value domainsigner.ActivationAttestationCanonical,
	) ([]byte, error)
}

// ExecutionDependencies is Execution's constructor argument, a struct for the
// same reason Worker's is: six positional interface values is a call nobody
// can read, and a transposed pair of them would compile.
type ExecutionDependencies struct {
	Backend  MPC
	Attempts Attempts
	Bindings Bindings
	Custody  MaterialCustody
	Identity Attestor
	Chains   chain.Set
	Now      func() time.Time
}

// NewExecution builds the attempt-execution port over the cb-mpc backend.
func NewExecution(deps ExecutionDependencies) *Execution {
	return &Execution{
		backend:  deps.Backend,
		attempts: deps.Attempts,
		bindings: deps.Bindings,
		custody:  deps.Custody,
		identity: deps.Identity,
		chains:   deps.Chains,
		now:      deps.Now,
	}
}

// announcedUnder compares the manifest the Hub announced a key generation
// under against the one this signer admitted, rather than trusting it:
// without it a drifted announcement would resolve peers against one manifest
// and stamp every envelope with the hash of another, which peers refuse as
// invalid with no diagnosable cause anywhere.
func announcedUnder(request mpc.DKGRequest, committed commitment) error {
	if request.Manifest == nil || request.Manifest.Hash() != committed.accountManifestHash {
		return werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the announced manifest of account %s is not the one this attempt runs under",
			request.Attempt.AccountID,
		)
	}

	return nil
}

// RunDKG runs one adopted key generation and returns what it produced: this
// signer's own sealed share, and its signed statement about the result.
//
// The roster is every vault participant, in the order every one of them
// derives independently (see rosterOrder): cb-mpc addresses parties by their
// position, so a roster that differed by one place between two nodes would
// produce a protocol failure with no diagnosable cause.
//
// Native computation, sealing and attestation use the attempt's context, not the
// announcement's. Lease expiry after computation still aborts sealing; the share
// is zeroed and the attempt records native_state_lost.
//
// Quiesce runs before this method returns. Release is returned to the caller so
// the registry slot remains reserved during outcome handling. It is nil only
// when registration never succeeded; all later returns carry it, including errors.
func (e *Execution) RunDKG(ctx context.Context, request mpc.DKGRequest) (mpc.DKGResult, func(), error) {
	var none mpc.DKGResult

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading this signer's identity")
	}

	committed, err := e.keyGenerationUnder(ctx, request)
	if err != nil {
		return none, nil, err
	}

	descriptor, err := e.runnable(committed.account.Suite)
	if err != nil {
		return none, nil, err
	}

	roster, err := rosterOrder(committed.vault)
	if err != nil {
		return none, nil, err
	}

	session, err := e.admitSession(ctx, committed, roster)
	if err != nil {
		return none, nil, err
	}

	seat, err := seatOf(committed, self.SignerID)
	if err != nil {
		return none, nil, err
	}

	opened, err := e.attempt(ctx, request.Attempt, committed, session, account.AttemptKindDKG)
	if err != nil {
		return none, nil, err
	}

	// Stop transport immediately; the caller retains the registry reservation.
	defer opened.Quiesce()

	release := opened.Release

	// opened.Context, not ctx, from here down (see the doc above).
	result, err := e.backend.CreateShare(opened.Context, mpc.CreateShareRequest{
		Self:    self.SignerID,
		Roster:  roster,
		Version: committed.vault,
		Suite:   descriptor.Suite,
	}, opened.Transport)
	if err != nil {
		return none, release, werr.Wrapf(err, "running the distributed key generation")
	}

	// The share belongs to this function: it is sealed below and zeroed
	// whichever way this returns. Nothing above ever holds a plaintext.
	defer result.Material.Zero()

	kept, err := e.keep(opened.Context, self, request.Attempt, committed, descriptor, seat, result)
	if err != nil {
		return none, release, err
	}

	return kept, release, nil
}

// keep turns the plaintext share a key generation returned into what the
// attempt commits: the sealed share and this signer's key attestation.
//
// The public part of the share is read from the plaintext before it is
// sealed, so the custody gate is never held while the library computes. The
// share stays the caller's to zero.
func (e *Execution) keep(
	ctx context.Context,
	self domainsigner.Identity,
	adopted *account.Attempt,
	committed commitment,
	descriptor mpc.Descriptor,
	seat string,
	result mpc.CreateShareResult,
) (mpc.DKGResult, error) {
	var none mpc.DKGResult

	ownPublicShare, err := e.backend.OwnPublicShare(ctx, result.Material)
	if err != nil {
		return none, werr.Wrapf(err, "reading the public part of this signer's share")
	}

	material, err := e.seal(ctx, adopted, descriptor, sealing{
		plaintext: result.Material, publicKey: result.PublicKey, ownPublicShare: ownPublicShare,
	})
	if err != nil {
		return none, err
	}

	attestation, err := e.attest(ctx, self, adopted, committed, holding{
		seat: seat, ownPublicShare: ownPublicShare, librarySessionID: result.LibrarySessionID, material: material,
	})
	if err != nil {
		return none, err
	}

	return mpc.DKGResult{Attestation: attestation, Material: material}, nil
}

// keyGenerationUnder reads what one key generation runs under and refuses it
// unless the account is at key epoch 0 (firstKeyEpoch), the Hub announced it
// under the manifest this signer admitted (announcedUnder) and that manifest
// names the vault's current version (currentVersion).
func (e *Execution) keyGenerationUnder(ctx context.Context, request mpc.DKGRequest) (commitment, error) {
	committed, err := e.committed(ctx, request.Attempt)
	if err != nil {
		return commitment{}, err
	}

	err = firstKeyEpoch(committed)
	if err != nil {
		return commitment{}, err
	}

	err = announcedUnder(request, committed)
	if err != nil {
		return commitment{}, err
	}

	err = e.currentVersion(ctx, committed)
	if err != nil {
		return commitment{}, err
	}

	return committed, nil
}

// firstKeyEpoch refuses a key generation for an account above key epoch 0.
// A key is generated only for a new account, and a new account is at key
// epoch 0. Admission already refuses a manifest above it, and this is the
// same rule where the native work starts: an account row above key epoch 0
// is refused before any peer is resolved or anything is computed.
func firstKeyEpoch(committed commitment) error {
	if committed.account.KeyEpoch != 0 {
		return werr.Wrapf(
			mpc.ErrManifestMismatch,
			"account %s is at key epoch %d, and a key is generated only at key epoch 0",
			committed.account.AccountID,
			committed.account.KeyEpoch,
		)
	}

	return nil
}

// currentVersion refuses a key generation under any vault version but this
// signer's current final one, at any depth (vault.AdmitsKeyGeneration).
//
// Admission already refused an account naming such a version, and this is
// the same rule where the native work starts: an account admitted while its
// version was current keeps its key generation slot, and a later attempt for
// it, after a later version became final, would otherwise generate a share
// under holders the vault no longer has. It is MANIFEST_MISMATCH, like every
// other committed vault this signer may not run a ceremony under.
func (e *Execution) currentVersion(ctx context.Context, committed commitment) error {
	current, isCurrent, err := e.bindings.CurrentFinal(ctx, committed.vaultID)
	if err != nil {
		return werr.Wrapf(err, "reading the current version of the vault this key generation runs in")
	}

	if !vault.AdmitsKeyGeneration(current, isCurrent, committed.account.VaultHash) {
		return werr.Wrapf(
			mpc.ErrManifestMismatch,
			"account %s names a vault version that is not this signer's current one",
			committed.account.AccountID,
		)
	}

	return nil
}

// runnable refuses an account whose suite this build does not implement, and
// reports the descriptor it matched.
//
// It is not defensiveness: the suite is hashed into the account manifest
// every attestation this attempt produces names, so a signer that generated a
// share under a suite the account did not declare would produce an artifact
// nobody can verify — and would have written the share to disk before anyone
// found out.
//
// The suite is looked up in the build's LIST rather than compared against a
// single descriptor, because a build may link several; an unmatched suite is
// mpc.ErrSuiteUnsupported, the one classification every caller reads the same
// way. The suite is the only field matched: the descriptor's build
// description is information and decides nothing.
func (e *Execution) runnable(suite protocol.Suite) (mpc.Descriptor, error) {
	for _, descriptor := range e.backend.Descriptors() {
		if descriptor.Suite == suite {
			return descriptor, nil
		}
	}

	return mpc.Descriptor{}, werr.Wrapf(
		mpc.ErrSuiteUnsupported,
		"this account names suite %q, and this build links none of it",
		suite,
	)
}

// sealing is a plaintext share a run produced, with the account's public key
// and the public part of the share, read before sealing.
type sealing struct {
	plaintext      mpc.Material
	publicKey      []byte
	ownPublicShare []byte
}

// seal turns the backend's plaintext share into the row the Worker persists,
// with the run that produced it and the public part of the share read before
// sealing. The sealed bytes are authenticated with every axis they are
// stored under, so a row whose epoch or suite was rewritten does not open at
// all. The plaintext stays the caller's to zero.
func (e *Execution) seal(
	ctx context.Context,
	adopted *account.Attempt,
	descriptor mpc.Descriptor,
	share sealing,
) (*account.Material, error) {
	binding := domainsigner.MaterialBinding{
		AccountID: adopted.AccountID,
		KeyEpoch:  uint64(adopted.KeyEpoch),
		Suite:     descriptor.Suite,
	}

	sealed, err := e.custody.Seal(ctx, binding, share.plaintext)
	if err != nil {
		return nil, werr.Wrapf(err, "sealing this signer's share")
	}

	sealedBytes := sealed.Encode()

	// Pending, never active: a share becomes usable only when the account
	// certificate activates it, and one marked active here would be a share
	// the quarantine sweeps must then refuse to touch. The persisting service
	// stamps the instants the row is written at.
	material, err := account.NewMaterial(account.MaterialParams{
		AccountID:      adopted.AccountID,
		KeyEpoch:       adopted.KeyEpoch,
		AttemptID:      adopted.AttemptID,
		PublicKey:      share.publicKey,
		OwnPublicShare: share.ownPublicShare,
		Suite:          descriptor.Suite,
		SealedBytes:    sealedBytes,
		SealedHash:     artifact.Hash(sealedBytes),
	}, e.now())
	if err != nil {
		return nil, werr.Wrapf(err, "storing this signer's share")
	}

	return material, nil
}

// holding is what this signer holds of the key a generation produced: the
// seat its share is bound to, the public part of that share, the session id
// the library returned for the run and the sealed share itself.
type holding struct {
	seat             string
	ownPublicShare   []byte
	librarySessionID []byte
	material         *account.Material
}

// seatOf is the seat this signer holds in the version the account names.
// The session admission already found this signer among the version's
// participants, so a version that names no seat for it is one this build
// cannot run a ceremony under.
func seatOf(committed commitment, self ids.SignerID) (string, error) {
	seat, seated := committed.vault.SeatOf(self.UUID())
	if !seated {
		return "", werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the vault version account %s names holds no seat for this signer",
			committed.account.AccountID,
		)
	}

	return seat, nil
}

// attest builds and signs this signer's statement of what the key generation
// produced: the key it just derived, the one address that key answers to
// under the account's own address format, the seat this signer's share is
// bound to and the public part of that share.
func (e *Execution) attest(
	ctx context.Context,
	self domainsigner.Identity,
	adopted *account.Attempt,
	committed commitment,
	held holding,
) (artifact.Signed, error) {
	var none artifact.Signed

	address, err := e.deriveAddress(committed.account, held.material)
	if err != nil {
		return none, err
	}

	//nolint:exhaustruct_v5 // the custodian sets the version, the identity key and the signature.
	attestation := artifacts.KeyAttestation{
		AccountID:           adopted.AccountID.UUID(),
		AccountManifestHash: committed.accountManifestHash,
		KeyEpoch:            uint64(adopted.KeyEpoch),
		AttemptID:           adopted.AttemptID.UUID(),
		PublicKey:           held.material.PublicKey,
		Address:             address,
		SignerID:            self.SignerID.UUID(),
		Seat:                held.seat,
		OwnPublicShare:      held.ownPublicShare,
		LibrarySessionID:    held.librarySessionID,
		BaseCertificateHash: "",
		CreatedAtUnixMs:     e.now().UnixMilli(),
	}

	signed, err := e.identity.SignKeyAttestation(ctx, attestation)
	if err != nil {
		return none, werr.Wrapf(err, "signing the key attestation")
	}

	err = verifiedAttestation(signed, self.IdentityPublicKey, committed.account.Suite)
	if err != nil {
		return none, err
	}

	return signed, nil
}

// verifiedAttestation checks the signed key attestation as every verifier of
// the account certificate will: under this signer's identity key and the key
// profile of the account manifest's suite. An attestation that would not
// verify is never stored, so a key generation never commits a statement its
// peers refuse.
func verifiedAttestation(signed artifact.Signed, pub identity.PublicKey, suite protocol.Suite) error {
	profile, ok := keyprofile.For(suite)
	if !ok {
		return keyProfileError(suite)
	}

	decoded, err := artifacts.DecodeKeyAttestation(signed.Canonical)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.BackendFailure, err), "decoding this signer's key attestation")
	}

	decoded.IdentitySignature = signed.IdentitySignature

	err = decoded.Verify(pub, profile)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.BackendFailure, err), "verifying this signer's key attestation")
	}

	return nil
}

// deriveAddress derives the account's address from its locally produced key
// and declared address format. Never accept an announced address as authority.
// An unsupported family is a refusal, not an empty address in an attestation.
func (e *Execution) deriveAddress(
	manifest artifacts.AccountManifest, material *account.Material,
) (string, error) {
	family, err := e.chains.ForFormat(manifest.AddressFormat)
	if err != nil {
		return "", werr.Wrapf(
			errors.Join(mpc.ErrSuiteUnsupported, err),
			"no family of this chain set serves format %q",
			manifest.AddressFormat,
		)
	}

	chainAccount, err := chain.NewAccount(manifest.AddressFormat, material.PublicKey)
	if err != nil {
		return "", werr.Wrapf(err, "building this account at format %s", manifest.AddressFormat)
	}

	address, err := family.DeriveAddress(chainAccount)
	if err != nil {
		return "", werr.Wrapf(err, "deriving the %s address of this account", family.ID())
	}

	return address, nil
}

// materialBinding is the complete typed binding a share is sealed and opened
// under. Both halves build it from the row itself: a field taken from anywhere
// else opens nothing, and says only that decryption failed.
func materialBinding(material *account.Material) domainsigner.MaterialBinding {
	return domainsigner.MaterialBinding{
		AccountID: material.AccountID,
		KeyEpoch:  uint64(material.KeyEpoch),
		Suite:     material.Suite,
	}
}

// signRequest is the backend call both signing paths make: this signer, the
// quorum in the Hub's own order, the accepted vault version the account's key
// belongs to, the suite from the accepted account, the suite the share was
// actually sealed under, and messages this process computed.
//
// The access rule and the seats come from the VAULT MANIFEST rather than from
// the material's own header, and the adapter compares the two before a single
// message is sent: the header is bytes on a disk an attacker may rewrite, and
// the manifest is what every participant signed.
//
// The two suites are a pair for a different reason. The framing carries no
// suite at all, so there is no header claim to compare against; the second
// statement is the suite of the ROW this attempt opened its share from, which
// the AAD authenticates because the share was sealed under it. materialSuite
// comes from that row, and passing it from anywhere else -- the manifest read
// twice, say -- would make the comparison agree with itself and answer
// nothing.
func signRequest(
	self ids.SignerID,
	quorum []ids.SignerID,
	committed commitment,
	materialSuite protocol.Suite,
	requests []chain.SigningRequest,
) mpc.SignDigestsRequest {
	return mpc.SignDigestsRequest{
		Self:          self,
		Quorum:        quorum,
		Version:       committed.vault,
		Suite:         committed.account.Suite,
		MaterialSuite: materialSuite,
		Requests:      requests,
	}
}

// keyProfileError is the refusal shape both signing paths share when the
// account's suite has no key profile in this build. It is unreachable behind
// runnable, and refused rather than skipped so that a suite whose signatures
// nothing could verify cannot pass for a suite that works.
func keyProfileError(suite protocol.Suite) error {
	return werr.Wrapf(mpc.ErrSuiteUnsupported, "suite %q has no key profile in this build", suite)
}
