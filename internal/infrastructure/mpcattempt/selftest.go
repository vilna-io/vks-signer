package mpcattempt

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// RunActivationSelfTest signs the Hub's one-time challenge with ONE minimal
// quorum, which is what proves the freshly generated key can actually sign
// before an account is ever activated for real.
//
// The challenge is used exactly as announced — its nonce is what makes it
// usable once — and the quorum is used in the Hub's own order, because element
// zero of it is the party cb-mpc hands the finished signature to.
// The second return value is opened.Release (RunDKG's own doc has the split
// from opened.Quiesce, which stays under this method's own defer below),
// handed back rather than run under a defer here, for the same reason
// RunDKG's own doc gives: the registry slot must stay reserved until the
// caller commits this attempt's terminal row, not until this native call
// returns. Nil until Open has succeeded, non-nil on every return after.
func (e *Execution) RunActivationSelfTest(
	ctx context.Context, request mpc.ActivationRequest,
) (mpc.ActivationResult, func(), error) {
	var none mpc.ActivationResult

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading this signer's identity")
	}

	// The signer set is admitted before this signer's share is opened: a
	// session this signer refuses never has its share in memory.
	committed, session, err := e.quorumUnder(ctx, request.Attempt, request.Quorum)
	if err != nil {
		return none, nil, err
	}

	descriptor, err := e.runnable(committed.account.Protocol)
	if err != nil {
		return none, nil, err
	}

	material, share, err := e.share(ctx, request.Attempt, account.AttemptKindActivation)
	if err != nil {
		return none, nil, err
	}

	// The share's lifetime is this call's, whichever way it returns.
	defer share.Zero()

	subject := selfTestSubject{
		accountID:    material.AccountID,
		manifestHash: committed.accountManifestHash,
		keyEpoch:     uint64(material.KeyEpoch),
		publicKey:    material.PublicKey,
	}

	err = challengeAnswerable(request.Challenge, committed.account.Protocol.Suite, subject)
	if err != nil {
		return none, nil, err
	}

	opened, err := e.attempt(ctx, request.Attempt, committed, session,
		account.AttemptKindActivation)
	if err != nil {
		return none, nil, err
	}

	// Quiesce runs the instant this method returns (RunDKG's own doc).
	defer opened.Quiesce()

	release := opened.Release

	digest := request.Challenge.Digest()

	// opened.Context, not ctx, from here down: the native call and the
	// attestation that follows it must outlive the announcement's own
	// context (Open's doc).
	signatures, err := e.backend.SignDigests(opened.Context, signRequest(
		self.SignerID, request.Quorum, committed, material.Suite, []chain.SigningRequest{
			{Index: 0, Message: digest[:], Label: "activation self-test"},
		}), share, opened.Transport)
	if err != nil {
		return none, release, werr.Wrapf(err, "running the activation self-test")
	}

	quorumSignature, err := selfTested(descriptor.Suite, signatures, subject.publicKey, digest)
	if err != nil {
		return none, release, err
	}

	attestation, err := e.attestSelfTest(opened.Context, self, request, subject)
	if err != nil {
		return none, release, err
	}

	return mpc.ActivationResult{Attestation: attestation, QuorumSignature: quorumSignature}, release, nil
}

// RunTrySelfTest signs the hub's one-time challenge of a transfer try with
// one minimal quorum of the try's target version, which is what proves the
// try's shares sign together before the try may go further.
//
// Everything it runs under is the try's, read from this signer's own rows
// (tryCommitted): the target version's holders, the try's manifest hash and
// key epoch, and the try's share (tryShare) -- the active share of a holder
// that keeps its seat, or the share a new holder restored in this try.
// Nothing of the account row's own activation is read or written.
//
// Everything that needs no share opened comes before the share is opened:
// the checks against stored rows (trySession), the challenge among them,
// against the key this signer knows without opening; then the peer lookup,
// the roster check and the attempt's registration, which refuses a row that
// has already ended. Only a registered attempt is held to its lease, its
// deadline and an abort, so the share is never in memory outside them. The
// lookup is held to the attempt's own deadline, which the admission caps at
// the try's window: a hub that never answers it ends the run there, with
// nothing opened. The challenge is judged again with the opened share's key
// before the session starts. Release is returned as RunActivationSelfTest
// returns it.
func (e *Execution) RunTrySelfTest(
	ctx context.Context, request mpc.ActivationRequest,
) (mpc.ActivationResult, func(), error) {
	var none mpc.ActivationResult

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading this signer's identity")
	}

	committed, try, err := e.tryCommitted(ctx, request.Attempt)
	if err != nil {
		return none, nil, err
	}

	session, descriptor, err := e.trySession(ctx, committed, try, self.SignerID, request)
	if err != nil {
		return none, nil, err
	}

	// The run's own context is the registry's from here (Open's doc), so
	// this bound reaches no further than the registration.
	registering, cancel := context.WithTimeout(ctx, request.Attempt.ExpiresAt.Sub(e.now()))
	defer cancel()

	opened, err := e.openAttempt(registering, request.Attempt, committed, session, account.AttemptKindActivation, true)
	if err != nil {
		return none, nil, err
	}

	// Quiesce runs the instant this method returns (RunDKG's own doc).
	defer opened.Quiesce()

	release := opened.Release

	held, share, err := e.tryShare(opened.Context, try, committed)
	if err != nil {
		return none, release, err
	}

	// The share's lifetime is this call's, whichever way it returns.
	defer share.Zero()

	// Judged again with the key read from the opened share: a new holder's
	// key is the share's own.
	subject := trySubject(committed, try, held.publicKey)

	err = challengeAnswerable(request.Challenge, committed.account.Protocol.Suite, subject)
	if err != nil {
		return none, release, err
	}

	digest := request.Challenge.Digest()

	// opened.Context, not ctx, from here down (RunActivationSelfTest's doc).
	signatures, err := e.backend.SignDigests(opened.Context, signRequest(
		self.SignerID, request.Quorum, committed, held.suite, []chain.SigningRequest{
			{Index: 0, Message: digest[:], Label: "transfer self-test"},
		}), share, opened.Transport)
	if err != nil {
		return none, release, werr.Wrapf(err, "running the self-test of a transfer try")
	}

	quorumSignature, err := selfTested(descriptor.Suite, signatures, subject.publicKey, digest)
	if err != nil {
		return none, release, err
	}

	attestation, err := e.attestSelfTest(opened.Context, self, request, subject)
	if err != nil {
		return none, release, err
	}

	return mpc.ActivationResult{Attestation: attestation, QuorumSignature: quorumSignature}, release, nil
}

// trySession makes every check of the self-test of a transfer try that needs
// no share opened: the target seats this signer on the try's seat
// (onOwnSeat), the hub's quorum is admitted under the target version
// (admitSession), the try's manifest runs in this build (runnable), and the
// challenge names the try and the key this signer knows the try's share
// holds (knownKey, challengeAnswerable). It reports the admitted session and
// the descriptor.
func (e *Execution) trySession(
	ctx context.Context, committed commitment, try *transfer.Try, self ids.SignerID, request mpc.ActivationRequest,
) (admittedSession, mpc.Descriptor, error) {
	err := onOwnSeat(committed, try, self)
	if err != nil {
		return admittedSession{}, mpc.Descriptor{}, err
	}

	session, err := e.admitSession(ctx, committed, request.Quorum)
	if err != nil {
		return admittedSession{}, mpc.Descriptor{}, err
	}

	descriptor, err := e.runnable(committed.account.Protocol)
	if err != nil {
		return admittedSession{}, mpc.Descriptor{}, err
	}

	known, err := e.knownKey(ctx, try)
	if err != nil {
		return admittedSession{}, mpc.Descriptor{}, err
	}

	err = challengeAnswerable(request.Challenge, committed.account.Protocol.Suite, trySubject(committed, try, known))
	if err != nil {
		return admittedSession{}, mpc.Descriptor{}, err
	}

	return session, descriptor, nil
}

// trySubject is the subject of the self-test of try: its account, manifest
// hash and key epoch, with publicKey.
func trySubject(committed commitment, try *transfer.Try, publicKey []byte) selfTestSubject {
	return selfTestSubject{
		accountID:    try.AccountID,
		manifestHash: committed.accountManifestHash,
		keyEpoch:     try.KeyEpoch,
		publicKey:    publicKey,
	}
}

// onOwnSeat refuses a transfer try whose target version does not seat this
// signer on the seat the try names for it: the try's share belongs to that
// seat, and the session names this signer's party by the seat the target
// gives it.
func onOwnSeat(committed commitment, try *transfer.Try, self ids.SignerID) error {
	seat, seated := committed.vault.SeatOf(self.UUID())
	if !seated || seat != try.OwnSeat {
		return werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the target version of the transfer try of account %s does not seat this signer on the try's seat",
			try.AccountID,
		)
	}

	return nil
}

// selfTestSubject is what a self-test is about and what its attestation
// names: the account, the account manifest hash, the key epoch and the
// account key the share signs for. The account's own self-test reads it from
// the account row and its material, the self-test of a transfer try from the
// try and its share.
type selfTestSubject struct {
	accountID    ids.AccountID
	manifestHash string
	keyEpoch     uint64
	publicKey    []byte
}

// challengeAnswerable refuses a challenge that is not about the key, the
// account, the manifest or the epoch of the subject, validated under the key
// profile of suite, the suite the account manifest declares.
//
// Every field the challenge carries is compared, not just the key: the Hub is
// untrusted, and an attestation this signer produces names the challenge only
// by hash — so a challenge naming another account's manifest would be signed
// into an artifact that binds this signer to a self-test it never ran.
func challengeAnswerable(
	challenge *artifacts.ActivationChallenge, suite protocol.Suite, subject selfTestSubject,
) error {
	if challenge == nil {
		return werr.Wrapf(
			errorz.CeremonyAttestationInvalid,
			"this activation attempt carries no challenge to answer",
		)
	}

	profile, ok := keyprofile.For(suite)
	if !ok {
		return keyProfileError(suite)
	}

	err := challenge.Validate(profile)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.CeremonyAttestationInvalid, err), "checking the activation challenge")
	}

	if challenge.KeyEpoch != subject.keyEpoch ||
		challenge.AccountManifestHash != subject.manifestHash ||
		challenge.AccountID != subject.accountID.UUID() {
		return werr.Wrapf(
			errorz.CeremonyAttestationInvalid,
			"this activation challenge does not name account %s at epoch %d",
			subject.accountID,
			subject.keyEpoch,
		)
	}

	if !bytes.Equal(challenge.PublicKey, subject.publicKey) {
		// The Hub is asking this signer to prove a key it does not hold.
		// Neither key is printed: both are public, and what an operator acts on
		// is the account.
		return werr.Wrapf(
			errorz.CeremonyPublicKeyMismatch,
			"this activation challenge names a public key that is not the one account %s generated here",
			subject.accountID,
		)
	}

	return nil
}

// selfTested reads what the backend handed this party, and it is the whole of
// the self-test's own verification.
//
// cb-mpc hands the finished signature to exactly one party — quorum element
// zero — and returns nothing to everyone else, so an empty answer is a success
// for a non-receiver rather than a silent failure. The receiver checks the
// signature against the account's own public key before reporting it: the
// point of a self-test is proving the key can sign, and a signature nobody
// verified proves only that the protocol ran.
//
// The check goes through the SUITE's key profile rather than through
// secp256k1 directly, because which curve and which signature encoding are
// correct is the suite's answer and not this package's.
func selfTested(
	suite protocol.Suite, signatures []chain.Signature, publicKey []byte, digest [32]byte,
) ([]byte, error) {
	if len(signatures) == 0 {
		return nil, nil
	}

	if len(signatures) != 1 {
		return nil, werr.Wrapf(
			errorz.BackendFailure,
			"the activation self-test produced %d signatures over one message",
			len(signatures),
		)
	}

	profile, ok := keyprofile.For(suite)
	if !ok {
		return nil, keyProfileError(suite)
	}

	err := profile.Verify(publicKey, digest[:], signatures[0].Value)
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.CeremonyAttestationInvalid, err),
			"the activation self-test signature does not verify under this account's own public key",
		)
	}

	return signatures[0].Value, nil
}

// attestSelfTest builds and signs this signer's proof that it took part in
// the self-test of the subject's manifest and key epoch.
func (e *Execution) attestSelfTest(
	ctx context.Context,
	self domainsigner.Identity,
	request mpc.ActivationRequest,
	subject selfTestSubject,
) (artifact.Signed, error) {
	var none artifact.Signed

	//nolint:exhaustruct_v5 // the signature is set below, over everything else.
	attestation := artifacts.ActivationAttestation{
		Version:             artifacts.ActivationAttestationVersion,
		SignerID:            self.SignerID.UUID(),
		AccountID:           request.Attempt.AccountID.UUID(),
		AccountManifestHash: subject.manifestHash,
		KeyEpoch:            subject.keyEpoch,
		AttemptID:           request.Attempt.AttemptID.UUID(),
		ChallengeHash:       request.Challenge.Hash(),
		QuorumSignerIDs:     sortedQuorum(request.Quorum),
		CreatedAtUnixMs:     e.now().UnixMilli(),
	}

	canonicalBytes := attestation.Canonical()

	signature, err := e.identity.SignActivationAttestation(
		ctx, domainsigner.ActivationAttestationCanonical(canonicalBytes))
	if err != nil {
		return none, werr.Wrapf(err, "signing the activation attestation")
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}, nil
}

// sortedQuorum is the quorum as the attestation records it: sorted, because
// the artifact is a statement about WHICH signers took part rather than about
// the order they were addressed in. The order the backend is given is the
// Hub's own and is not touched.
func sortedQuorum(quorum []ids.SignerID) []uuid.UUID {
	sorted := make([]uuid.UUID, len(quorum))
	for index, id := range quorum {
		sorted[index] = id.UUID()
	}

	slices.SortFunc(sorted, func(left, right uuid.UUID) int {
		return bytes.Compare(left[:], right[:])
	})

	return sorted
}
