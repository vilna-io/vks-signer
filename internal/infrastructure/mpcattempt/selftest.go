package mpcattempt

import (
	"bytes"
	"context"
	"errors"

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
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// RunActivationSelfTest signs the Hub's one-time challenge with ONE minimal
// quorum, which is what proves a key's shares can actually sign: the shares
// of a key generation before an account is ever activated for real, and the
// new shares of a change of access before they are accepted.
//
// The two differ only in what they run under and which share they open. A
// self-test at key epoch zero runs under the account's own row, its manifest
// and the version it names, and opens the share at the attempt's key epoch
// in any state a self-test may use. A self-test above it runs under
// request.Under, the manifest of the change run and the version it names,
// which must still be the node's current final version of its vault (else
// mpc.ErrVersionLeft), and opens only the share of the account at the
// attempt's key epoch in state pending or accepted, of the manifest's suite:
// never the active share of another key epoch. Neither changes any share's
// state.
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

	committed, session, descriptor, err := e.prepareSelfTest(ctx, request)
	if err != nil {
		return none, nil, err
	}

	material, share, err := e.selfTestShare(ctx, request, committed)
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

	err = challengeAnswerable(request.Challenge, committed.account.Suite, subject)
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

// prepareSelfTest reads what a self-test runs in (selfTestUnder), admits its
// signer set and checks the suite is one this build runs, all before this
// signer's share is opened: a session this signer refuses never has its
// share in memory.
//
//nolint:revive // the commitment, the admitted session, the suite and the failure, as the run uses them.
func (e *Execution) prepareSelfTest(
	ctx context.Context, request mpc.ActivationRequest,
) (commitment, admittedSession, mpc.Descriptor, error) {
	var none mpc.Descriptor

	committed, err := e.selfTestUnder(ctx, request)
	if err != nil {
		return commitment{}, admittedSession{}, none, err
	}

	session, err := e.admitSession(ctx, committed, request.Quorum)
	if err != nil {
		return commitment{}, admittedSession{}, none, err
	}

	descriptor, err := e.runnable(committed.account.Suite)
	if err != nil {
		return commitment{}, admittedSession{}, none, err
	}

	return committed, session, descriptor, nil
}

// selfTestUnder reads the commitment a self-test runs in: the account's own
// row at key epoch zero, and above it the change run's manifest and version
// the request carries, checked against the attempt and against the node's
// current final version of the vault. Every mismatch is
// mpc.ErrManifestMismatch.
func (e *Execution) selfTestUnder(ctx context.Context, request mpc.ActivationRequest) (commitment, error) {
	var none commitment

	adopted := request.Attempt
	if adopted.KeyEpoch == 0 {
		if request.Under != nil {
			return none, werr.Wrapf(mpc.ErrManifestMismatch,
				"the self-test %s of a key generation names a change run's manifest", adopted.AttemptID)
		}

		return e.committed(ctx, adopted)
	}

	under := request.Under
	if under == nil || under.Manifest == nil {
		return none, werr.Wrapf(mpc.ErrManifestMismatch,
			"the self-test %s above key epoch zero names no change run's manifest", adopted.AttemptID)
	}

	manifest := under.Manifest
	if ids.AccountID(manifest.AccountID) != adopted.AccountID || manifest.KeyEpoch != uint64(adopted.KeyEpoch) ||
		manifest.VaultHash != under.Version.Hash() {
		return none, werr.Wrapf(mpc.ErrManifestMismatch,
			"the self-test %s runs under a manifest of another account, key epoch or version", adopted.AttemptID)
	}

	vaultID := ids.VaultID(under.Version.VaultID)

	current, isCurrent, err := e.bindings.CurrentFinal(ctx, vaultID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the current version of the vault this self-test runs in")
	}

	if !vault.AdmitsKeyGeneration(current, isCurrent, under.Version.Hash()) {
		return none, werr.Wrapf(mpc.ErrVersionLeft,
			"the version the self-test of account %s runs under is not this signer's current one", adopted.AccountID)
	}

	return commitment{
		vaultID: vaultID, vault: under.Version, account: *manifest, accountManifestHash: manifest.Hash(),
	}, nil
}

// selfTestShare opens the share a self-test signs with: at key epoch zero the
// share the attempt's kind may use (share), and above it the share of the
// account at the attempt's key epoch, which must be pending or accepted, the
// one the change run under test produced, and of the manifest's suite. A
// share of another run at that key epoch is mpc.ErrMaterialUnusable, and
// nothing is opened. The plaintext belongs to the caller, which zeroes it.
func (e *Execution) selfTestShare(
	ctx context.Context, request mpc.ActivationRequest, committed commitment,
) (*account.Material, *secret.Buf, error) {
	adopted := request.Attempt
	if adopted.KeyEpoch == 0 {
		return e.share(ctx, adopted, account.AttemptKindActivation)
	}

	material, held, err := e.bindings.Material(ctx, adopted.AccountID, adopted.KeyEpoch)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading this signer's new share")
	}

	if !held || (material.State != account.MaterialStatePending && material.State != account.MaterialStateAccepted) {
		return nil, nil, werr.Wrapf(mpc.ErrMaterialUnusable,
			"this signer holds no pending or accepted share of account %s at key epoch %d",
			adopted.AccountID, adopted.KeyEpoch)
	}

	if material.AttemptID != request.Under.Run {
		return nil, nil, werr.Wrapf(mpc.ErrMaterialUnusable,
			"the share of account %s at key epoch %d is not the one of the change run under test",
			adopted.AccountID, adopted.KeyEpoch)
	}

	if material.Suite != committed.account.Suite {
		return nil, nil, werr.Wrapf(mpc.ErrManifestMismatch,
			"the share of account %s at key epoch %d is of suite %s, the change runs %s",
			adopted.AccountID, adopted.KeyEpoch, material.Suite, committed.account.Suite)
	}

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the sealed share of account %s", adopted.AccountID)
	}

	plaintext, err := e.custody.Open(ctx, materialBinding(material), sealed)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "opening the new share of account %s", adopted.AccountID)
	}

	return material, plaintext, nil
}

// selfTestSubject is what a self-test is about and what its attestation
// names: the account, the account manifest hash, the key epoch and the
// account key the share signs for, read from the account row and its
// material.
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
			mpc.ErrPublicKeyMismatch,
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
		QuorumSignerIDs:     quorumOf(request.Quorum),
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

// quorumOf is the quorum as the attestation records it: the hub's list, in
// the hub's order. The order is strictly ascending by signer id bytes, which
// the node required of the request before it adopted the attempt; nothing
// here sorts it into that order.
func quorumOf(quorum []ids.SignerID) []uuid.UUID {
	members := make([]uuid.UUID, len(quorum))
	for index, id := range quorum {
		members[index] = id.UUID()
	}

	return members
}
