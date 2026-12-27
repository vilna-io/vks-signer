package mpcattempt

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Resolution requests exactly the signer identities in the accepted vault
// manifest and verifies every returned key against its pinned fingerprint.
// No native attempt may send a frame before this check succeeds.

// commitment is the pair of manifests one adopted attempt runs under, as this
// signer committed them, plus the account manifest hash every artifact of the
// attempt is bound to.
//
// It is one value rather than two reads at each call site because the two
// manifests only mean anything together: the vault says who may sign, the
// account says which key, and a caller holding one of them is a caller that
// can derive an address for a party set nobody authorised.
type commitment struct {
	vaultID             ids.VaultID
	vault               artifacts.VaultManifest
	account             artifacts.AccountManifest
	accountManifestHash string
}

// admittedSession is a signer set this signer agreed to run a session with:
// the participants of the account's vault version it names, none of them
// removed from the vault, in a vault where this signer still holds a seat.
// Only admitSession builds one with admitted set, and attempt refuses any
// other, so no peer is resolved and no attempt registered for a set that did
// not pass both checks.
type admittedSession struct {
	admitted bool
	expected []artifacts.Participant
}

// admitSession checks the signer set of one session against the account's
// vault version (expectedParticipants) and against the vault itself (seated),
// and is the first thing every run does with its signer set once the
// commitment is read: before this signer's share is opened, before any peer
// is resolved and before any frame is sent.
func (e *Execution) admitSession(
	ctx context.Context, committed commitment, participants []ids.SignerID,
) (admittedSession, error) {
	var none admittedSession

	expected, err := expectedParticipants(committed.vault, participants)
	if err != nil {
		return none, err
	}

	err = e.seated(ctx, committed.vaultID, participants)
	if err != nil {
		return none, err
	}

	return admittedSession{admitted: true, expected: expected}, nil
}

// quorumUnder reads what a signing or activation attempt runs under and
// admits the Hub's quorum for it, before anything else of the run.
func (e *Execution) quorumUnder(
	ctx context.Context, adopted *account.Attempt, quorum []ids.SignerID,
) (commitment, admittedSession, error) {
	committed, err := e.committed(ctx, adopted)
	if err != nil {
		return commitment{}, admittedSession{}, err
	}

	session, err := e.admitSession(ctx, committed, quorum)
	if err != nil {
		return commitment{}, admittedSession{}, err
	}

	return committed, session, nil
}

// attempt resolves an admitted session's participants, verifies them, and
// registers the live native attempt they will run in.
//
// The order is the safety property: nothing is registered — and so no envelope
// can be sealed to anyone — until the roster has passed VerifyRoster. A
// refusal there is attempt-terminal and carries PUBLIC_KEY_MISMATCH, which the
// Worker turns into the frame the Hub acts on.
//
// The OpenedAttempt it returns carries the RUN's own context, not the one
// this method was called with: the caller's native call and the writes that
// follow it must use that one, so a session that ends while the native job is
// still going does not reach it (Open's own doc explains why).
func (e *Execution) attempt(
	ctx context.Context,
	adopted *account.Attempt,
	committed commitment,
	session admittedSession,
	kind account.AttemptKind,
) (OpenedAttempt, error) {
	return e.openAttempt(ctx, adopted, committed, session, kind, false)
}

// openAttempt is attempt with the binding's OfTry: true for the self-test of
// a transfer try, whose lifecycle rows are the try's.
func (e *Execution) openAttempt(
	ctx context.Context,
	adopted *account.Attempt,
	committed commitment,
	session admittedSession,
	kind account.AttemptKind,
	ofTry bool,
) (OpenedAttempt, error) {
	var none OpenedAttempt

	if !session.admitted {
		// Unreachable from the three runs, each of which admits its signer
		// set first; refused rather than resolved, so a caller that skipped
		// the checks can never reach the directory.
		return none, werr.Wrapf(
			errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch),
			"this attempt's signer set was never admitted",
		)
	}

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's identity")
	}

	roster, err := e.resolve(ctx, session.expected, self.SignerID)
	if err != nil {
		return none, err
	}

	opened, err := e.attempts.Open(ctx, mpc.AttemptBinding{
		AttemptID:           adopted.AttemptID,
		AccountID:           adopted.AccountID,
		AccountManifestHash: committed.accountManifestHash,
		KeyEpoch:            uint64(adopted.KeyEpoch),
		Suite:               committed.account.Protocol.Suite,
		Kind:                kind,
		ExpiresAtUnixMs:     adopted.ExpiresAt.UnixMilli(),
		OfTry:               ofTry,
	}, roster, self.SignerID)
	if err != nil {
		return none, werr.Wrapf(err, "registering the live native attempt")
	}

	return opened, nil
}

// seated refuses a session of a vault this signer no longer holds a seat in,
// and one that names a participant this signer knows a version of the vault
// removed, before its share is opened, any peer resolved or any frame sent.
//
// Both are refused exactly as a signer the account's vault version never
// named is (expectedParticipants): PUBLIC_KEY_MISMATCH, with nothing in the
// answer saying which participant it was or why. A removed participant still
// holds a working share of every account created before its removal, and so
// does this signer when it is the one removed; these refusals, on every node
// that remains, are what keep such a holder out of the session.
//
// A conflict between two versions the vault recorded refuses nothing here by
// itself: what it changes for a session is the participants it removed.
//
// Both reads follow the read of the account's version and see storage at
// least as new as it, so a removal recorded before this point refuses the
// session; one recorded after it refuses the next.
func (e *Execution) seated(ctx context.Context, vaultID ids.VaultID, participants []ids.SignerID) error {
	untrusted := errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch)

	membership, held, err := e.bindings.Membership(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "reading this signer's seat in vault %s", vaultID)
	}

	if !held || membership != vault.MembershipMember {
		return werr.Wrapf(untrusted, "this signer holds no seat in vault %s", vaultID)
	}

	removed, err := e.bindings.RemovedParticipants(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "reading the participants removed from vault %s", vaultID)
	}

	if signer, named := vault.FirstRemoved(participants, removed); named {
		return werr.Wrapf(untrusted, "signer %s was removed from vault %s", signer, vaultID)
	}

	return nil
}

// resolve asks the live session's directory for exactly the peers this attempt
// expects, then refuses anything the accepted vault manifest does not confirm.
func (e *Execution) resolve(
	ctx context.Context, expected []artifacts.Participant, self ids.SignerID,
) (pairing.Roster, error) {
	peers := make([]ids.SignerID, 0, len(expected))

	for _, participant := range expected {
		id := ids.SignerID(participant.SignerID)
		if id != self {
			peers = append(peers, id)
		}
	}

	if len(peers) == 0 {
		return pairing.Roster{}, nil
	}

	directory, err := e.attempts.Directory()
	if err != nil {
		return nil, werr.Wrapf(err, "reaching the Hub directory this attempt resolves through")
	}

	answered, err := directory.ResolveSigners(ctx, peers)
	if err != nil {
		return nil, werr.Wrapf(err, "resolving this attempt's participants")
	}

	roster, err := pairing.VerifyRoster(expected, self, answered)
	if err != nil {
		return nil, werr.Wrapf(err, "verifying this attempt's participants")
	}

	return roster, nil
}

// expectedParticipants narrows the accepted vault manifest to one attempt's
// signers. Unknown quorum members have no pinned fingerprint and must be
// refused with PUBLIC_KEY_MISMATCH before resolving their keys.
func expectedParticipants(
	manifest artifacts.VaultManifest, participants []ids.SignerID,
) ([]artifacts.Participant, error) {
	byID := make(map[ids.SignerID]artifacts.Participant, len(manifest.Participants))
	for _, participant := range manifest.Participants {
		byID[ids.SignerID(participant.SignerID)] = participant
	}

	expected := make([]artifacts.Participant, 0, len(participants))
	seen := make(map[ids.SignerID]struct{}, len(participants))

	for _, id := range participants {
		participant, member := byID[id]
		if !member {
			return nil, werr.Wrapf(
				errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch),
				"signer %s is not a participant of this attempt's vault",
				id,
			)
		}

		if _, duplicate := seen[id]; duplicate {
			return nil, werr.Wrapf(
				errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch),
				"signer %s is named twice in this attempt's signer set",
				id,
			)
		}

		seen[id] = struct{}{}
		expected = append(expected, participant)
	}

	return expected, nil
}

// rosterOrder is the party order every participant of a key generation derives
// independently: sorted by the seat each signer holds in the vault version.
//
// cb-mpc addresses parties by their position, so the order is part of the
// protocol rather than a presentation choice. Deriving it from the version
// rather than reading the manifest's own slice order is what makes it
// derivable: two nodes decoding the same bytes agree, and a node that ever
// built its list from somewhere else still agrees with them.
//
// Seats rather than signer ids, because a seat is what a share is bound to and
// it keeps its name when its holder changes. In a layout-1 vault the seat is
// "urn:vks:signer:" followed by the signer id, and the canonical text of a
// UUID sorts as its bytes do, so the order is the signer-id order key
// generation has always used.
//
// Only key generation is ordered here. A signing or activation quorum keeps
// the order the Hub named it in, which every member of it was given.
//
// The version is validated before a seat is read from it; a version that
// fails is MANIFEST_MISMATCH, like every other way the committed vault can
// fail to be one this signer may run a ceremony under.
func rosterOrder(version artifacts.VaultManifest) ([]ids.SignerID, error) {
	err := version.Validate()
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(mpc.ErrManifestMismatch, err),
			"the vault version of this key generation is invalid",
		)
	}

	type seated struct {
		signer ids.SignerID
		seat   string
	}

	parties := make([]seated, len(version.Participants))

	for index, participant := range version.Participants {
		seat, ok := version.SeatOf(participant.SignerID)
		if !ok {
			// Unreachable for a version that passed Validate, which seats
			// every participant; refused rather than given an empty name.
			return nil, werr.Wrapf(
				mpc.ErrManifestMismatch, "participant %s holds no seat in this vault version", participant.SignerID)
		}

		parties[index] = seated{signer: ids.SignerID(participant.SignerID), seat: seat}
	}

	slices.SortFunc(parties, func(left, right seated) int {
		return strings.Compare(left.seat, right.seat)
	})

	roster := make([]ids.SignerID, len(parties))
	for index, party := range parties {
		roster[index] = party.signer
	}

	return roster, nil
}

// committed reads the two immutable manifests one adopted attempt runs under
// and proves they are the ones this signer admitted.
//
// Every hash is recomputed from the stored bytes rather than read from the
// column beside them: those columns were written when the manifests arrived,
// and a row whose bytes no longer hash to them is storage that has drifted
// from what this signer agreed to — which is exactly the input every roster,
// access rule, suite and address below is derived from.
//
// The chain is walked end to end, deliberately. The attempt names an account,
// the account row names a vault, and the account manifest names a VAULT HASH:
// checking only the first link would let an attempt run under the roster of
// a vault its own manifest never pointed at.
//
// All the refusals are MANIFEST_MISMATCH rather than STORAGE_FAILURE, and the
// code is the whole difference between "run it again" and "never run it". The
// Postgres adapter attaches STORAGE_FAILURE to EVERY repository error, a reset
// connection included, so that code cannot mean anything permanent — while a
// manifest that is absent, disagreeing with its own hash or pointing at
// another vault is permanent by construction, and no retry repairs it.
func (e *Execution) committed(ctx context.Context, adopted *account.Attempt) (commitment, error) {
	var none commitment

	stored, held, err := e.bindings.Account(ctx, adopted.AccountID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the account this attempt runs under")
	}

	if !held {
		return none, werr.Wrapf(mpc.ErrManifestMismatch, "this signer holds no account %s", adopted.AccountID)
	}

	manifestHash := account.ManifestHash(stored.Manifest)
	if manifestHash != stored.AccountManifestHash {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the stored manifest of account %s no longer hashes to the value stored beside it",
			adopted.AccountID,
		)
	}

	if stored.Manifest.KeyEpoch != uint64(adopted.KeyEpoch) {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"account %s is committed at key epoch %d and this attempt runs epoch %d",
			adopted.AccountID,
			stored.Manifest.KeyEpoch,
			adopted.KeyEpoch,
		)
	}

	authorising, err := e.acceptedVault(ctx, stored)
	if err != nil {
		return none, err
	}

	return commitment{
		vaultID:             stored.VaultID,
		vault:               authorising,
		account:             stored.Manifest,
		accountManifestHash: account.PrefixedHash(manifestHash),
	}, nil
}

// acceptedVault reads the vault version that authorised one account and
// refuses every way it can fail to be that version.
//
// The account manifest names its vault version by hash, and that version is
// the one of the account's current state: the version its key was generated
// under, or the one a switch to a later certificate of the account moved it
// to, which rewrites the manifest with the account's key epoch. A later
// version of the vault becoming final does not by itself take the account's
// version away, so an account keeps signing under the holders of its own
// state until the account itself moves.
//
// The chain check is the "my vault" half of the same question the hashes ask:
// only a version on this signer's chain authorises a ceremony — the first
// version of a vault its managers accepted or it joined, or a later version
// it stored as final. A version still pending, offered, expired, withdrawn or
// merely part of a lineage, and the first version of a vault this signer
// rejected, let expire or has not decided on, authorise nothing, and an
// attempt under one would be this node signing for a roster it never agreed
// to. Such a version is answered exactly as a hash this signer never stored
// is, so the refusal tells the Hub nothing about what the node holds.
func (e *Execution) acceptedVault(
	ctx context.Context, stored *account.Account,
) (artifacts.VaultManifest, error) {
	var none artifacts.VaultManifest

	version, held, err := e.bindings.VersionByHash(ctx, stored.Manifest.VaultHash)
	if err != nil {
		return none, werr.Wrapf(err, "reading the vault version this account belongs to")
	}

	if version.VaultHash != stored.Manifest.VaultHash || version.VaultID != stored.VaultID ||
		!held || !version.OnChain() {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"account %s names no vault version on this signer's chain",
			stored.AccountID,
		)
	}

	if version.Manifest.Hash() != version.VaultHash {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the stored manifest of vault %s no longer hashes to the value stored beside it",
			stored.VaultID,
		)
	}

	return version.Manifest, nil
}

// share opens this signer's sealed material for one epoch, after checking the
// row is one an attempt OF THIS KIND may use at all.
//
// The plaintext belongs to the caller, which zeroes it. A quarantined share is
// refused outright: uncertain or partial key material is never used again,
// and a signature produced from one would be a
// signature nobody can account for.
//
// The requirement is per kind rather than one state, and the asymmetry is the
// point. A transaction signature requires active material -- the state the
// account certificate writes -- because a decision binds the active account
// manifest and epoch, and a signature under a share
// whose convergence no certificate verified is one nobody can account for
// either. The activation self-test requires the opposite: it is the very run
// that proves a pending share can sign, so refusing one there would make an
// account impossible to activate at all.
func (e *Execution) share(
	ctx context.Context, adopted *account.Attempt, kind account.AttemptKind,
) (*account.Material, *secret.Buf, error) {
	material, held, err := e.bindings.Material(ctx, adopted.AccountID, adopted.KeyEpoch)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading this signer's share")
	}

	if !held {
		return nil, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"this signer holds no key material for account %s epoch %d",
			adopted.AccountID,
			adopted.KeyEpoch,
		)
	}

	if !material.State.UsableFor(kind) {
		return nil, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"the key material of account %s epoch %d is %s and may not be used by a %s attempt",
			adopted.AccountID,
			adopted.KeyEpoch,
			material.State,
			kind,
		)
	}

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the sealed share of account %s", adopted.AccountID)
	}

	plaintext, err := e.custody.Open(ctx, materialBinding(material), sealed)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "opening the key material of account %s", adopted.AccountID)
	}

	return material, plaintext, nil
}

// tryCommitted reads what the self-test of a transfer try runs under, from
// this signer's own rows alone: the try the adopted self-test belongs to, the
// manifest the try was admitted with, and the version the try moves the
// account to. The commitment it returns pairs that target version with that
// manifest, so the session runs under the try's holders, manifest hash and
// key epoch and never under the account row's.
//
// Every hash is recomputed from the stored bytes, for committed's reason. The
// manifest must hash to the try's manifest hash and name the try's account,
// key epoch and target version, and the target must still be this signer's
// current final version (targetVersion). Every refusal is MANIFEST_MISMATCH,
// for committed's reason too.
func (e *Execution) tryCommitted(
	ctx context.Context, adopted *account.Attempt,
) (commitment, *transfer.Try, error) {
	var none commitment

	try, held, err := e.tries.TryOf(ctx, adopted.AttemptID)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading the transfer try this self-test belongs to")
	}

	if !held || try.AccountID != adopted.AccountID || adopted.KeyEpoch < 0 ||
		try.KeyEpoch != uint64(adopted.KeyEpoch) {
		return none, nil, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"this signer holds no transfer try of account %s at key epoch %d for this self-test",
			adopted.AccountID,
			adopted.KeyEpoch,
		)
	}

	manifest, err := tryManifest(try)
	if err != nil {
		return none, nil, err
	}

	target, err := e.targetVersion(ctx, try)
	if err != nil {
		return none, nil, err
	}

	return commitment{
		vaultID:             try.VaultID,
		vault:               target,
		account:             manifest,
		accountManifestHash: try.ManifestHash,
	}, try, nil
}

// tryManifest decodes the manifest a transfer try was admitted with and
// refuses it unless it still hashes to the try's manifest hash and names
// the try's account, key epoch and target version.
func tryManifest(try *transfer.Try) (artifacts.AccountManifest, error) {
	var none artifacts.AccountManifest

	manifest, err := artifacts.DecodeAccountManifest(try.Manifest)
	if err != nil {
		return none, werr.Wrapf(
			errors.Join(mpc.ErrManifestMismatch, err),
			"the stored manifest of the transfer try of account %s does not decode",
			try.AccountID,
		)
	}

	if manifest.Hash() != try.ManifestHash {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the stored manifest of the transfer try of account %s no longer hashes to the value stored beside it",
			try.AccountID,
		)
	}

	if manifest.VaultHash != try.TargetHash || manifest.KeyEpoch != try.KeyEpoch ||
		manifest.AccountID != try.AccountID.UUID() {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the stored manifest of the transfer try of account %s does not name the try",
			try.AccountID,
		)
	}

	return *manifest, nil
}

// targetVersion reads the version a transfer try moves its account to and
// refuses it unless it is a version of the try's vault on this signer's
// chain, its stored manifest still hashes to it, and it is the vault's
// current final version. A try whose target a later version superseded runs
// no self-test: its share would sign for holders the vault no longer has.
func (e *Execution) targetVersion(ctx context.Context, try *transfer.Try) (artifacts.VaultManifest, error) {
	var none artifacts.VaultManifest

	version, held, err := e.bindings.VersionByHash(ctx, try.TargetHash)
	if err != nil {
		return none, werr.Wrapf(err, "reading the target version of a transfer try")
	}

	if !held || version.VaultHash != try.TargetHash || version.VaultID != try.VaultID || !version.OnChain() {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the transfer try of account %s names no vault version on this signer's chain",
			try.AccountID,
		)
	}

	if version.Manifest.Hash() != version.VaultHash {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the stored manifest of vault %s no longer hashes to the value stored beside it",
			try.VaultID,
		)
	}

	current, isCurrent, err := e.bindings.CurrentFinal(ctx, try.VaultID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the current version of the vault a transfer try runs in")
	}

	if !isCurrent || current.VaultHash != try.TargetHash {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"the transfer try of account %s names a vault version that is not this signer's current one",
			try.AccountID,
		)
	}

	return version.Manifest, nil
}
