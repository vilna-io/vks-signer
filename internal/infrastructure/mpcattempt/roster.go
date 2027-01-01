package mpcattempt

import (
	"context"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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
// the participants of the vault version the session runs under that it
// names, and, for every session but a signature, none of them removed from
// the vault, in a vault where this signer still holds a seat. Only
// admitSession and admitSigners build one with admitted set, and attempt
// refuses any other, so no peer is resolved and no attempt registered for a
// set that did not pass its checks.
type admittedSession struct {
	admitted bool
	expected []artifacts.Participant
}

// admitSession checks the signer set of one session against the vault
// version it runs under (expectedParticipants) and against the vault itself
// (seated). It is the first thing a key generation, the self-test of an
// account or of a change run, and a change run do with their signer set
// once the commitment is read: before this signer's share is opened, before
// any peer is resolved and before any frame is sent. A signature admits its
// signer set by admitSigners instead.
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

// admitSigners checks the signer set of a signature against the vault
// version the account stands on, the version of its active certificate, and
// nothing else (expectedParticipants).
//
// That version is the whole rule of a signature: this signer signs for the
// account while that version seats it, with the signers that version names,
// whether or not a later version of the vault removed this signer or one of
// them. An account is moved to the vault's current version only by a change
// of access, which gives its new holders new shares and erases the old ones
// at every holder that moves; until it is moved its key exists only as the
// shares of the version it stands on, so those holders, removed ones
// included, are the only ones that can sign for it, and an account that
// cannot be moved, because too few of its holders remain in the current
// version, stays usable only through them. A removed holder gains nothing by
// being named: every honest signer still decides by its own rules what it
// signs, and fewer shares than the threshold sign nothing. Once the account
// is switched it stands on the later version, which does not name the
// removed holder, and expectedParticipants refuses it.
func admitSigners(committed commitment, quorum []ids.SignerID) (admittedSession, error) {
	expected, err := expectedParticipants(committed.vault, quorum)
	if err != nil {
		return admittedSession{}, err
	}

	return admittedSession{admitted: true, expected: expected}, nil
}

// quorumUnder reads what a signing attempt runs under and
// admits the Hub's quorum for it, before anything else of the run.
func (e *Execution) quorumUnder(
	ctx context.Context, adopted *account.Attempt, quorum []ids.SignerID,
) (commitment, admittedSession, error) {
	committed, err := e.committed(ctx, adopted)
	if err != nil {
		return commitment{}, admittedSession{}, err
	}

	session, err := admitSigners(committed, quorum)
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
// refusal there is attempt-terminal and carries pairing.ErrRosterUntrusted,
// which the Worker records as the attempt's failure and answers.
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
	var none OpenedAttempt

	if !session.admitted {
		// Unreachable from the three runs, each of which admits its signer
		// set first; refused rather than resolved, so a caller that skipped
		// the checks can never reach the directory.
		return none, werr.Wrapf(
			pairing.ErrRosterUntrusted,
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
		Suite:               committed.account.Suite,
		Kind:                kind,
		ExpiresAtUnixMs:     adopted.ExpiresAt.UnixMilli(),
	}, roster, self.SignerID)
	if err != nil {
		return none, werr.Wrapf(err, "registering the live native attempt")
	}

	return opened, nil
}

// seated refuses a key generation, a self-test or a change run in a vault
// this signer no longer holds a seat in, and one that names a participant
// this signer knows a version of the vault removed, before its share is
// opened, any peer resolved or any frame sent. A signature is not asked
// (admitSigners).
//
// Both are refused exactly as a signer the account's vault version never
// named is (expectedParticipants): an untrusted roster, with nothing in the
// answer saying which participant it was or why. These sessions make a new
// share or test one before any certificate stands on it, and a removed
// participant takes part in neither; these refusals, on every node that
// remains, keep such a holder out of them, a holder a conflicting version
// removed included.
//
// A conflict between two versions the vault recorded refuses nothing here by
// itself: what it changes for a session is the participants it removed.
//
// Both reads follow the read of the account's version and see storage at
// least as new as it, so a removal recorded before this point refuses the
// session; one recorded after it refuses the next.
func (e *Execution) seated(ctx context.Context, vaultID ids.VaultID, participants []ids.SignerID) error {
	membership, held, err := e.bindings.Membership(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "reading this signer's seat in vault %s", vaultID)
	}

	if !held || membership != vault.MembershipMember {
		return werr.Wrapf(pairing.ErrRosterUntrusted, "this signer holds no seat in vault %s", vaultID)
	}

	removed, err := e.bindings.RemovedParticipants(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "reading the participants removed from vault %s", vaultID)
	}

	if signer, named := vault.FirstRemoved(participants, removed); named {
		return werr.Wrapf(pairing.ErrRosterUntrusted, "signer %s was removed from vault %s", signer, vaultID)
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
// refused as an untrusted roster before resolving their keys.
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
				pairing.ErrRosterUntrusted,
				"signer %s is not a participant of this attempt's vault",
				id,
			)
		}

		if _, duplicate := seen[id]; duplicate {
			return nil, werr.Wrapf(
				pairing.ErrRosterUntrusted,
				"signer %s is named twice in this attempt's signer set",
				id,
			)
		}

		seen[id] = struct{}{}
		expected = append(expected, participant)
	}

	return expected, nil
}

// rosterOrder is the party order every participant of a key generation or a
// change of access derives independently: the version's participants (for a
// change, the new version's), ascending by signer id bytes.
//
// cb-mpc addresses parties by their position, so the order is part of the
// protocol rather than a presentation choice. Deriving it from the version
// rather than reading the manifest's own slice order is what makes it
// derivable: two nodes decoding the same bytes agree, and a node that ever
// built its list from somewhere else still agrees with them.
//
// Only the roster is ordered here. A signing or activation quorum, and the
// quorum of a change, keep the order the Hub named them in, which every
// member was given and which the node required to be strictly ascending
// before it adopted the attempt.
//
// The version is validated first; a version that fails is MANIFEST_MISMATCH,
// like every other way the committed vault can fail to be one this signer may
// run a ceremony under.
func rosterOrder(version artifacts.VaultManifest) ([]ids.SignerID, error) {
	err := version.Validate()
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(mpc.ErrManifestMismatch, err),
			"the vault version of this run is invalid",
		)
	}

	roster := make([]ids.SignerID, len(version.Participants))
	for index, participant := range version.Participants {
		roster[index] = ids.SignerID(participant.SignerID)
	}

	slices.SortFunc(roster, ids.SignerID.Compare)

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
