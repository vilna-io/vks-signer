package vaultservice

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Notice takes a hub's notice of where a later version of a vault stands:
// accepted by all its participants, rejected, expired before all accepted,
// stopped by the client, or proposed to a holder the version removes. The
// notice is the hub's statement and proves nothing; what the node acts on is
// the participants' signed decisions inside it, verified here against the
// version itself. A notice that proves less than it says changes nothing.
//
// Before anything is read or locked, in order: the manifest decodes, is a
// valid later version within the deepest sequence the node stores, and names
// the vault the notice is handled in -- the notice names no vault of its own,
// so the manifest's vault is the notice's, and the unit locks and reads only
// that vault. Each decision then counts only when it decodes, is of the kind
// the outcome allows -- a rejection for a rejected version, an acceptance for
// every other outcome -- and is a participant's own decision on this version
// under the identity key the version records for it
// (artifacts.VerifyVaultDecision). A signer with more than one decision of
// that kind counts once. The decisions that count are kept in signer order.
//
// Then, in one unit after the vault lock and on the memory read under it: a
// vault this node gave up its seat in takes nothing more, whatever the
// outcome, and asks for nothing. Otherwise a version the node knows only by
// the hash of its own acceptance gets its depth, and the acceptance goes when
// that depth is final already; that write is kept with the unit, so it is
// undone when a later step of the unit refuses. Then:
//
//   - accepted by all, or expired with an acceptance by every participant
//     (the same proof): believed only when the decisions cover every
//     participant (artifacts.LineageEntry.VerifyAcceptances). A version
//     withdrawn for the node is a conflict (recordConflict); one that follows
//     the node's current final version is made final, the one that removes
//     this node included, which gives up its seat; a joining vault's
//     stored proposal is made final, which joins the vault only when its
//     managers accepted it; a version on an earlier version of the chain is a
//     fork, whose removed holders are recorded; a version on a previous
//     version the chain does not reach asks for the vault's lineage after the
//     unit and stores nothing;
//   - rejected: at least one participant's verified rejection. A version
//     stored and still undecided is withdrawn; the node's acceptance of the
//     version known only by hash goes, with or without a stored version; a
//     final version stays final;
//   - expired with an incomplete set: the first such notice is kept with the
//     version's invitation, with the decisions the node verified, as the
//     precondition its managers need to revoke their acceptance;
//   - proposed: a version that removes this node, offered so its managers can
//     record the removal. It is kept only when it is the next version after
//     the node's current one, follows it validly, and leaves this node out
//     of a seat it holds there; it shares the bound of that previous
//     version with the versions pending on it. It is information for the
//     managers, never a decision;
//   - an outcome this build does not know: nothing.
//
// A version that is final for the node stays as it is whatever decision
// arrives later. No audit event is written but those of the chain changes
// themselves.
//
// A stop by the client is the hub's word alone and carries no decisions. The
// unit above takes it like any notice -- a vault with no row, or one this
// node left, ends it there, and a depth known only by hash is recorded --
// and once that unit committed, it goes to the node's own rejection
// (OwnRejections.Reject), which signs outside any transaction and stores in
// a unit of its own, never inside this one. Its outcome answers the hub: the
// rejection it stored, or the decision stored before it.
func (s *Versions) Notice(ctx context.Context, notice pairing.VaultNotice) (vault.Handled, error) {
	manifest, refusal := noticedVersion(notice.ManifestCanonical)
	if refusal != nil {
		return *refusal, nil
	}

	entry := artifacts.LineageEntry{
		Manifest: manifest, Acceptances: verifiedDecisions(manifest, notice.Decisions, kindFor(notice.Outcome)),
	}
	vaultID := ids.VaultID(manifest.VaultID)

	var handled vault.Handled

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit vaultUnit, _ *vault.Vault) (afterCommit, error) {
		var (
			effects   afterCommit
			noticeErr error
		)

		handled, effects, noticeErr = unit.notice(ctx, vaultID, notice.Outcome, entry)
		if errors.Is(noticeErr, ErrChainRefused) {
			// A chain change refuses before its first write: the version
			// stands nowhere the notice could move it. Nothing is kept.
			handled = vault.DroppedFor(vault.DropReasonUnplaced)

			return afterCommit{}, errDiscard
		}

		return effects, noticeErr
	})
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking a vault revision notice")
	}

	// The unit committed and read the stop no further; the node's own
	// rejection runs after it, in units of its own.
	if notice.Outcome == pairing.NoticeOutcomeClientStopped && handled.Handling == vault.HandlingIgnored {
		done, rejectErr := s.rejecter.rejectAt(ctx, vaultID, manifest.Hash(), vault.RejectionCauseStopped,
			s.rejecter.now())
		if rejectErr != nil {
			return vault.Handled{}, werr.Wrapf(rejectErr, "rejecting a version the client stopped")
		}

		return done.handled, nil
	}

	return handled, nil
}

// noticedVersion decodes the version a notice is about and refuses one that
// is not a valid later version within the deepest sequence the node stores.
func noticedVersion(canonicalBytes []byte) (artifacts.VaultManifest, *vault.Handled) {
	var none artifacts.VaultManifest

	manifest, err := artifacts.DecodeVaultManifest(canonicalBytes)
	if err != nil {
		dropped := vault.DroppedFor(vault.DropReasonUndecodable)

		return none, &dropped
	}

	if manifest.Sequence > vault.MaxSequence || !validLaterVersion(*manifest) {
		refused := refusedFor(vault.ReasonManifestInvalid)

		return none, &refused
	}

	return *manifest, nil
}

func (u vaultUnit) notice(
	ctx context.Context, vaultID ids.VaultID, outcome pairing.NoticeOutcome, entry artifacts.LineageEntry,
) (vault.Handled, afterCommit, error) {
	memory, err := u.versions.LoadMemory(ctx, vaultID)
	if err != nil {
		return vault.Handled{}, afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
	}

	switch {
	case memory.Vault == nil:
		return noEffects(vault.DroppedFor(vault.DropReasonNoVault), nil)
	case leftVault(memory):
		return noEffects(refusedFor(vault.ReasonMembershipReplaced), nil)
	}

	memory, err = u.noticedDepth(ctx, memory, entry.Manifest)
	if err != nil {
		return vault.Handled{}, afterCommit{}, err
	}

	return u.byOutcome(ctx, memory, outcome, entry)
}

// byOutcome acts on the notice by the outcome it names.
func (u vaultUnit) byOutcome(
	ctx context.Context, memory vault.Memory, outcome pairing.NoticeOutcome, entry artifacts.LineageEntry,
) (vault.Handled, afterCommit, error) {
	switch outcome {
	case pairing.NoticeOutcomeAcceptedByAll:
		return u.acceptedByAll(ctx, memory, entry)
	case pairing.NoticeOutcomeExpiredIncomplete:
		if provesAcceptance(entry) {
			return u.acceptedByAll(ctx, memory, entry)
		}

		return noEffects(u.expiredIncomplete(ctx, memory, entry))
	case pairing.NoticeOutcomeRejected:
		return u.rejected(ctx, memory, entry)
	case pairing.NoticeOutcomeProposed:
		return noEffects(u.proposed(ctx, memory, entry.Manifest))
	case pairing.NoticeOutcomeClientStopped, pairing.NoticeOutcomeUnknown:
		// A client's stop is the node's own rejection to make, after this
		// unit (Notice); an outcome the contract added later acts on nothing.
		return noEffects(vault.HandledAs(vault.HandlingIgnored), nil)
	default:
		// An outcome this package does not know acts on nothing either.
	}

	return noEffects(vault.HandledAs(vault.HandlingIgnored), nil)
}

// noticedDepth records the depth of a version the node knows only by the
// hash of its own acceptance, from the version's validated manifest, and lets
// that acceptance go when the depth is final already; the memory is read
// again when anything moved.
func (u vaultUnit) noticedDepth(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Memory, error) {
	known, ok := hashOnlyFor(memory, manifest.Hash())
	if !ok {
		return memory, nil
	}

	_, err := u.placeHashOnly(ctx, memory, known, manifest)
	if err != nil {
		return memory, err
	}

	return u.reread(ctx, memory)
}

// acceptedByAll acts on a version whose every participant's acceptance the
// node verified. A version withdrawn for the node is a conflict, and a
// joining vault's stored proposal is made final; anything else is placed
// against the node's chain.
func (u vaultUnit) acceptedByAll(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry,
) (vault.Handled, afterCommit, error) {
	if !provesAcceptance(entry) {
		return noEffects(vault.DroppedFor(vault.DropReasonUnproven), nil)
	}

	hash := entry.Manifest.Hash()

	// A joining vault has no current final version, so the two cases after
	// the first are apart: which of them runs first does not matter.
	switch {
	case memory.WithdrawnForNode(hash):
		return applied(u.recordConflict(ctx, memory, entry))
	case memory.Vault.State == vault.StateJoining && storedProposal(memory, hash):
		return applied(u.makeFinal(ctx, memory, entry))
	}

	current, onChain := memory.CurrentFinal()
	if !onChain {
		return noEffects(vault.DroppedFor(vault.DropReasonUnplaced), nil)
	}

	return u.againstChain(ctx, memory, current, entry)
}

// againstChain acts on a version accepted by all by where it stands against
// the node's chain: after the current final version it is made final; a
// version of the chain stays as it is; after an earlier version of the chain
// it is a fork, whose conflict and removed holders are recorded from the
// lineage the node rebuilds from its chain (forkingLineage). A fork of a
// vault whose first version names seats, while the node holds none of that
// version's acceptances, cannot be rebuilt into a lineage that verifies: the
// vault's lineage is asked for instead, nothing is stored, and the lineage
// frame that follows records the fork. After a version the chain does not
// reach, the vault's lineage is asked for as well, and nothing is stored.
func (u vaultUnit) againstChain(
	ctx context.Context, memory vault.Memory, current vault.Version, entry artifacts.LineageEntry,
) (vault.Handled, afterCommit, error) {
	version := entry.Manifest

	switch {
	case version.PreviousVaultHash == current.VaultHash && version.Sequence == current.Sequence+1:
		return applied(u.makeFinal(ctx, memory, entry))
	case onTheChain(memory, version.Hash()):
		return noEffects(unchanged(), nil)
	case earlierOnChain(memory, current, version) && !memory.Vault.AwaitsRootEntry():
		return applied(u.applyMemberLineage(ctx, memory, forkingLineage(memory, entry)))
	default:
		// The version follows a version the node's chain does not reach --
		// later versions final without it, or a fork -- or forks off a chain
		// whose first version's acceptances the node does not hold yet:
		// only the vault's lineage shows it.
		return vault.HandledAs(vault.HandlingLineageRequested), afterCommit{reports: nil, requestLineage: true}, nil
	}
}

// rejected acts on a version at least one participant's rejection of which
// the node verified: the node's acceptance of it known only by hash goes,
// and a version stored and still undecided is withdrawn.
func (u vaultUnit) rejected(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry,
) (vault.Handled, afterCommit, error) {
	if len(entry.Acceptances) == 0 {
		return noEffects(vault.DroppedFor(vault.DropReasonUnproven), nil)
	}

	hash := entry.Manifest.Hash()

	after, cleared, err := u.clearHashOnly(ctx, memory, hash)
	if err != nil {
		return vault.Handled{}, afterCommit{}, err
	}

	version, stored := storedVersion(after, hash)

	switch {
	case stored && undecidedStatus(version.Status):
		return applied(u.withdraw(ctx, after, hash, vault.WithdrawalCauseRejected))
	case stored && (version.Status == vault.VersionStatusFinal || version.Status == vault.VersionStatusWithdrawn):
		return noEffects(unchanged(), nil)
	case cleared:
		return noEffects(vault.HandledAs(vault.HandlingHashOnlyCleared), nil)
	default:
		return noEffects(vault.DroppedFor(vault.DropReasonUnplaced), nil)
	}
}

// clearHashOnly deletes the node's acceptance known only by hash of a
// version a participant rejected, and reports whether there was one, with
// the memory read again after it.
func (u vaultUnit) clearHashOnly(ctx context.Context, memory vault.Memory, hash string) (vault.Memory, bool, error) {
	if _, ok := hashOnlyFor(memory, hash); !ok {
		return memory, false, nil
	}

	_, err := u.records.DeleteHashOnly(ctx, memory.Vault.VaultID, hash)
	if err != nil {
		return memory, false, werr.Wrapf(err, "clearing an acceptance a participant's rejection ended")
	}

	after, err := u.reread(ctx, memory)

	return after, true, err
}

// expiredIncomplete keeps the first notice that a stored version expired
// before every participant accepted it, with the acceptances the node
// verified, on the version's invitation. A version final for the node keeps
// nothing: it can no longer be revoked.
//
// The notice's presence is the hub's assertion, and that is all it is: the
// managers' revocation it allows is safe because of the waiting period
// counted on the node's own clock from the deadline the version carries, and
// the managers' confirmation that a participant did not accept, not because
// of anything the notice says.
func (u vaultUnit) expiredIncomplete(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry,
) (vault.Handled, error) {
	hash := entry.Manifest.Hash()

	invitation, ok := invitationFor(memory, hash)
	if !ok {
		return vault.DroppedFor(vault.DropReasonUnplaced), nil
	}

	if version, stored := storedVersion(memory, hash); !stored || version.Status == vault.VersionStatusFinal ||
		invitation.ExpiryNotice != nil {
		return unchanged(), nil
	}

	recorded, err := u.records.RecordExpiryNotice(ctx, memory.Vault.VaultID, hash,
		vault.ExpiryNotice{Entry: entry, ReceivedAt: u.now()})
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "keeping the notice that the version expired")
	}

	err = movedOne(recorded, "keeping the notice that the version expired")
	if err != nil {
		return vault.Handled{}, err
	}

	return vault.HandledAs(vault.HandlingExpiryRecorded), nil
}

// proposed keeps a version that removes this node from the vault as an offer
// for its managers, when it is the next version after the node's current one,
// follows it validly, leaves this node out of a seat it holds there and
// passes the node's own rules for a removal offer (vault.ConsiderRemovalOffer:
// no former participant seated again, no restore mark, no recorded
// conflict). An offer those rules refuse is not stored and is answered with
// the rule's reason, as a refused proposal is.
func (u vaultUnit) proposed(
	ctx context.Context, memory vault.Memory, version artifacts.VaultManifest,
) (vault.Handled, error) {
	current, follows := followedValidly(memory, version)
	if !follows {
		return vault.DroppedFor(vault.DropReasonNotOffered), nil
	}

	removesSelf, err := u.removesSelf(ctx, current.Manifest, version)
	if err != nil {
		return vault.Handled{}, err
	}

	if !removesSelf {
		return vault.DroppedFor(vault.DropReasonNotOffered), nil
	}

	if verdict := vault.ConsiderRemovalOffer(memory, version); verdict.Outcome != vault.OutcomeConsidered {
		return refusedFor(verdict.Reason), nil
	}

	if storedTimes(memory, version.Hash()) > 0 {
		return vault.DroppedFor(vault.DropReasonVersionStored), nil
	}

	room, err := u.versions.MakeRoomOnPredecessor(ctx, memory.Vault.VaultID, current.VaultHash)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "making room for the removal offer")
	}

	// A guard against a storage fault, as for a proposal: eviction always
	// finds room.
	if !room {
		return vault.HandledAs(vault.HandlingNoRoom), errDiscard
	}

	err = u.versions.InsertVersion(ctx, laterRow(version, vault.VersionStatusRemovalOffer, u.now()))
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "storing the removal offer")
	}

	return vault.HandledAs(vault.HandlingRemovalOfferStored), nil
}

// followedValidly is the node's current final version when version is the
// next version after it and a valid successor of it.
func followedValidly(memory vault.Memory, version artifacts.VaultManifest) (vault.Version, bool) {
	current, onChain := memory.CurrentFinal()

	return current, onChain && version.Sequence == current.Sequence+1 &&
		version.PreviousVaultHash == current.VaultHash && validSuccessorOf(current.Manifest, version)
}

func validSuccessorOf(previous, version artifacts.VaultManifest) bool {
	return artifacts.CheckSuccessor(previous, version) == nil
}

// leftVault reports whether this node gave up its seat in the vault. The
// version that replaced it is the last thing it records there: a frame about
// the vault after that is refused before anything is read or written, and
// the chain changes refuse it again on the row they lock (stillSeated).
func leftVault(memory vault.Memory) bool {
	return memory.Vault != nil && memory.Vault.Membership == vault.MembershipReplaced
}

// provesAcceptance reports whether the entry carries one verified acceptance
// by each participant of its version.
func provesAcceptance(entry artifacts.LineageEntry) bool {
	return entry.VerifyAcceptances() == nil
}

// removesSelf reports whether version leaves this node out of a seat it holds
// in previous. Seats are matched by signer id, as the removed holders are.
func (u vaultUnit) removesSelf(
	ctx context.Context, previous, version artifacts.VaultManifest,
) (bool, error) {
	self, err := u.self(ctx)
	if err != nil {
		return false, err
	}

	return slices.ContainsFunc(vault.RemovedBy(previous, version), func(holder artifacts.Participant) bool {
		return ids.SignerID(holder.SignerID) == self.SignerID
	}), nil
}

// noEffects is an outcome that leaves nothing for after the unit.
func noEffects(handled vault.Handled, err error) (vault.Handled, afterCommit, error) {
	return handled, afterCommit{reports: nil, requestLineage: false}, err
}

// applied is the outcome of a chain change a notice made.
func applied(outcome ChainOutcome, err error) (vault.Handled, afterCommit, error) {
	if err != nil {
		return vault.Handled{}, afterCommit{}, err
	}

	handled := vault.HandledAs(vault.HandlingNoticeApplied)
	handled.Replaced = outcome.Replaced

	for _, change := range outcome.Changes {
		handled.Changes = append(handled.Changes, change.Change)
	}

	return handled, afterCommit{reports: outcome.Reports, requestLineage: false}, nil
}

// reread reads the node's memory of the vault again inside the unit, after
// the unit wrote to it.
func (u vaultUnit) reread(ctx context.Context, memory vault.Memory) (vault.Memory, error) {
	again, err := u.versions.LoadMemory(ctx, memory.Vault.VaultID)
	if err != nil {
		return memory, werr.Wrapf(err, "reading the vault again")
	}

	return again, nil
}

// unchanged is the outcome of a notice about a version whose standing for
// the node no decision changes any more: final, or withdrawn for it.
func unchanged() vault.Handled {
	handled := vault.HandledAs(vault.HandlingNoticeApplied)
	handled.Changes = []vault.ChainChange{vault.ChainChangeNothingChanged}

	return handled
}

func refusedFor(reason vault.Reason) vault.Handled {
	handled := vault.HandledAs(vault.HandlingRefused)
	handled.Reason = reason

	return handled
}

// storedProposal reports whether the version is stored exactly once as a
// proposal: neither a lineage entry nor final.
func storedProposal(memory vault.Memory, hash string) bool {
	version, ok := storedVersion(memory, hash)

	return ok && undecidedStatus(version.Status)
}

// onTheChain reports whether the version is a final version of the node's
// chain.
func onTheChain(memory vault.Memory, hash string) bool {
	return slices.ContainsFunc(memory.Chain, func(link vault.Version) bool { return link.VaultHash == hash })
}

// earlierOnChain reports whether the version follows a version of the
// node's chain earlier than its current final one.
func earlierOnChain(memory vault.Memory, current vault.Version, version artifacts.VaultManifest) bool {
	depth := version.Sequence - 1

	return depth < current.Sequence && memory.Chain[depth].VaultHash == version.PreviousVaultHash
}

// forkingLineage is the node's chain up to the version entry follows, then
// entry: the lineage of a version that forks off the chain, verified whole by
// applyMemberLineage. Every version of the chain carries the entry it is
// kept with: the first one its acceptances when it names seats (none for the
// first layout), every later one the entry it was made final with. It is
// rebuilt only when the node holds those first acceptances, or the first
// version carries none; otherwise againstChain asks for the vault's lineage.
func forkingLineage(memory vault.Memory, entry artifacts.LineageEntry) []artifacts.LineageEntry {
	lineage := make([]artifacts.LineageEntry, 0, entry.Manifest.Sequence+1)

	for _, link := range memory.Chain[:entry.Manifest.Sequence] {
		if link.Entry == nil {
			lineage = append(lineage, artifacts.LineageEntry{Manifest: link.Manifest, Acceptances: nil})

			continue
		}

		lineage = append(lineage, *link.Entry)
	}

	return append(lineage, entry)
}

// kindFor is the decision an outcome counts: a rejection for a rejected
// version, an acceptance for every other outcome.
func kindFor(outcome pairing.NoticeOutcome) artifacts.Decision {
	if outcome == pairing.NoticeOutcomeRejected {
		return artifacts.DecisionRejected
	}

	return artifacts.DecisionAccepted
}

// verifiedDecisions is the decisions of a notice that count for version, one
// per signer, in signer order: each decodes, decides kind, and verifies as a
// participant's own decision on version under the key the version records
// for it. Of a signer's several such decisions the one that sorts first by
// its bytes is kept, so the result does not depend on the order the hub sent
// them in. Which one cannot matter otherwise: each is that participant's
// verified decision of this kind on this very version, and nothing compares
// the time it carries with a clock.
func verifiedDecisions(
	version artifacts.VaultManifest, decisions []pairing.SignedVaultDecision, kind artifacts.Decision,
) []artifacts.SignedVaultDecision {
	verified := make([]artifacts.SignedVaultDecision, 0, len(decisions))

	for _, carried := range decisions {
		acceptance, err := artifacts.DecodeVaultAcceptance(carried.Acceptance.Canonical)
		if err != nil || acceptance.Decision != kind {
			continue
		}

		acceptance.IdentitySignature = bytes.Clone(carried.Acceptance.IdentitySignature)
		decision := artifacts.SignedVaultDecision{
			Acceptance: acceptance, IdentityPublicKey: identity.PublicKey(bytes.Clone(carried.IdentityPublicKey)),
		}

		if artifacts.VerifyVaultDecision(version, decision) != nil {
			continue
		}

		verified = append(verified, decision)
	}

	slices.SortFunc(verified, func(a, b artifacts.SignedVaultDecision) int {
		if order := bytes.Compare(a.Acceptance.SignerID[:], b.Acceptance.SignerID[:]); order != 0 {
			return order
		}

		if order := bytes.Compare(a.Acceptance.Canonical(), b.Acceptance.Canonical()); order != 0 {
			return order
		}

		return bytes.Compare(a.Acceptance.IdentitySignature, b.Acceptance.IdentitySignature)
	})

	return slices.CompactFunc(verified, func(a, b artifacts.SignedVaultDecision) bool {
		return a.Acceptance.SignerID == b.Acceptance.SignerID
	})
}
