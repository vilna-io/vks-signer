package announcementresponder

import (
	"bytes"
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// vaultInvitation takes an announced vault version and answers it from the
// node's own vault state. It never decides: an undecided version is answered
// not yet, a decided one with the decision stored for it, and one whose
// deadline passed undecided is refused check_failed.
//
// A version at sequence 1 and above is a later version of a vault, and takes
// the later-version path; every other manifest takes the first-version path,
// which stores a created version and refuses anything else. The decoder
// refuses a manifest of another version before either.
// vaultservice.Announce validates structure, signer identity, access rules
// and expiry. This method decodes the artifact and answers what the path
// decided (firstVersionVerdict, vaultReplyFor).
func (w *Worker) vaultInvitation(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	manifest, err := artifacts.DecodeVaultManifest(frame.Canonical)
	if err != nil {
		w.selfTestDrops.undecodableArtifact()

		//nolint:nilerr,nilnil // bytes the hub sent that name nothing to answer under are no failure of the node.
		return nil, nil
	}

	// The frame carries nothing outside its artifact: the answer names the
	// vault version the manifest is.
	control := frame.forVault(manifest)

	if manifest.Sequence >= 1 {
		return w.laterVersion(ctx, *manifest, control)
	}

	value, err := w.vaults.Announce(ctx, *manifest)
	if err != nil {
		return w.refuseVault(ctx, control, *manifest, err)
	}

	var decision *vault.StoredAcceptance
	if value != nil {
		decision = value.Acceptance
	}

	// A version whose deadline passed undecided can never be decided: the
	// node will not take it.
	if decision == nil && value != nil && value.State == vault.StateExpired {
		return refuse(pairing.RefusalReasonCheckFailed, "the vault version expired undecided", control), nil
	}

	return vaultAnswer(vaultDecision, decision, control)
}

// refuseVault answers a first version the announce path refused. Identifier
// reuse with different canonical bytes is audited first. A cause that is no
// refusal remains subject to runtime retry without a wire response.
func (w *Worker) refuseVault(
	ctx context.Context, control announcement, manifest artifacts.VaultManifest, cause error,
) (*pairing.SignerFrame, error) {
	verdict, refused := firstVersionVerdict(cause)
	if !refused {
		return nil, werr.Wrapf(cause, "receiving the announced vault")
	}

	if errors.Is(cause, errorz.VaultImmutableMismatch) {
		// A vault the node is only joining is named by nothing that cannot be
		// deleted, its evidence included.
		subject := audit.VaultSubject(ids.VaultID(manifest.VaultID))
		if errors.Is(cause, vault.ErrVaultJoining) {
			subject = audit.NoSubject()
		}

		err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, manifest.Hash(), w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the vault conflict")
		}
	}

	return vaultAnswer(vaultVerdict(verdict), nil, control)
}

// laterVersion takes a later version of a vault a hub proposes and answers
// it from what the later-version path did: the decision the node stored for
// it, the stored bytes, never signed again; or the verdict its outcome earns.
func (w *Worker) laterVersion(
	ctx context.Context, manifest artifacts.VaultManifest, control announcement,
) (*pairing.SignerFrame, error) {
	handled, err := w.versions.Invited(ctx, manifest)
	if err != nil {
		return nil, werr.Wrapf(err, "taking the proposed vault version")
	}

	w.logVaultFrame(ids.VaultID(manifest.VaultID), "a proposed vault version", handled)

	return vaultAnswer(vaultReplyFor(handled, frameInvitation), handled.Answer, control)
}

// vaultRevision reacts to the vault revision classes: a notice and a lineage
// each reach the later-version path, and each is answered only with what its
// row of the contract's table lists (vaultReplyFor).
func (w *Worker) vaultRevision(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.Class == pairing.ControlVaultLineage {
		return w.vaultLineage(ctx, frame)
	}

	return w.vaultNotice(ctx, frame)
}

// vaultNotice hands a hub's notice of where a vault version stands to the
// later-version path, which verifies the decisions in it itself. A client's
// stop is answered with a decision of this node on the version: the
// rejection the later-version path signed and stored for it, or the decision
// stored before -- the stored bytes, sent once the path's unit committed.
// The answer names the version the notice's manifest is; a notice whose
// manifest does not decode names none, and is not answered.
func (w *Worker) vaultNotice(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.Notice == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "a vault revision notice control carries no notice")
	}

	handled, err := w.versions.Notice(ctx, *frame.Notice)
	if err != nil {
		return nil, werr.Wrapf(err, "taking the vault revision notice")
	}

	control := frame
	vaultID := ids.VaultID{}

	manifest, decodeErr := artifacts.DecodeVaultManifest(frame.Notice.ManifestCanonical)
	if decodeErr == nil {
		control = frame.forVault(manifest)
		vaultID = ids.VaultID(manifest.VaultID)
	}

	w.logVaultFrame(vaultID, "a vault revision notice", handled)

	kind := frameRevision
	if frame.Notice.Outcome == pairing.NoticeOutcomeClientStopped {
		kind = frameClientStop
	}

	return vaultAnswer(vaultReplyFor(handled, kind), handled.Answer, control)
}

// vaultLineage decodes a vault's lineage and hands it to the later-version
// path. The answer names the vault the frame names and the version the
// lineage ends at; a lineage whose last version does not decode names none,
// and is not answered.
func (w *Worker) vaultLineage(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.Lineage == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "a vault lineage control carries no lineage")
	}

	vaultID := frame.Lineage.VaultID
	control := frame.forLineage()

	entries, decoded := lineageEntries(frame.Lineage.Versions)
	if !decoded {
		handled := vault.DroppedFor(vault.DropReasonUndecodable)
		w.logVaultFrame(vaultID, "a vault lineage", handled)

		return vaultAnswer(vaultReplyFor(handled, frameRevision), nil, control)
	}

	handled, err := w.versions.Lineage(ctx, vaultID, entries)
	if err != nil {
		return nil, werr.Wrapf(err, "taking the vault lineage")
	}

	w.logVaultFrame(vaultID, "a vault lineage", handled)

	return vaultAnswer(vaultReplyFor(handled, frameRevision), handled.Answer, control)
}

// lineageEntries decodes a lineage as the relay carries it: each version's
// manifest and each decision with the identity key the hub names. It
// verifies nothing: the later-version path does, on everything. False when
// any artifact does not decode.
func lineageEntries(versions []pairing.VaultVersionFrame) ([]artifacts.LineageEntry, bool) {
	entries := make([]artifacts.LineageEntry, 0, len(versions))

	for _, version := range versions {
		manifest, err := artifacts.DecodeVaultManifest(version.ManifestCanonical)
		if err != nil {
			return nil, false
		}

		decisions := make([]artifacts.SignedVaultDecision, 0, len(version.Acceptances))

		for _, signed := range version.Acceptances {
			acceptance, decodeErr := artifacts.DecodeVaultAcceptance(signed.Acceptance.Canonical)
			if decodeErr != nil {
				return nil, false
			}

			acceptance.IdentitySignature = bytes.Clone(signed.Acceptance.IdentitySignature)
			decisions = append(decisions, artifacts.SignedVaultDecision{
				Acceptance: acceptance, IdentityPublicKey: identity.PublicKey(bytes.Clone(signed.IdentityPublicKey)),
			})
		}

		entries = append(entries, artifacts.LineageEntry{Manifest: *manifest, Acceptances: decisions})
	}

	return entries, true
}

// vaultFrameLogBudget is how many vault-version frames one process describes
// in full when it does not act on them as ordinary work; past it they are
// counted, and reported every vaultFrameLogInterval. A hub can send such
// frames as fast as the socket allows, and the first few are the ones an
// operator needs.
const (
	vaultFrameLogBudget   = 8
	vaultFrameLogInterval = 1024
)

// logVaultFrame logs what the node did with a frame about a vault's versions
// when it is not ordinary work, within the budget: the vault, what happened
// and why, and nothing the frame carried.
func (w *Worker) logVaultFrame(vaultID ids.VaultID, what string, handled vault.Handled) {
	if handled.Quiet() {
		return
	}

	count := w.vaultFrames.Add(1)
	if count > vaultFrameLogBudget && count%vaultFrameLogInterval != 0 {
		return
	}

	log.Warn().Str("vault_id", vaultID.String()).Str("frame", what).Str("handling", string(handled.Handling)).
		Str("reason", string(handled.Reason)).Str("drop", string(handled.Drop)).Bool("replaced", handled.Replaced).
		Int64("seen_so_far", count).Msg("a vault frame was not taken as ordinary work")
}
