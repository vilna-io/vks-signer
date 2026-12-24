package announcementresponder

import (
	"bytes"
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// vaultInvitation persists a new manifest and replays any stored manager
// decision. It never decides; an unanswered vault produces no response.
//
// A second-layout version of sequence 1 and above is a later version of a
// vault, and takes the later-version path; every other manifest takes the
// first-version path, which stores a first version of the first layout or a
// created one of the second, which names seats, and refuses anything else.
// vaultservice.Announce validates structure, signer identity, access rules
// and expiry. This method decodes the artifact and maps identifier reuse to a
// relay refusal.
func (w *Worker) vaultInvitation(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	manifest, err := artifacts.DecodeVaultManifest(frame.Canonical)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding the announced vault manifest")
	}

	if manifest.Version == artifacts.VaultManifestVersion2 && manifest.Sequence >= 1 {
		return w.laterVersion(ctx, *manifest)
	}

	// The frame carries no correlation axis at all: an invitation names no
	// account, no epoch and no attempt. The vault the artifact names is the
	// whole of what a refusal about it may say.
	control := frame.forVault(manifest.VaultID)

	value, err := w.vaults.Announce(ctx, *manifest)
	if err != nil {
		// A vault the node is only joining is named by nothing that cannot be
		// deleted, its evidence included.
		subject := audit.VaultSubject(ids.VaultID(manifest.VaultID))
		if errors.Is(err, vault.ErrVaultJoining) {
			subject = audit.NoSubject()
		}

		return w.refuseVault(ctx, control, subject, manifest.Hash(), err)
	}

	if value == nil || value.Acceptance == nil {
		return nil, nil //nolint:nilnil // no decision to send yet; the control stays due on the Hub.
	}

	return answer(pairing.ResponseVaultAcceptance, value.Acceptance.ArtifactBytes)
}

// refuseVault audits identifier reuse with different canonical bytes and
// returns a relay refusal. Other errors remain subject to runtime retry without
// a wire response.
func (w *Worker) refuseVault(
	ctx context.Context,
	control announcement,
	subject audit.Subject,
	manifestHash string,
	cause error,
) (*pairing.SignerFrame, error) {
	if !errors.Is(cause, errorz.VaultImmutableMismatch) {
		return nil, werr.Wrapf(cause, "receiving the announced vault")
	}

	err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, manifestHash, w.now())
	if err != nil {
		return nil, werr.Wrapf(err, "recording the vault conflict")
	}

	// Resolve the matched immutable-mismatch sentinel to STALE_ATTEMPT rather
	// than resolving a potentially different outer cause.
	return refuse(protocolCode(errorz.VaultImmutableMismatch),
		"this vault was already announced with different manifest bytes", control), nil
}

// laterVersion takes a later version of a vault a hub proposes and answers
// the decision the node stored for it, if any: the stored bytes, never signed
// again, and nothing else -- a version stored now, or not stored, is not
// answered.
func (w *Worker) laterVersion(ctx context.Context, manifest artifacts.VaultManifest) (*pairing.SignerFrame, error) {
	handled, err := w.versions.Invited(ctx, manifest)
	if err != nil {
		return nil, werr.Wrapf(err, "taking the proposed vault version")
	}

	w.logVaultFrame(ids.VaultID(manifest.VaultID), "a proposed vault version", handled)

	if handled.Handling != vault.HandlingAnsweredStored || handled.Answer == nil {
		return nil, nil //nolint:nilnil // nothing decided to send; the control stays due on the Hub.
	}

	return answer(pairing.ResponseVaultAcceptance, handled.Answer.ArtifactBytes)
}

// vaultRevision reacts to the vault revision classes: a notice, a lineage and
// the node's own decisions each reach the later-version path. Only a
// client's stop of a version is answered (vaultNotice); no answer leaves the
// frame due at the Hub exactly as an unanswered control already is.
func (w *Worker) vaultRevision(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.Class == pairing.ControlVaultLineage {
		return w.vaultLineage(ctx, frame)
	}

	if frame.Class == pairing.ControlOwnDecisions {
		return w.ownDecisions(ctx, frame)
	}

	return w.vaultNotice(ctx, frame)
}

// vaultNotice hands a hub's notice of where a vault version stands to the
// later-version path, which verifies the decisions in it itself. Only a
// client's stop is answered, and only with a decision of this node on the
// version: the rejection the later-version path signed and stored for it, or
// the decision stored before -- the stored bytes, sent once the path's unit
// committed. Every other notice is not answered.
func (w *Worker) vaultNotice(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.Notice == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "a vault revision notice control carries no notice")
	}

	handled, err := w.versions.Notice(ctx, *frame.Notice)
	if err != nil {
		return nil, werr.Wrapf(err, "taking the vault revision notice")
	}

	w.logVaultFrame(noticedVault(*frame.Notice), "a vault revision notice", handled)

	if frame.Notice.Outcome != pairing.NoticeOutcomeClientStopped || handled.Answer == nil ||
		(handled.Handling != vault.HandlingRejectedByNode && handled.Handling != vault.HandlingAnsweredStored) {
		return nil, nil //nolint:nilnil // nothing of this node's to answer; the control stays due on the Hub.
	}

	return answer(pairing.ResponseVaultAcceptance, handled.Answer.ArtifactBytes)
}

// noticedVault is the vault a notice is about, for the log line: the vault
// its manifest names, or none when the manifest does not decode.
func noticedVault(notice pairing.VaultNotice) ids.VaultID {
	manifest, err := artifacts.DecodeVaultManifest(notice.ManifestCanonical)
	if err != nil {
		return ids.VaultID{}
	}

	return ids.VaultID(manifest.VaultID)
}

// vaultLineage decodes a vault's lineage and hands it to the later-version
// path. A lineage is never answered: the node asks for one, and what it does
// with it is its own.
func (w *Worker) vaultLineage(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.Lineage == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "a vault lineage control carries no lineage")
	}

	vaultID := frame.Lineage.VaultID

	entries, decoded := lineageEntries(frame.Lineage.Versions)
	if !decoded {
		w.logVaultFrame(vaultID, "a vault lineage", vault.DroppedFor(vault.DropReasonUndecodable))

		return nil, nil //nolint:nilnil // a lineage is never answered.
	}

	handled, err := w.versions.Lineage(ctx, vaultID, entries)
	if err != nil {
		return nil, werr.Wrapf(err, "taking the vault lineage")
	}

	w.logVaultFrame(vaultID, "a vault lineage", handled)

	return nil, nil //nolint:nilnil // a lineage is never answered.
}

// ownDecisions hands the node's own decisions a hub returns for a vault to
// the later-version path, which verifies each of them itself. They are never
// answered.
func (w *Worker) ownDecisions(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	if frame.OwnDecisions == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "an own-decision control carries no decisions")
	}

	decisions := make([]artifact.Signed, 0, len(frame.OwnDecisions.Decisions))
	for _, decision := range frame.OwnDecisions.Decisions {
		decisions = append(decisions, artifact.Signed{
			Canonical: decision.Canonical, IdentitySignature: decision.IdentitySignature,
		})
	}

	handled, err := w.versions.OwnDecisions(ctx, frame.OwnDecisions.VaultID, decisions)
	if err != nil {
		return nil, werr.Wrapf(err, "taking back the node's own vault decisions")
	}

	w.logVaultFrame(frame.OwnDecisions.VaultID, "the node's own vault decisions", handled)

	return nil, nil //nolint:nilnil // own decisions are never answered.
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
