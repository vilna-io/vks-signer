package announcementresponder

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// vaultInvitation persists a new manifest and replays any stored manager
// decision. It never decides; an unanswered vault produces no response.
//
// vaultservice.Announce validates structure, signer identity, access rules and
// expiry. This method decodes the artifact and maps identifier reuse to a relay
// refusal.
func (w *Worker) vaultInvitation(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	manifest, err := artifacts.DecodeVaultManifest(frame.Canonical)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding the announced vault manifest")
	}

	// The frame carries no correlation axis at all: an invitation names no
	// account, no epoch and no attempt. The vault the artifact names is the
	// whole of what a refusal about it may say.
	control := frame.forVault(manifest.VaultID)

	value, err := w.vaults.Announce(ctx, *manifest)
	if err != nil {
		return w.refuseVault(
			ctx, control, audit.VaultSubject(ids.VaultID(manifest.VaultID)), manifest.Hash(), err)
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
