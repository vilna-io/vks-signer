package mpcattempt

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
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
	vault               artifacts.VaultManifest
	account             artifacts.AccountManifest
	accountManifestHash string
}

// attempt resolves this attempt's participants, verifies them, and registers
// the live native attempt they will run in.
//
// The order is the safety property: nothing is registered — and so no envelope
// can be sealed to anyone — until the roster has passed VerifyRoster. A
// refusal there is attempt-terminal and carries PUBLIC_KEY_MISMATCH, which the
// Worker turns into the frame the Hub acts on.
//
// The mpc.OpenedAttempt it returns carries the RUN's own context, not the one
// this method was called with: the caller's native call and the writes that
// follow it must use that one, so a session that ends while the native job is
// still going does not reach it (Open's own doc explains why).
func (e *Execution) attempt(
	ctx context.Context,
	adopted *account.Attempt,
	committed commitment,
	participants []ids.SignerID,
	kind account.AttemptKind,
) (mpc.OpenedAttempt, error) {
	var none mpc.OpenedAttempt

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, fmt.Errorf("reading this signer's identity: %w", err)
	}

	expected, err := expectedParticipants(committed.vault, participants)
	if err != nil {
		return none, err
	}

	roster, err := e.resolve(ctx, expected, self.SignerID)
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
	}, roster, self.SignerID)
	if err != nil {
		return none, fmt.Errorf("registering the live native attempt: %w", err)
	}

	return opened, nil
}

// resolve asks the live session's directory for exactly the peers this attempt
// expects, then refuses anything the accepted vault manifest does not confirm.
func (e *Execution) resolve(
	ctx context.Context, expected []artifacts.Participant, self ids.SignerID,
) (pairing.Roster, error) {
	peers := make([]ids.SignerID, 0, len(expected))

	for _, participant := range expected {
		id := ids.SignerIDFromUUID(participant.SignerID)
		if id != self {
			peers = append(peers, id)
		}
	}

	if len(peers) == 0 {
		return pairing.Roster{}, nil
	}

	directory, err := e.attempts.Directory()
	if err != nil {
		return nil, fmt.Errorf("reaching the Hub directory this attempt resolves through: %w", err)
	}

	answered, err := directory.ResolveSigners(ctx, peers)
	if err != nil {
		return nil, fmt.Errorf("resolving this attempt's participants: %w", err)
	}

	roster, err := pairing.VerifyRoster(expected, self, answered)
	if err != nil {
		return nil, fmt.Errorf("verifying this attempt's participants: %w", err)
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
		byID[ids.SignerIDFromUUID(participant.SignerID)] = participant
	}

	expected := make([]artifacts.Participant, 0, len(participants))
	seen := make(map[ids.SignerID]struct{}, len(participants))

	for _, id := range participants {
		participant, member := byID[id]
		if !member {
			return nil, fmt.Errorf("%w: %w: signer %s is not a participant of this attempt's vault",
				pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch, id)
		}

		if _, duplicate := seen[id]; duplicate {
			return nil, fmt.Errorf("%w: %w: signer %s is named twice in this attempt's signer set",
				pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch, id)
		}

		seen[id] = struct{}{}
		expected = append(expected, participant)
	}

	return expected, nil
}

// rosterOrder is the party order every participant of a key generation derives
// independently: sorted by signer id.
//
// cb-mpc addresses parties by their position, so the order is part of the
// protocol rather than a presentation choice. Sorting here rather than reading
// the manifest's own slice order is what makes it derivable: the canonical
// encoding already sorts participants, so two nodes decoding the same bytes
// agree either way — and a node that ever built its list from somewhere else
// still agrees with them.
func rosterOrder(participants []artifacts.Participant) []ids.SignerID {
	sorted := slices.Clone(participants)
	slices.SortFunc(sorted, func(left, right artifacts.Participant) int {
		return bytes.Compare(left.SignerID[:], right.SignerID[:])
	})

	roster := make([]ids.SignerID, len(sorted))
	for index, participant := range sorted {
		roster[index] = ids.SignerIDFromUUID(participant.SignerID)
	}

	return roster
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

	stored, err := e.bindings.Account(ctx, adopted.AccountID)
	if err != nil {
		return none, fmt.Errorf("reading the account this attempt runs under: %w", err)
	}

	if stored == nil {
		return none, fmt.Errorf("%w: this signer holds no account %s",
			mpc.ErrManifestMismatch, adopted.AccountID)
	}

	manifestHash := account.ManifestHash(stored.Manifest)
	if manifestHash != stored.AccountManifestHash {
		return none, fmt.Errorf(
			"%w: the stored manifest of account %s no longer hashes to the value stored beside it",
			mpc.ErrManifestMismatch, adopted.AccountID)
	}

	if stored.Manifest.KeyEpoch != uint64(adopted.KeyEpoch) {
		return none, fmt.Errorf(
			"%w: account %s is committed at key epoch %d and this attempt runs epoch %d",
			mpc.ErrManifestMismatch, adopted.AccountID, stored.Manifest.KeyEpoch, adopted.KeyEpoch)
	}

	authorising, err := e.acceptedVault(ctx, stored)
	if err != nil {
		return none, err
	}

	return commitment{
		vault:               authorising,
		account:             stored.Manifest,
		accountManifestHash: account.PrefixedHash(manifestHash),
	}, nil
}

// acceptedVault reads the vault that authorised one account and refuses every
// way it can fail to be that vault.
//
// The state check is the "my vault" half of the same question the hashes ask:
// a vault this signer rejected, let expire, or has not decided on yet
// authorises nothing, and an attempt under it would be this node signing for a
// roster it never agreed to.
func (e *Execution) acceptedVault(
	ctx context.Context, stored *account.Account,
) (artifacts.VaultManifest, error) {
	var none artifacts.VaultManifest

	holder, err := e.bindings.Vault(ctx, stored.VaultID)
	if err != nil {
		return none, fmt.Errorf("reading the vault this account belongs to: %w", err)
	}

	if holder == nil {
		return none, fmt.Errorf("%w: this signer holds no vault %s for account %s",
			mpc.ErrManifestMismatch, stored.VaultID, stored.AccountID)
	}

	if !holder.State.Accepted() {
		return none, fmt.Errorf("%w: vault %s is %s and authorises no ceremony",
			mpc.ErrManifestMismatch, stored.VaultID, holder.State)
	}

	hash := holder.Manifest.Hash()
	if hash != holder.VaultHash {
		return none, fmt.Errorf(
			"%w: the stored manifest of vault %s no longer hashes to the value stored beside it",
			mpc.ErrManifestMismatch, stored.VaultID)
	}

	if stored.Manifest.VaultHash != hash {
		return none, fmt.Errorf("%w: account %s names a vault this signer did not accept",
			mpc.ErrManifestMismatch, stored.AccountID)
	}

	return holder.Manifest, nil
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
) (*account.Material, *secretbuf.Buf, error) {
	material, err := e.bindings.Material(ctx, adopted.AccountID, adopted.KeyEpoch)
	if err != nil {
		return nil, nil, fmt.Errorf("reading this signer's share: %w", err)
	}

	if material == nil {
		return nil, nil, fmt.Errorf("%w: this signer holds no key material for account %s epoch %d",
			mpc.ErrMaterialUnusable, adopted.AccountID, adopted.KeyEpoch)
	}

	if !material.State.UsableFor(kind) {
		return nil, nil, fmt.Errorf(
			"%w: the key material of account %s epoch %d is %s and may not be used by a %s attempt",
			mpc.ErrMaterialUnusable, adopted.AccountID, adopted.KeyEpoch, material.State, kind)
	}

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the sealed share of account %s: %w", adopted.AccountID, err)
	}

	plaintext, err := e.custody.Open(ctx, materialBinding(material), sealed)
	if err != nil {
		return nil, nil, fmt.Errorf("opening the key material of account %s: %w", adopted.AccountID, err)
	}

	return material, plaintext, nil
}
