package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Announcements is the signer process's half of this package: what a Hub
// control announcement about a vault commits.
//
// It is a second type beside Service rather than more methods on it because
// the two answer to different processes — Service serves the manager's HTTP
// reads and decisions, this serves the Hub session — and the ingress needs
// reads the manager's surface has no use for.
//
// Kind: worker-facing surface.
type Announcements struct {
	manager  Manager
	repo     AnnouncementRepository
	auditor  AuditAppender
	identity AnnouncementIdentity
	now      func() time.Time
}

// AnnouncementRepository is the vaults table as the announcement ingress uses
// it: a manifest by its hash, and the insert that adopts a new one.
type AnnouncementRepository interface {
	// Insert reports whether it inserted a row. False means the vault id or the
	// vault hash is taken, and the caller reads both back.
	Insert(ctx context.Context, value *vault.Vault) (bool, error)
	GetByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
	GetByVaultHash(ctx context.Context, vaultHash string) (*vault.Vault, bool, error)
}

// AuditAppender writes one link of the append-only chain inside the caller's
// transaction. It opens no transaction of its own, which is what lets an
// adoption and its evidence commit or roll back together.
type AuditAppender interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// AnnouncementIdentity is the public half of this signer's identity: who it
// is, and nothing it can sign with. An announcement checks the roster against
// it and signs nothing.
type AnnouncementIdentity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

func NewAnnouncements(
	manager Manager,
	repo AnnouncementRepository,
	auditor AuditAppender,
	identity AnnouncementIdentity,
	now func() time.Time,
) *Announcements {
	return &Announcements{manager: manager, repo: repo, auditor: auditor, identity: identity, now: now}
}

// Announce persists a vault manifest and its audit event in one transaction.
// Identical redelivery returns the existing row without another audit append;
// reusing the vault identifier with different canonical bytes is a security
// failure. The existing manager decision is preserved.
func (a *Announcements) Announce(
	ctx context.Context,
	manifest artifacts.VaultManifest,
) (*vault.Vault, error) {
	var value *vault.Vault

	err := a.manager.Do(ctx, func(ctx context.Context) error {
		persisted, inserted, persistErr := a.persistManifest(ctx, manifest)
		if persistErr != nil {
			return persistErr
		}

		value = persisted

		if !inserted {
			return nil
		}

		_, appendErr := a.auditor.Append(
			ctx,
			audit.VaultSubject(persisted.VaultID),
			audit.EventTypeVaultInvited,
			persisted.VaultHash,
			a.now(),
		)
		if appendErr != nil {
			return werr.Wrapf(appendErr, "recording the received vault")
		}

		return nil
	})
	if err != nil {
		return nil, werr.Wrapf(err, "receiving the announced vault")
	}

	return value, nil
}

// persistManifest adopts one Hub-announced manifest, idempotently.
//
// A manifest this signer already holds is answered by the stored row before
// any gate runs: a Hub reconciliation pass re-announces every due vault, and
// a vault whose window has since closed is still this signer's vault — the
// row is the fact, and convergence is what the resend path reads.
//
// The gates below the find apply only to a manifest this signer has never
// stored, which is also the only path that can write.
func (a *Announcements) persistManifest(
	ctx context.Context,
	manifest artifacts.VaultManifest,
) (*vault.Vault, bool, error) {
	existing, err := a.findMatchingManifest(ctx, manifest)
	if err != nil || existing != nil {
		return existing, false, err
	}

	gateErr := a.gateManifest(ctx, manifest)
	if gateErr != nil {
		return nil, false, gateErr
	}

	now := a.now()
	candidate, err := vault.NewVault(vault.Params{
		VaultID:   ids.VaultID(manifest.VaultID),
		Manifest:  manifest,
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(),
	}, now)
	if err != nil {
		return nil, false, werr.Wrapf(err, "adopting the announced vault")
	}

	inserted, err := a.repo.Insert(ctx, candidate)
	if err != nil {
		return nil, false, werr.Wrapf(err, "inserting vault")
	}
	if inserted {
		return candidate.Clone(), true, nil
	}

	err = a.settleLostInsert(ctx, candidate)
	if err != nil {
		return nil, false, err
	}

	existing, err = a.findMatchingManifest(ctx, manifest)
	if err != nil {
		return nil, false, werr.Wrapf(err, "finding concurrently inserted vault manifest")
	}
	if existing == nil {
		return nil, false, werr.Wrapf(errorz.StorageFailure, "vault insert did not return a persisted manifest")
	}

	return existing, false, nil
}

// settleLostInsert settles a vault insert that matched nothing. It returns nil
// when the row that took the key is this manifest's own: a Hub re-announcing the
// very same manifest is an ordinary event, and the caller answers from the row.
//
// Two keys can have refused the insert: the vault id, reused with a different
// manifest, and the vault hash, held by a different vault. Both are the Hub
// contradicting itself and are refused as a conflict, which the announce path
// classifies by that identity; a row nobody can read under either key is a
// storage failure.
func (a *Announcements) settleLostInsert(ctx context.Context, candidate *vault.Vault) error {
	existing, found, err := a.repo.GetByVaultID(ctx, candidate.VaultID)
	if err != nil {
		return werr.Wrapf(err, "reading the vault that took the identifier")
	}

	if found {
		return settledByID(existing, candidate)
	}

	existing, found, err = a.repo.GetByVaultHash(ctx, candidate.VaultHash)
	if err != nil {
		return werr.Wrapf(err, "reading the vault that took the hash")
	}

	if found && existing.SameManifest(candidate) {
		return nil
	}

	if found {
		return werr.Wrapf(errorz.VaultImmutableMismatch, "vault hash was reused by a different manifest")
	}

	return werr.Wrapf(errorz.StorageFailure, "vault insert conflicted with a row no longer readable")
}

// settledByID settles a vault insert the vault id refused: nil when the row
// is this manifest's own, a conflict otherwise.
func settledByID(existing, candidate *vault.Vault) error {
	switch {
	case existing.State == vault.StateJoining:
		return joiningRefusal()
	case existing.SameImmutableInput(candidate):
		return nil
	default:
		return werr.Wrapf(errorz.VaultImmutableMismatch, "vault id was reused with different immutable input")
	}
}

// joiningRefusal refuses a first version announced for a vault the node is
// joining through a later version. The row holds the first version of the
// lineage the node joins through, not a vault of the node's, so it is never
// answered as one; the refusal is the conflict the announce path records,
// marked so that its record names no vault: nothing that cannot be deleted
// may name a vault whose managers have not decided.
func joiningRefusal() error {
	return werr.Wrapf(errors.Join(errorz.VaultImmutableMismatch, vault.ErrVaultJoining),
		"the vault id names a vault this signer is joining through a later version")
}

// findMatchingManifest answers the vault a manifest's hash names, or nil.
// SameManifest is compared rather than trusted: the find is by hash, so a
// row that matches the hash but not the bytes would be a collision survivor
// rather than this vault, and the announce path classifies it as a conflict.
func (a *Announcements) findMatchingManifest(
	ctx context.Context,
	manifest artifacts.VaultManifest,
) (*vault.Vault, error) {
	existing, found, err := a.repo.GetByVaultHash(ctx, manifest.Hash())
	if err != nil {
		return nil, werr.Wrapf(err, "finding vault manifest")
	}
	if found && existing.State == vault.StateJoining {
		return nil, joiningRefusal()
	}
	if found && !existing.HoldsManifest(manifest) {
		// workers/announcementresponder's Announce escape path (conflicting()) classifies
		// this refusal via errors.Is against errorz.VaultImmutableMismatch
		// to separate a conflict from a retryable fault.
		return nil, werr.Wrapf(
			errorz.VaultImmutableMismatch,
			"vault manifest hash conflicts with persisted immutable input",
		)
	}

	return existing.Clone(), nil
}

// gateManifest validates a new manifest before storage: the form of a first
// version, core structure, a signable access rule (len(required) + K >= 2),
// this signer's identity and key fingerprints in the roster, then expiry
// against the wall clock.
//
// Existing rows are returned before these checks so identical redelivery after
// expiry still receives the committed state.
//
// A vault's first version is of the first layout, or a created version of
// the second, which names seats (vault.IsFirstVersion); the seats are inside
// the manifest the row keeps. Any other version of the second layout follows
// a version before it, and announced here would be taken for the first
// version of a vault never seen. The signer process routes a later version
// to Versions.Invited instead, so one that reaches this gate is refused.
func (a *Announcements) gateManifest(ctx context.Context, manifest artifacts.VaultManifest) error {
	if !vault.IsFirstVersion(manifest) {
		return werr.Wrapf(errorz.VaultManifestInvalid, "the announced vault manifest is not a first version")
	}

	err := manifest.Validate()
	if err != nil {
		return werr.Wrapf(
			errors.Join(errorz.VaultManifestInvalid, err),
			"the announced vault manifest is malformed",
		)
	}

	rule := manifest.AccessRule
	if len(rule.Required)+rule.Threshold < mpc.MinSigningQuorum {
		return werr.Wrapf(errorz.VaultAccessRuleInvalid, "the announced vault's access rule cannot sign")
	}

	metadata, err := a.identity.Metadata(ctx)
	if err != nil {
		return werr.Wrapf(err, "reading signer identity for the announced vault")
	}

	err = enrolled(manifest.Participants, metadata)
	if err != nil {
		return err
	}

	windowEnd := time.UnixMilli(manifest.ExpiresAtUnixMs).UTC()
	if !a.now().Before(windowEnd) {
		return werr.Wrapf(errorz.VaultExpired, "the announced vault's window has closed")
	}

	return nil
}

// enrolled reports whether the roster names this signer AS THIS SIGNER: the
// entry carrying its id must pin the fingerprints of the two public keys this
// signer actually holds.
//
// The id alone is not enough, and the gap is not theoretical. A vault manifest
// is the untrusted hub's word, and its participant entries are what every peer
// resolves keys from: they seal envelopes to the encryption fingerprint and
// verify attestations against the identity one (vks-core's certificate check
// 9). An entry naming this signer beside a stranger's fingerprints therefore
// enrols a party that cannot receive a single envelope and whose attestations
// verify against nobody — a vault that can never produce an account, stored
// here as if it could, with this signer's own decision on it.
//
// The scan stays linear and unsorted although Validate requires a sorted
// roster: correctness here must not lean on a property of untrusted input that
// a later validation change could drop.
func enrolled(participants []artifacts.Participant, metadata domainsigner.Identity) error {
	signerID := metadata.SignerID.UUID()

	for _, participant := range participants {
		if participant.SignerID != signerID {
			continue
		}

		// Neither side's fingerprint is echoed. Both are public, so this is not
		// secrecy: the manifest's half is unbounded input from an untrusted
		// hub, and an operator acts on WHICH key disagreed, not on its digest.
		if participant.IdentityKeyFingerprint != metadata.IdentityFingerprint {
			return werr.Wrapf(
				errorz.VaultNotParticipant,
				"the announced vault enrols this signer under another identity key",
			)
		}

		if participant.EncryptionKeyFingerprint != metadata.EncryptionFingerprint {
			return werr.Wrapf(
				errorz.VaultNotParticipant,
				"the announced vault enrols this signer under another encryption key",
			)
		}

		return nil
	}

	return werr.Wrapf(errorz.VaultNotParticipant, "this signer is not in the announced vault's roster")
}
