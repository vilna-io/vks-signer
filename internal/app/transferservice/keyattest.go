package transferservice

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// keptBase is what a kept holder's key attestation stands on, as the node's
// own rows give it: the account row, its active certificate, which is the
// try's base, and the share of the base's key epoch, active and answering
// the base's key.
type keptBase struct {
	held     *account.Account
	base     *artifacts.AccountCertificate
	material *account.Material
}

// keyAttestation is the try's key attestation for the manifest door:
// the stored one, or, for role kept, one signed now and stored. A new
// holder's try without one answers nothing: its key attestation is signed
// with its restored share, never here. A reason is a refusal the error frame
// answers; the try stays stored.
//
// For role kept it reads the try back by its attempt, judges the node's
// standing in it and the base in one consistent read, reads the own public
// share and caches it in a unit of its own when it did not come from the
// cache, signs the attestation outside any unit and stores it in a unit of
// its own: the vault row, then the try row, judged again on what the unit
// reads, then the audit chain. No share is opened before the checks against
// the node's own rows passed.
func (t *Transfers) keyAttestation(ctx context.Context, try transfer.Try) (*transfer.Signed, transfer.Reason, error) {
	stored, found, err := t.tries.TryByAttempt(ctx, try.AttemptID)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the try back")
	}

	switch {
	case !found || !sameTry(*stored, try):
		return nil, transfer.ReasonTryGone, nil
	case stored.KeyAttestation != nil:
		return stored.KeyAttestation, "", nil
	case stored.Role != transfer.RoleKept:
		return nil, "", nil
	default:
		return t.attestCarried(ctx, *stored)
	}
}

// attestCarried signs a kept holder's key attestation of try, which holds
// none, outside any unit, and stores it.
func (t *Transfers) attestCarried(ctx context.Context, stored transfer.Try) (*transfer.Signed, transfer.Reason, error) {
	self, err := t.signer.Metadata(ctx)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the node's identity")
	}

	ground, reason, err := t.lookKept(ctx, stored, self)
	if err != nil || reason != "" {
		return nil, reason, err
	}

	share, read, err := t.ownPublicShare(ctx, ground.material, ground.base, stored.OwnSeat, self)
	if err != nil {
		return nil, "", err
	}

	if read {
		reason, err = t.cacheOwnShare(ctx, ground.material, share)
		if err != nil || reason != "" {
			return nil, reason, err
		}
	}

	now := t.now()

	//nolint:exhaustruct_v5 // the custodian sets the version, the signer, the identity key and the signature.
	signed, err := t.custody.SignKeyAttestation(ctx, artifacts.KeyAttestation{
		AccountID:           stored.AccountID.UUID(),
		AccountManifestHash: stored.ManifestHash,
		KeyEpoch:            stored.KeyEpoch,
		AttemptID:           stored.AttemptID.UUID(),
		PublicKey:           ground.base.PublicKey,
		Address:             ground.base.Address,
		Seat:                stored.OwnSeat,
		OwnPublicShare:      share,
		Origin:              artifacts.KeyOriginCarried,
		BaseCertificateHash: stored.BaseCertificateHash,
		CreatedAtUnixMs:     now.UnixMilli(),
	})
	if err != nil {
		return nil, "", werr.Wrapf(err, "signing the key attestation")
	}

	return t.storeKeyAttestation(ctx, stored, self, signedOf(signed), share)
}

// sameTry reports whether stored is the try admitted: the same account, key
// epoch, attempt and manifest.
func sameTry(stored, admitted transfer.Try) bool {
	return stored.AccountID == admitted.AccountID && stored.KeyEpoch == admitted.KeyEpoch &&
		stored.AttemptID == admitted.AttemptID && stored.ManifestHash == admitted.ManifestHash
}

// lookKept judges, in one consistent read, the node's standing in the try
// and the base a kept holder's key attestation stands on.
func (t *Transfers) lookKept(
	ctx context.Context, try transfer.Try, self domainsigner.Identity,
) (keptBase, transfer.Reason, error) {
	var (
		ground keptBase
		reason transfer.Reason
	)

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		memory, err := t.versions.LoadMemory(ctx, try.VaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the try's vault")
		}

		ground, reason, err = t.judgeKept(ctx, try, self, memory)

		return err
	})
	if err != nil {
		return keptBase{}, "", werr.Wrapf(err, "judging the key attestation")
	}

	return ground, reason, nil
}

// judgeKept judges, on memory and the rows the open unit or read gives, the
// node's standing in the try (restored_vault, version_moved, expired) and
// then the base: the account row must be active on the try's base
// certificate and key epoch, and the share of that epoch active and
// answering the base's key, else base_moved.
func (t *Transfers) judgeKept(
	ctx context.Context, try transfer.Try, self domainsigner.Identity, memory vault.Memory,
) (keptBase, transfer.Reason, error) {
	var none keptBase

	if _, reason := tryStanding(memory, try, self.SignerID, t.now()); reason != "" {
		return none, reason, nil
	}

	held, err := t.heldAccount(ctx, try.AccountID)
	if err != nil {
		return none, "", err
	}

	if !heldOnBase(held, try) {
		return none, transfer.ReasonBaseMoved, nil
	}

	base, err := t.activeCertificate(ctx, held)
	if err != nil {
		return none, "", err
	}

	material, found, err := t.materials.GetByAccountIDAndKeyEpoch(ctx, try.AccountID, held.KeyEpoch)
	if err != nil {
		return none, "", werr.Wrapf(err, "reading the base's share")
	}

	if !found || material.State != account.MaterialStateActive || !bytes.Equal(material.PublicKey, base.PublicKey) {
		return none, transfer.ReasonBaseMoved, nil
	}

	return keptBase{held: held, base: base, material: material}, "", nil
}

// heldOnBase reports whether the account row held, nil when the node holds
// none, is active on the try's base certificate and key epoch.
func heldOnBase(held *account.Account, try transfer.Try) bool {
	if held == nil || held.State != account.StateActive || held.KeyEpoch < 0 ||
		uint64(held.KeyEpoch) != try.BaseKeyEpoch {
		return false
	}

	activeHash, active := held.ActiveCertificateHash.Get()

	return active && account.PrefixedHash(activeHash) == try.BaseCertificateHash
}

// ownPublicShare is the public part of the node's share of material, for
// its seat: the cached value; else, from a second-layout base, the record
// of the seat when it is the node's own statement -- its signer id, its
// seat and its identity key the node's -- which the node signed from this
// share at key generation; else read from the share itself, opened once
// under the row's own binding and zeroed however the read ends. read is set
// when the value did not come from the cache: the caller caches it before
// anything else can end the try, so a later try of the account and epoch
// opens nothing.
func (t *Transfers) ownPublicShare(
	ctx context.Context,
	material *account.Material,
	base *artifacts.AccountCertificate,
	seat string,
	self domainsigner.Identity,
) ([]byte, bool, error) {
	cached, found, err := t.shares.Get(ctx, material.AccountID, material.KeyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the cached own public share")
	}

	if found {
		return cached, false, nil
	}

	if recorded, own := ownRecord(base, seat, self); own {
		return recorded, true, nil
	}

	public, err := t.readOwnShare(ctx, material)

	return public, err == nil, err
}

// cacheOwnShare caches share as the own public share of material's account
// and key epoch, in a unit of its own, as soon as it is read and before the
// attestation is signed or stored: a try ended meanwhile, by its abort or
// its replacement, leaves the value cached, so no later try of the account
// and epoch opens the share again. own_public_shares is a leaf that refers
// only to key_material, so the unit takes no lock of the vault, the try or
// the audit chain and no lock order changes. A share row no longer stored
// is base_moved, and nothing is cached or signed; the signer process
// deletes no key_material row, so this is defence only. A value cached
// already stays as it is.
func (t *Transfers) cacheOwnShare(
	ctx context.Context, material *account.Material, share []byte,
) (transfer.Reason, error) {
	var reason transfer.Reason

	err := t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		_, found, err := t.materials.GetByAccountIDAndKeyEpoch(ctx, material.AccountID, material.KeyEpoch)
		if err != nil {
			return werr.Wrapf(err, "reading the share the own public share belongs to")
		}

		if !found {
			reason = transfer.ReasonBaseMoved

			return nil
		}

		err = t.shares.Put(ctx, material.AccountID, material.KeyEpoch, share, t.now())
		if err != nil {
			return werr.Wrapf(err, "caching the own public share")
		}

		return nil
	})
	if err != nil {
		return "", werr.Wrapf(err, "caching the own public share")
	}

	return reason, nil
}

// readOwnShare reads the public part of the share of material from the
// share itself, opened under the row's own binding and zeroed however the
// read ends.
func (t *Transfers) readOwnShare(ctx context.Context, material *account.Material) ([]byte, error) {
	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the sealed share")
	}

	share, err := t.custody.OpenMaterial(ctx, domainsigner.MaterialBinding{
		AccountID: material.AccountID, KeyEpoch: uint64(material.KeyEpoch),
		Suite: material.Suite, BackendVersion: material.BackendVersion,
	}, sealed)
	defer share.Zero()

	if err != nil {
		return nil, werr.Wrapf(err, "opening the node's share")
	}

	public, err := t.library.OwnPublicShare(ctx, share)

	share.Zero()

	if err != nil {
		return nil, werr.Wrapf(err, "reading the node's own public share")
	}

	return public, nil
}

// ownRecord is the own public share a second-layout base records for seat,
// when that record is the node's own: signed by the node's signer id for
// its seat under its identity key. A record of anyone else is not trusted,
// whatever it says; a first-layout base records none.
func ownRecord(base *artifacts.AccountCertificate, seat string, self domainsigner.Identity) ([]byte, bool) {
	if base.Version != artifacts.AccountCertificateVersion2 {
		return nil, false
	}

	index := slices.IndexFunc(base.KeyAttestations, func(record *artifacts.KeyAttestation) bool {
		return record != nil && record.Seat == seat
	})
	if index < 0 {
		return nil, false
	}

	record := base.KeyAttestations[index]
	if len(record.OwnPublicShare) == 0 || record.SignerID != self.SignerID.UUID() ||
		!bytes.Equal(record.IdentityPublicKey, self.IdentityPublicKey) {
		return nil, false
	}

	return bytes.Clone(record.OwnPublicShare), true
}

// storeKeyAttestation is the unit that stores a kept holder's key
// attestation: it takes the vault row and then the try row, and answers
// try_gone when the try is no longer the one signed for. A key attestation
// stored meanwhile is the answer, and nothing is stored. Otherwise the
// standing and the base are judged again on what the unit reads, and the
// attestation, the cached own public share and the event are stored; the
// answer is read back from the try row.
func (t *Transfers) storeKeyAttestation(
	ctx context.Context, try transfer.Try, self domainsigner.Identity, signed transfer.Signed, share []byte,
) (*transfer.Signed, transfer.Reason, error) {
	var (
		answer *transfer.Signed
		reason transfer.Reason
	)

	err := inVaultUnit(ctx, t.manager, t.vaults, t.versions, try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			answer, reason, unitErr = t.keyAttestationLocked(ctx, try, self, signed, share, memory)

			return unitErr
		})
	if err != nil {
		return nil, "", werr.Wrapf(err, "storing the key attestation")
	}

	return answer, reason, nil
}

// keyAttestationLocked is the body of the key attestation's unit, after the
// vault row lock. A refusal writes nothing, so the unit that ends with it
// commits nothing.
func (t *Transfers) keyAttestationLocked(
	ctx context.Context,
	try transfer.Try,
	self domainsigner.Identity,
	signed transfer.Signed,
	share []byte,
	memory vault.Memory,
) (*transfer.Signed, transfer.Reason, error) {
	locked, found, err := t.tries.LockAccountTry(ctx, try.AccountID)
	if err != nil {
		return nil, "", werr.Wrapf(err, "locking the transfer try")
	}

	switch {
	case !found || !sameTry(*locked, try):
		return nil, transfer.ReasonTryGone, nil
	case locked.KeyAttestation != nil:
		return locked.KeyAttestation, "", nil
	}

	_, reason, err := t.judgeKept(ctx, *locked, self, memory)
	if err != nil || reason != "" {
		return nil, reason, err
	}

	err = t.putKeyAttestation(ctx, try, signed, share)
	if err != nil {
		return nil, "", err
	}

	back, err := t.keyAttestationBack(ctx, try)

	return back, "", err
}

// keyAttestationBack is the try's key attestation, read back from its row.
func (t *Transfers) keyAttestationBack(ctx context.Context, try transfer.Try) (*transfer.Signed, error) {
	back, found, err := t.tries.LockAccountTry(ctx, try.AccountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the key attestation back")
	}

	if !found || back.KeyAttestation == nil || !sameTry(*back, try) {
		return nil, werr.Wrapf(errorz.StorageFailure, "the key attestation stored is not read back")
	}

	return back.KeyAttestation, nil
}

// putKeyAttestation stores try's key attestation and records it on the
// audit chain once per fact, filed under the account in the vault: a kept
// holder holds the account row. share is the own public share it attests,
// cached already.
func (t *Transfers) putKeyAttestation(
	ctx context.Context, try transfer.Try, signed transfer.Signed, share []byte,
) error {
	now := t.now()

	attested, err := t.tries.AttestKey(ctx, try.AccountID, try.KeyEpoch, try.AttemptID, signed, now)
	if err != nil {
		return werr.Wrapf(err, "storing the key attestation")
	}

	if !attested {
		return werr.Wrapf(errorz.StorageFailure, "a key attestation the try row lock showed absent was not stored")
	}

	_, err = t.auditor.AppendIfAbsent(ctx, audit.AccountInVault(try.VaultID, try.AccountID),
		audit.EventTypeTransferKeyAttested, KeyAttestedKey(KeyAttested{
			AccountID: try.AccountID, TargetHash: try.TargetHash, KeyEpoch: try.KeyEpoch, Seat: try.OwnSeat,
			Origin: artifacts.KeyOriginCarried, OwnPublicShare: share, BaseCertificateHash: try.BaseCertificateHash,
		}), now)
	if err != nil {
		return werr.Wrapf(err, "recording the key attestation")
	}

	return nil
}
