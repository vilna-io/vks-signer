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
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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
// the stored one, or one signed now and stored: of origin carried for role
// kept, and of origin restored for a new holder whose account holds a share
// an acceptance attests on the try's seat (attestHeld). Any other new
// holder's try without one answers nothing. A reason is a refusal the error
// frame answers; the try stays stored.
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
	case stored.Role == transfer.RoleKept:
		return t.attestCarried(ctx, *stored)
	}

	share, held, err := t.attestedShare(ctx, *stored, t.restores.Restored)
	if err != nil || !held {
		return nil, "", err
	}

	return t.attestHeld(ctx, *stored, *share)
}

// attestedShare is the account's held share when an acceptance attests
// it and it serves try's seat, read with read; false otherwise.
func (*Transfers) attestedShare(
	ctx context.Context,
	try transfer.Try,
	read func(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error),
) (*transfer.RestoredShare, bool, error) {
	share, found, err := read(ctx, try.AccountID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account's held share")
	}

	if !found || !share.Attested() || !share.Serves(try) {
		return nil, false, nil
	}

	return share, true, nil
}

// attestHeld signs, outside any unit, a new holder's key attestation of
// try, which holds none, from share, the share an acceptance attests on the
// try's seat, and stores it: of origin restored, with the share's own
// public share and the key and address of the try's base. The node never
// replaces an attested share, so the manifest is answered at once. Nothing
// is opened. The try's base can be a later certificate than the one the
// share was attested under, so before anything is signed the
// share's own public share is compared with the one a second-layout base
// records for the seat (recordedShare): another one, or none, is
// share_attested and nothing is signed. A first-layout base records none
// and is not compared.
func (t *Transfers) attestHeld(
	ctx context.Context, stored transfer.Try, share transfer.RestoredShare,
) (*transfer.Signed, transfer.Reason, error) {
	self, err := t.signer.Metadata(ctx)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the node's identity")
	}

	base, reason, err := t.lookHeld(ctx, stored, self)
	if err != nil || reason != "" {
		return nil, reason, err
	}

	if expected, recorded := recordedShare(base, stored.OwnSeat); !recorded ||
		(expected != nil && !bytes.Equal(expected, share.OwnPublicShare)) {
		return nil, transfer.ReasonShareAttested, nil
	}

	now := t.now()

	//nolint:exhaustruct_v5 // the custodian sets the version, the signer, the identity key and the signature.
	signed, err := t.custody.SignKeyAttestation(ctx, artifacts.KeyAttestation{
		AccountID:           stored.AccountID.UUID(),
		AccountManifestHash: stored.ManifestHash,
		KeyEpoch:            stored.KeyEpoch,
		AttemptID:           stored.AttemptID.UUID(),
		PublicKey:           base.PublicKey,
		Address:             base.Address,
		Seat:                stored.OwnSeat,
		OwnPublicShare:      bytes.Clone(share.OwnPublicShare),
		Origin:              artifacts.KeyOriginRestored,
		BaseCertificateHash: stored.BaseCertificateHash,
		CreatedAtUnixMs:     now.UnixMilli(),
	})
	if err != nil {
		return nil, "", werr.Wrapf(err, "signing the key attestation")
	}

	return t.storeKeyAttestation(ctx, stored, self, signedOf(signed), keyFact{
		origin: artifacts.KeyOriginRestored, share: share.OwnPublicShare,
	})
}

// lookHeld judges, in one consistent read, the node's standing in the try
// (version_moved, expired) and is the try's base, read from
// the node's history by the try's base hash; base_moved when the history
// holds none.
func (t *Transfers) lookHeld(
	ctx context.Context, try transfer.Try, self domainsigner.Identity,
) (*artifacts.AccountCertificate, transfer.Reason, error) {
	var (
		base   *artifacts.AccountCertificate
		reason transfer.Reason
	)

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		memory, err := t.versions.LoadMemory(ctx, try.VaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the try's vault")
		}

		if _, reason = tryStanding(memory, try, self.SignerID, t.now()); reason != "" {
			return nil
		}

		base, reason, err = t.triedBase(ctx, try)

		return err
	})
	if err != nil {
		return nil, "", werr.Wrapf(err, "judging the key attestation")
	}

	return base, reason, nil
}

// triedBase is the try's base certificate, read from the node's history by
// the try's base hash; base_moved when the history holds none.
func (t *Transfers) triedBase(
	ctx context.Context, try transfer.Try,
) (*artifacts.AccountCertificate, transfer.Reason, error) {
	history, found, err := t.histories.ByHash(ctx, try.AccountID, try.BaseCertificateHash)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the try's base from the account history")
	}

	if !found {
		return nil, transfer.ReasonBaseMoved, nil
	}

	base, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || base.Hash() != try.BaseCertificateHash {
		return nil, "", werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	return base, "", nil
}

// keyFact is what a key attestation states beside the try's values: its
// origin and the own public share it attests.
type keyFact struct {
	origin artifacts.KeyOrigin
	share  []byte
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

	return t.storeKeyAttestation(ctx, stored, self, signedOf(signed), keyFact{
		origin: artifacts.KeyOriginCarried, share: share,
	})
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
// node's standing in the try (version_moved, expired) and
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

// storeKeyAttestation is the unit that stores a key attestation signed
// outside it: it takes the vault row and then the try row, and answers
// try_gone when the try is no longer the one signed for. A key attestation
// stored meanwhile is the answer, and nothing is stored. Otherwise what the
// attestation stands on is judged again on what the unit reads -- for one of
// origin carried the standing and the base, for one of origin restored the
// standing and, under its row lock, the attested share it was signed from --
// and the attestation and its event are stored; the answer is read back
// from the try row.
func (t *Transfers) storeKeyAttestation(
	ctx context.Context, try transfer.Try, self domainsigner.Identity, signed transfer.Signed, fact keyFact,
) (*transfer.Signed, transfer.Reason, error) {
	var (
		answer *transfer.Signed
		reason transfer.Reason
	)

	err := inVaultUnit(ctx, t.manager, t.vaults, t.versions, try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			answer, reason, unitErr = t.keyAttestationLocked(ctx, try, self, signed, fact, memory)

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
	fact keyFact,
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

	stands, reason, err := t.judgeAttested(ctx, *locked, self, fact, memory)
	if err != nil || reason != "" || !stands {
		return nil, reason, err
	}

	err = t.putKeyAttestation(ctx, try, signed, fact)
	if err != nil {
		return nil, "", err
	}

	back, err := t.keyAttestationBack(ctx, try)

	return back, "", err
}

// recordedShare is the own public share a second-layout base records for
// the seat, which a held share must have; nil for a first-layout base, which
// records none. False when a second-layout base records none for the seat.
func recordedShare(base *artifacts.AccountCertificate, seat string) ([]byte, bool) {
	if base.Version != artifacts.AccountCertificateVersion2 {
		return nil, true
	}

	index := slices.IndexFunc(base.KeyAttestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation != nil && attestation.Seat == seat
	})
	if index < 0 {
		return nil, false
	}

	return bytes.Clone(base.KeyAttestations[index].OwnPublicShare), true
}

// judgeAttested judges again, in the storing unit, what a key attestation of
// fact stands on. Of origin carried: the node's standing and the base
// (judgeKept). Of origin restored: the node's standing, then the account's
// restored share under its row lock, after the try row's, which must still
// be attested, serve the try's seat and have the own public share signed
// for; false, and nothing is stored or answered, when it does not. The
// node never replaces an attested share, so that is defence only.
func (t *Transfers) judgeAttested(
	ctx context.Context, try transfer.Try, self domainsigner.Identity, fact keyFact, memory vault.Memory,
) (bool, transfer.Reason, error) {
	if fact.origin == artifacts.KeyOriginCarried {
		_, reason, err := t.judgeKept(ctx, try, self, memory)

		return err == nil && reason == "", reason, err
	}

	if _, reason := tryStanding(memory, try, self.SignerID, t.now()); reason != "" {
		return false, reason, nil
	}

	share, held, err := t.attestedShare(ctx, try, t.restores.LockRestored)
	if err != nil || !held {
		return false, "", err
	}

	return bytes.Equal(share.OwnPublicShare, fact.share), "", nil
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
// audit chain once per fact: filed under the account in the vault when the
// node holds the account row, as a kept holder does, under the vault
// otherwise. fact is the attestation's origin and the own public share it
// attests, cached already for origin carried.
func (t *Transfers) putKeyAttestation(
	ctx context.Context, try transfer.Try, signed transfer.Signed, fact keyFact,
) error {
	now := t.now()

	attested, err := t.tries.AttestKey(ctx, try.AccountID, try.KeyEpoch, try.AttemptID, signed, now)
	if err != nil {
		return werr.Wrapf(err, "storing the key attestation")
	}

	if !attested {
		return werr.Wrapf(errorz.StorageFailure, "a key attestation the try row lock showed absent was not stored")
	}

	held, err := t.heldAccount(ctx, try.AccountID)
	if err != nil {
		return err
	}

	subject := audit.VaultSubject(try.VaultID)
	if held != nil {
		subject = audit.AccountInVault(try.VaultID, try.AccountID)
	}

	_, err = t.auditor.AppendIfAbsent(ctx, subject, audit.EventTypeTransferKeyAttested, KeyAttestedKey(KeyAttested{
		AccountID: try.AccountID, TargetHash: try.TargetHash, Seat: try.OwnSeat,
		Origin: fact.origin, OwnPublicShare: fact.share, BaseCertificateHash: try.BaseCertificateHash,
	}), now)
	if err != nil {
		return werr.Wrapf(err, "recording the key attestation")
	}

	return nil
}
