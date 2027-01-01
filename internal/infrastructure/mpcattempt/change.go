package mpcattempt

import (
	"bytes"
	"context"
	"math"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// RunChange runs this signer's side of one admitted change of access and
// returns what it produced: the new share, sealed and pending, and the key
// attestation of it. It writes nothing; the caller stores both, or neither.
//
// Every input is the node's own (mpc.ChangeRun): T comes from the run's
// stored request and the attempt id from its row, and nothing else of any
// frame reaches the library. In order:
//
//  1. the run is checked against what it runs under: a change run of the
//     manifest's account at the manifest's key epoch, above the base's, the
//     manifest naming NewVersion and the base standing in OldVersion;
//  2. NewVersion must still be the node's current final version of its vault
//     (else mpc.ErrVersionLeft), the suite one this build runs, and the
//     node seated in NewVersion's vault with none of NewVersion's
//     participants known to be removed;
//  3. the roster is NewVersion's participants ascending by id bytes
//     (rosterOrder);
//  4. a holder that stays opens its active share at the base's key epoch and
//     zeroes it however the run ends; a holder new to the account opens
//     none;
//  5. the run is registered in the relay under its own binding -- its
//     attempt, account, manifest hash, key epoch, suite and kind change --
//     after its roster was resolved and verified, so an envelope of any
//     other run never reaches this run's library call;
//  6. the backend runs the change, and the new plaintext share is zeroed
//     however this returns;
//  7. the new share's public key must equal the base certificate's, for
//     every role (else mpc.ErrPublicKeyMismatch, and nothing is sealed or
//     signed);
//  8. the new share is sealed under the run's account, key epoch and suite,
//     and the key attestation is built, signed through the Attestor and
//     verified under the suite's key profile.
//
// Quiesce runs before this returns and Release is returned to the caller, as
// RunDKG does.
func (e *Execution) RunChange(ctx context.Context, request mpc.ChangeRun) (mpc.ChangeResult, func(), error) {
	var none mpc.ChangeResult

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading this signer's identity")
	}

	prepared, err := e.prepareChange(ctx, request, self.SignerID)
	if err != nil {
		return none, nil, err
	}

	old, err := e.oldShare(ctx, request)
	if err != nil {
		return none, nil, err
	}

	// The old share is this function's from here on, however it returns; a
	// holder new to the account holds none, and zeroing none does nothing.
	defer old.Zero()

	opened, err := e.attempt(ctx, request.Attempt, prepared.committed, prepared.session, account.AttemptKindChange)
	if err != nil {
		return none, nil, err
	}

	defer opened.Quiesce()

	release := opened.Release

	result, err := e.backend.ChangeAccess(opened.Context, mpc.ChangeAccessRequest{
		Self:       self.SignerID,
		Roster:     prepared.roster,
		Quorum:     request.Quorum,
		OldVersion: request.OldVersion,
		NewVersion: request.NewVersion,
		Suite:      prepared.descriptor.Suite,
	}, old, opened.Transport)
	if err != nil {
		return none, release, werr.Wrapf(err, "running the change of access")
	}

	defer result.Material.Zero()

	if !bytes.Equal(result.PublicKey, request.Base.PublicKey) {
		return none, release, werr.Wrapf(mpc.ErrPublicKeyMismatch,
			"the new share of account %s answers to another key than the base certificate", request.Attempt.AccountID)
	}

	kept, err := e.keepChange(opened.Context, self, request, prepared, result)
	if err != nil {
		return none, release, err
	}

	return kept, release, nil
}

// preparedChange is what a change run runs in, as the node checked it before
// it opens any share: the commitment, the suite it runs, the roster, the
// admitted session and this signer's seat in the new version.
type preparedChange struct {
	committed  commitment
	descriptor mpc.Descriptor
	roster     []ids.SignerID
	session    admittedSession
	seat       string
}

// prepareChange checks a run and what it runs under, steps 1 to 3 of
// RunChange.
func (e *Execution) prepareChange(
	ctx context.Context, request mpc.ChangeRun, self ids.SignerID,
) (preparedChange, error) {
	var none preparedChange

	committed, err := e.changeUnder(ctx, request)
	if err != nil {
		return none, err
	}

	descriptor, err := e.runnable(committed.account.Suite)
	if err != nil {
		return none, err
	}

	roster, err := rosterOrder(committed.vault)
	if err != nil {
		return none, err
	}

	session, err := e.admitSession(ctx, committed, roster)
	if err != nil {
		return none, err
	}

	seat, err := seatOf(committed, self)
	if err != nil {
		return none, err
	}

	return preparedChange{
		committed: committed, descriptor: descriptor, roster: roster, session: session, seat: seat,
	}, nil
}

// keepChange seals the new share and signs its key attestation. The
// plaintext stays the caller's to zero.
func (e *Execution) keepChange(
	ctx context.Context,
	self domainsigner.Identity,
	request mpc.ChangeRun,
	prepared preparedChange,
	result mpc.ChangeAccessResult,
) (mpc.ChangeResult, error) {
	var none mpc.ChangeResult

	material, err := e.seal(ctx, request.Attempt, prepared.descriptor, sealing{
		plaintext:      result.Material,
		publicKey:      request.Base.PublicKey,
		ownPublicShare: result.OwnPublicShare,
	})
	if err != nil {
		return none, err
	}

	//nolint:exhaustruct_v5 // the custodian sets the version, the identity key and the signature.
	attestation := artifacts.KeyAttestation{
		AccountID:           request.Attempt.AccountID.UUID(),
		AccountManifestHash: prepared.committed.accountManifestHash,
		KeyEpoch:            uint64(request.Attempt.KeyEpoch),
		AttemptID:           request.Attempt.AttemptID.UUID(),
		PublicKey:           request.Base.PublicKey,
		Address:             request.Base.Address,
		SignerID:            self.SignerID.UUID(),
		Seat:                prepared.seat,
		OwnPublicShare:      result.OwnPublicShare,
		LibrarySessionID:    result.LibrarySessionID,
		BaseCertificateHash: request.Base.Hash(),
		CreatedAtUnixMs:     e.now().UnixMilli(),
	}

	signed, err := e.identity.SignKeyAttestation(ctx, attestation)
	if err != nil {
		return none, werr.Wrapf(err, "signing the key attestation of the new share")
	}

	err = verifiedAttestation(signed, self.IdentityPublicKey, prepared.committed.account.Suite)
	if err != nil {
		return none, err
	}

	return mpc.ChangeResult{Attestation: signed, Material: material}, nil
}

// changeUnder checks a change run against what it runs under and reads the
// commitment it runs in: the new version, its vault and the run's manifest.
// Every mismatch is mpc.ErrManifestMismatch, a new version that is not the
// node's current final one mpc.ErrVersionLeft.
func (e *Execution) changeUnder(ctx context.Context, request mpc.ChangeRun) (commitment, error) {
	var none commitment

	err := changeShape(request)
	if err != nil {
		return none, err
	}

	vaultID := ids.VaultID(request.NewVersion.VaultID)

	current, isCurrent, err := e.bindings.CurrentFinal(ctx, vaultID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the current version of the vault this change runs in")
	}

	if !vault.AdmitsKeyGeneration(current, isCurrent, request.NewVersion.Hash()) {
		return none, werr.Wrapf(mpc.ErrVersionLeft,
			"the version the change of account %s runs under is not this signer's current one",
			request.Attempt.AccountID)
	}

	return commitment{
		vaultID:             vaultID,
		vault:               request.NewVersion,
		account:             *request.Manifest,
		accountManifestHash: request.Manifest.Hash(),
	}, nil
}

// changeShape holds when the run, its manifest, its base and its two versions
// describe one change: a change run of the manifest's account at the
// manifest's key epoch, above the base's key epoch, of the base's account
// (changeEpochs); the manifest naming NewVersion and the base standing in
// OldVersion, one vault.
func changeShape(request mpc.ChangeRun) error {
	run, manifest, base := request.Attempt, request.Manifest, request.Base
	if run == nil || manifest == nil || base == nil {
		return werr.Wrapf(mpc.ErrManifestMismatch, "a change run without its row, manifest or base")
	}

	if run.Kind != account.AttemptKindChange {
		return werr.Wrapf(mpc.ErrManifestMismatch, "attempt %s is a %s run, not a change", run.AttemptID, run.Kind)
	}

	err := changeEpochs(run, manifest, base)
	if err != nil {
		return err
	}

	sameVault := request.OldVersion.VaultID == request.NewVersion.VaultID
	if !sameVault || manifest.VaultHash != request.NewVersion.Hash() || base.VaultHash != request.OldVersion.Hash() {
		return werr.Wrapf(mpc.ErrManifestMismatch, "run %s names versions its manifest and base do not stand in",
			run.AttemptID)
	}

	return nil
}

// changeEpochs holds when the manifest and the base are of the run's
// account, the manifest at the run's key epoch and the base below it.
func changeEpochs(run *account.Attempt, manifest *artifacts.AccountManifest, base *artifacts.AccountCertificate) error {
	if ids.AccountID(manifest.AccountID) != run.AccountID || ids.AccountID(base.AccountID) != run.AccountID {
		return werr.Wrapf(mpc.ErrManifestMismatch, "the manifest or the base of run %s is of another account",
			run.AttemptID)
	}

	below := base.KeyEpoch < manifest.KeyEpoch && base.KeyEpoch <= math.MaxInt64
	if !below || run.KeyEpoch < 0 || manifest.KeyEpoch != uint64(run.KeyEpoch) {
		return werr.Wrapf(mpc.ErrManifestMismatch, "run %s is at key epoch %d over a base at %d",
			run.AttemptID, run.KeyEpoch, base.KeyEpoch)
	}

	return nil
}

// oldShare opens the share a holder that stays passes to the run: its active
// share of the account at the base's key epoch, sealed under the manifest's
// suite. A holder new to the account passes none. The plaintext is the
// caller's to zero.
func (e *Execution) oldShare(ctx context.Context, request mpc.ChangeRun) (*secret.Buf, error) {
	if !request.Stays {
		return nil, nil //nolint:nilnil // a holder new to the account holds no old share.
	}

	accountID := request.Attempt.AccountID
	baseKeyEpoch := int64(request.Base.KeyEpoch)

	material, held, err := e.bindings.Material(ctx, accountID, baseKeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's share at the base key epoch")
	}

	if !held || material.State != account.MaterialStateActive {
		return nil, werr.Wrapf(mpc.ErrMaterialUnusable,
			"this signer holds no active share of account %s at key epoch %d", accountID, baseKeyEpoch)
	}

	if material.Suite != request.Manifest.Suite {
		return nil, werr.Wrapf(mpc.ErrManifestMismatch,
			"the share of account %s at key epoch %d is of suite %s, the change runs %s",
			accountID, baseKeyEpoch, material.Suite, request.Manifest.Suite)
	}

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the sealed share of account %s", accountID)
	}

	plaintext, err := e.custody.Open(ctx, materialBinding(material), sealed)
	if err != nil {
		return nil, werr.Wrapf(err, "opening the share of account %s at the base key epoch", accountID)
	}

	return plaintext, nil
}
