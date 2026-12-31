package accountservice

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The two rounds of the certificate flow, and why they are two.
//
// A CertificateAcceptance's CertificateHash is the certificate's own Hash, and
// AccountCertificate.Canonical excludes Acceptances precisely so that value can
// be computed before any acceptance exists. The Hub therefore announces the
// draft first — every attestation and activation test present, no acceptances
// — collects one acceptance from each participant, and announces the complete
// certificate second. Accept answers the first round and Activate the second.

// Certification is one announced account certificate, already decoded and
// verified by the caller.
type Certification struct {
	AccountID           ids.AccountID
	KeyEpoch            int64
	AccountManifestHash string
	CertificateHash     string
}

// Accept records this signer's acceptance of an account certificate exactly
// once, and returns the stored certificate row with the acceptance on it.
//
// A second announcement of the same certificate returns the stored acceptance
// without signing anything: the bytes the Hub is told are the bytes that were
// committed, never a fresh signature over the same claim. A DIFFERENT
// certificate for the same epoch is refused, and so is any epoch at or below
// the greatest one the node accepted (account.JudgeAcceptance).
//
// A repeat is answered from one consistent read and takes no lock. A first
// acceptance is signed outside any unit, so no lock is held across the
// custodian; the unit that stores it then locks the vault row and the
// account row, judges again on what it reads there, and stores the row. A
// signature the second judgement does not need is dropped unsent.
func (c *Ceremonies) Accept(ctx context.Context, certification Certification) (*account.CertificateRow, error) {
	settled, live, err := c.judgeAcceptance(ctx, certification)
	if err != nil {
		return nil, werr.Wrapf(err, "accepting the account certificate")
	}

	if settled != nil {
		return settled, nil
	}

	acceptance, err := c.signAcceptance(ctx, certification)
	if err != nil {
		return nil, werr.Wrapf(err, "accepting the account certificate")
	}

	var accepted *account.CertificateRow

	err = c.outermost.DoOutermost(ctx, func(ctx context.Context) error {
		var storeErr error
		accepted, storeErr = c.storeAcceptance(ctx, live, certification, acceptance)

		return storeErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "accepting the account certificate")
	}

	return accepted, nil
}

// judgeAcceptance reads, in one snapshot, the account row, the certificate
// row of the epoch and the node's floor of the account, and judges them. It
// answers the stored row when nothing is to be signed, and the account row
// otherwise.
func (c *Ceremonies) judgeAcceptance(
	ctx context.Context,
	certification Certification,
) (*account.CertificateRow, *account.Account, error) {
	var (
		settled *account.CertificateRow
		live    *account.Account
	)

	err := c.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		value, found, err := c.accounts.GetByAccountID(ctx, certification.AccountID)
		if err != nil {
			return werr.Wrapf(err, "reading the account projection")
		}

		if !found {
			return werr.Wrapf(errorz.AccountNotFound, "this signer never admitted account %s", certification.AccountID)
		}

		if value.Terminated() {
			return werr.Wrapf(errorz.AccountStateInvalid,
				"account %s is terminal and runs no ceremony", certification.AccountID)
		}

		live = value

		settled, _, err = c.judgeStored(ctx, certification)

		return err
	})
	if err != nil {
		return nil, nil, werr.Wrapf(err, "judging the stored acceptance")
	}

	return settled, live, nil
}

// storeAcceptance is the unit that stores a signed acceptance. The vault row
// is locked first, as every unit that writes an account's certificate under
// its vault does, then the account row; the stored rows are judged again
// under those locks.
func (c *Ceremonies) storeAcceptance(
	ctx context.Context,
	live *account.Account,
	certification Certification,
	acceptance artifact.Signed,
) (*account.CertificateRow, error) {
	_, found, err := c.vaults.GetLockByVaultID(ctx, live.VaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "locking the account's vault")
	}

	if !found {
		// An account row names its vault by a foreign key.
		return nil, werr.Wrapf(errorz.StorageFailure, "the vault of account %s is not stored", certification.AccountID)
	}

	err = c.accountIsLive(ctx, certification.AccountID)
	if err != nil {
		return nil, err
	}

	settled, sign, err := c.judgeStored(ctx, certification)
	if err != nil || !sign {
		return settled, err
	}

	now := c.now()

	persisted, err := c.commitAcceptance(ctx, live, certification, acceptance, now)
	if err != nil {
		return nil, err
	}

	subject := audit.AccountSubject(persisted.AccountID)

	_, err = c.auditor.Append(ctx, subject, audit.EventTypeCertificateAccepted, persisted.Acceptance.Hash, now)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the certificate acceptance")
	}

	return persisted, nil
}

// judgeStored reads the certificate row of the epoch and the node's floor of
// the account and judges the certification against them
// (account.JudgeAcceptance). It answers the stored row when it holds the
// node's acceptance of the same certificate, sign when the node may sign, and
// a conflict otherwise.
func (c *Ceremonies) judgeStored(
	ctx context.Context,
	certification Certification,
) (*account.CertificateRow, bool, error) {
	stored, _, err := c.Certificate(ctx, certification.AccountID, certification.KeyEpoch)
	if err != nil {
		return nil, false, err
	}

	floor, accepted, err := c.certificates.GreatestAccepted(ctx, certification.AccountID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account's greatest accepted key epoch")
	}

	greatest := null.Null[uint64]{}
	if accepted {
		greatest = null.From(floor)
	}

	verdict := account.JudgeAcceptance(
		stored,
		greatest,
		keyEpochOf(certification.KeyEpoch),
		certification.CertificateHash,
	)
	if verdict == account.AcceptanceVerdictSign {
		return nil, true, nil
	}

	if verdict == account.AcceptanceVerdictResend {
		return stored, false, nil
	}

	return nil, false, conflictAtFloor(certification)
}

// conflictAtFloor is the refusal of a certification at or below the
// greatest key epoch the node accepted that is not the certificate it
// accepted there.
func conflictAtFloor(certification Certification) error {
	return werr.Wrapf(
		errors.Join(errorz.AccountCertificateConflict, account.ErrCertificateConflict),
		"account %s epoch %d is not above the greatest accepted key epoch and is not the certificate accepted there",
		certification.AccountID, certification.KeyEpoch,
	)
}

func (c *Ceremonies) signAcceptance(
	ctx context.Context,
	certification Certification,
) (artifact.Signed, error) {
	metadata, err := c.identity.Metadata(ctx)
	if err != nil {
		return artifact.Signed{}, werr.Wrapf(err, "reading signer identity for the certificate acceptance")
	}

	acceptance := artifacts.CertificateAcceptance{
		Version:             artifacts.CertificateAcceptanceVersion,
		SignerID:            metadata.SignerID.UUID(),
		AccountID:           certification.AccountID.UUID(),
		AccountManifestHash: certification.AccountManifestHash,
		KeyEpoch:            keyEpochOf(certification.KeyEpoch),
		CertificateHash:     certification.CertificateHash,
		CreatedAtUnixMs:     c.now().UnixMilli(),
		IdentitySignature:   nil,
	}

	canonicalBytes := acceptance.Canonical()

	signature, err := c.identity.SignCertificateAcceptance(
		ctx, domainsigner.CertificateAcceptanceCanonical(canonicalBytes))
	if err != nil {
		return artifact.Signed{}, werr.Wrapf(err, "signing the certificate acceptance")
	}

	// A container is non-empty whatever it holds, so the schema's own length
	// check would accept a pair with no signature in it. The refusal belongs
	// here, where the missing half is still visible as one.
	if len(signature) == 0 {
		return artifact.Signed{}, werr.Wrapf(
			errorz.BackendFailure,
			"the identity custodian returned no signature for the certificate acceptance",
		)
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}, nil
}

func (c *Ceremonies) commitAcceptance(
	ctx context.Context,
	live *account.Account,
	certification Certification,
	acceptance artifact.Signed,
	now time.Time,
) (*account.CertificateRow, error) {
	stored := acceptance.Encode()

	candidate := &account.CertificateRow{
		AccountID:       certification.AccountID,
		KeyEpoch:        certification.KeyEpoch,
		VaultID:         live.VaultID,
		VaultHash:       live.Manifest.VaultHash,
		CertificateHash: certification.CertificateHash,
		File:            nil,
		Acceptance:      &account.SignedBytes{Bytes: stored, Hash: artifact.Hash(stored)},
		Stored:          nil,
		AcceptedAt:      now,
		StoredAt:        time.Time{},
	}

	inserted, err := c.certificates.PutAcceptance(ctx, candidate)
	if err != nil {
		return nil, werr.Wrapf(err, "storing the account certificate")
	}

	if !inserted {
		// The caller holds the vault row and judged under it that no row of
		// this epoch is stored; every writer of a certificate row holds the
		// vault row. A row it did not store is a certificate hash stored at
		// another account or epoch, or a vault that is joining.
		return nil, werr.Wrapf(
			errors.Join(errorz.AccountCertificateConflict, account.ErrCertificateConflict),
			"the certificate of account %s epoch %d is stored under another account or epoch, or its vault is joining",
			certification.AccountID, certification.KeyEpoch,
		)
	}

	// What comes back is what is on disk, never what was just built.
	persisted, found, err := c.Certificate(ctx, candidate.AccountID, candidate.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the account certificate")
	}

	if !found || persisted.Acceptance == nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the account certificate insert stored no acceptance")
	}

	return persisted, nil
}

// Activation is the account this signer is making active, taken from the
// complete certificate the Hub announced.
type Activation struct {
	AccountID       ids.AccountID
	KeyEpoch        int64
	CertificateHash string
	PublicKey       []byte
	Address         string
}

// Activate makes an accepted certificate the account's active epoch: the share
// becomes ACTIVE, the epoch becomes ACTIVE, and the projection gains the
// public key and address the certificate carries.
//
// It is idempotent, and refuses rather than guesses when the material is not
// there to activate: uncertain or partial key material is quarantined and
// never activated.
func (c *Ceremonies) Activate(ctx context.Context, activation Activation) error {
	err := c.manager.Do(ctx, func(ctx context.Context) error { return c.publishActivation(ctx, activation) })
	if err != nil {
		return werr.Wrapf(err, "activating the account")
	}

	return nil
}

func (c *Ceremonies) publishActivation(ctx context.Context, activation Activation) error {
	locked, found, err := c.accounts.GetLockByAccountID(ctx, activation.AccountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account projection")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "the account this certificate names does not exist")
	}

	if locked.Terminated() {
		return werr.Wrapf(
			errorz.AccountStateInvalid,
			"account %s is terminal and is never activated",
			locked.AccountID,
		)
	}

	if locked.State.Active() {
		return nil
	}

	now := c.now()

	err = c.activateMaterial(ctx, activation, now)
	if err != nil {
		return err
	}

	err = c.moveEpoch(ctx, activation.AccountID, activation.KeyEpoch, account.EpochStateActive, now)
	if err != nil {
		return err
	}

	return c.publish(ctx, locked, activation, now)
}

func (c *Ceremonies) activateMaterial(ctx context.Context, activation Activation, now time.Time) error {
	material, found, err := c.materials.GetLock(ctx, activation.AccountID, activation.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "locking the key material")
	}

	if !found {
		return werr.Wrapf(
			errors.Join(errorz.AccountMaterialUnusable, account.ErrMaterialUnusable),
			"account %s epoch %d has no local share to activate",
			activation.AccountID,
			activation.KeyEpoch,
		)
	}

	if material.State.Active() {
		return nil
	}

	if !material.State.Activatable() {
		return werr.Wrapf(
			errors.Join(errorz.AccountMaterialUnusable, account.ErrMaterialUnusable),
			"account %s epoch %d holds %s material, which is never activated",
			activation.AccountID,
			activation.KeyEpoch,
			material.State,
		)
	}

	// The certificate is a statement about a public key; activating a share
	// that does not carry that key would make the projection a lie.
	if !bytes.Equal(material.PublicKey, activation.PublicKey) {
		return werr.Wrapf(
			errors.Join(errorz.AccountMaterialKeyMismatch, account.ErrMaterialUnusable),
			"the local share of account %s epoch %d carries another public key",
			activation.AccountID,
			activation.KeyEpoch,
		)
	}

	err = material.Activate(now)
	if err != nil {
		return werr.Wrapf(err, "activating the key material")
	}

	affected, err := c.materials.SetState(ctx, material.AccountID, material.KeyEpoch, material.State, now)
	if err != nil {
		return werr.Wrapf(err, "activating the key material")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the key material update matched no row")
	}

	materialSubject := audit.AccountSubject(material.AccountID)
	_, err = c.auditor.Append(ctx, materialSubject, audit.EventTypeMaterialActivated, material.SealedHash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the activated material")
	}

	return nil
}

func (c *Ceremonies) publish(
	ctx context.Context,
	locked *account.Account,
	activation Activation,
	now time.Time,
) error {
	err := locked.Activate(
		activation.KeyEpoch, activation.CertificateHash, activation.Address, activation.PublicKey, now)
	if err != nil {
		return werr.Wrapf(err, "publishing the account projection")
	}

	affected, err := c.accounts.UpdateProjection(ctx, locked)
	if err != nil {
		return werr.Wrapf(err, "publishing the account projection")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the account projection update matched no row")
	}

	publishSubject := audit.AccountInVault(locked.VaultID, locked.AccountID)
	_, err = c.auditor.Append(ctx, publishSubject, audit.EventTypeCeremonySucceeded, activation.CertificateHash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the activated account")
	}

	return nil
}

// keyEpochOf converts the persisted counter to the artifact's unsigned one.
// The column is non-negative by its own CHECK, so no value it can hold is
// outside the artifact's range.
func keyEpochOf(keyEpoch int64) uint64 { return uint64(keyEpoch) }
