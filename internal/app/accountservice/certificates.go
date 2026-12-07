package accountservice

import (
	"bytes"
	"context"
	"errors"
	"time"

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
	CertificateBytes    []byte
	CertificateHash     string
}

// Accept records this signer's acceptance of an account certificate exactly
// once, and returns the stored certificate with the acceptance bytes on it.
//
// A second announcement of the same certificate returns the stored acceptance
// without signing anything: the bytes the Hub is told are the bytes that were
// committed, never a fresh signature over the same claim. A DIFFERENT
// certificate for the same epoch is refused — the table is append-only by
// (account, epoch) and a second one is the Hub contradicting itself.
func (c *Ceremonies) Accept(ctx context.Context, certification Certification) (*account.Certificate, error) {
	var accepted *account.Certificate

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		liveErr := c.accountIsLive(ctx, certification.AccountID)
		if liveErr != nil {
			return liveErr
		}

		stored, present, readErr := c.Certificate(ctx, certification.AccountID, certification.KeyEpoch)
		if readErr != nil {
			return readErr
		}

		if present {
			var settleErr error
			accepted, settleErr = settleCertificate(stored, certification)

			return settleErr
		}

		acceptance, signErr := c.signAcceptance(ctx, certification)
		if signErr != nil {
			return signErr
		}

		var acceptErr error
		accepted, acceptErr = c.commitAcceptance(ctx, certification, acceptance)

		return acceptErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "accepting the account certificate")
	}

	return accepted, nil
}

// settleCertificate answers every situation in which nothing new is signed:
// the same certificate already accepted, or a different one for this epoch.
// It is called only when a certificate is stored for the epoch.
func settleCertificate(
	stored *account.Certificate,
	certification Certification,
) (*account.Certificate, error) {
	if stored.CertificateHash == certification.CertificateHash &&
		bytes.Equal(stored.CertificateBytes, certification.CertificateBytes) {
		return stored, nil
	}

	return nil, werr.Wrapf(
		errors.Join(errorz.AccountCertificateConflict, account.ErrCertificateConflict),
		"account %s epoch %d already carries a different certificate",
		certification.AccountID,
		certification.KeyEpoch,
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
	certification Certification,
	acceptance artifact.Signed,
) (*account.Certificate, error) {
	now := c.now()
	stored := acceptance.Encode()

	candidate := &account.Certificate{
		AccountID:        certification.AccountID,
		KeyEpoch:         certification.KeyEpoch,
		CertificateBytes: certification.CertificateBytes,
		CertificateHash:  certification.CertificateHash,
		AcceptanceBytes:  stored,
		AcceptanceHash:   artifact.Hash(stored),
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	inserted, err := c.certificates.Insert(ctx, candidate)
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the account certificate")
	}

	// The row may already have existed with a DIFFERENT acceptance — this
	// signer's own, from a previous process that committed before answering.
	// What comes back is what is on disk, never what was just built.
	persisted, found, err := c.certificates.GetByAccountIDAndKeyEpoch(ctx, candidate.AccountID, candidate.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the account certificate")
	}

	if !inserted && (!found || !persisted.SameImmutableInput(candidate)) {
		// Another acceptance stored this epoch's certificate between the read
		// in front of the insert and the insert, with other input: the table
		// is append-only by (account, epoch), so the second one is refused.
		return nil, werr.Wrapf(
			errorz.AccountCertificateConflict,
			"account certificate was reused with different immutable input",
		)
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the account certificate insert stored no row")
	}

	subject := audit.AccountSubject(certification.AccountID)
	_, err = c.auditor.Append(ctx, subject, audit.EventTypeCertificateAccepted, persisted.AcceptanceHash, now)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the certificate acceptance")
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
	material, found, err := c.materials.GetLockByAccountIDAndKeyEpoch(ctx, activation.AccountID, activation.KeyEpoch)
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

	affected, err := c.materials.UpdateState(ctx, material)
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
