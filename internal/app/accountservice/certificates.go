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
//
// The stored certificate row of the epoch decides first, whatever the mark;
// without one the account's acceptance row decides by the mark rule. A
// repeat is answered from one consistent read and takes no lock. A first
// acceptance is signed outside any unit, so no lock is held across the
// custodian; the unit that stores it then locks the vault row, the account
// row and the acceptance row, judges again on what it reads there, and
// stores the certificate row and the raised acceptance row together. A
// signature the second judgement does not need is dropped unsent.
func (c *Ceremonies) Accept(ctx context.Context, certification Certification) (*account.Certificate, error) {
	settled, vaultID, err := c.judgeAcceptance(ctx, certification)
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

	var accepted *account.Certificate

	err = c.outermost.DoOutermost(ctx, func(ctx context.Context) error {
		var storeErr error
		accepted, storeErr = c.storeAcceptance(ctx, vaultID, certification, acceptance)

		return storeErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "accepting the account certificate")
	}

	return accepted, nil
}

// judgeAcceptance reads, in one snapshot, the account row, the certificate
// row of the epoch and the account's acceptance row, and judges them. It
// answers the stored certificate when nothing is to be signed, and the
// account's vault otherwise. The two rows are read in one snapshot because
// every writer stores them in one unit: two statements under read committed
// could see one without the other.
func (c *Ceremonies) judgeAcceptance(
	ctx context.Context,
	certification Certification,
) (*account.Certificate, ids.VaultID, error) {
	var (
		settled *account.Certificate
		vaultID ids.VaultID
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

		vaultID = value.VaultID

		stored, acceptance, err := c.storedAcceptance(ctx, certification, c.acceptances.Get)
		if err != nil {
			return err
		}

		settled, _, err = judgeStored(stored, acceptance, certification)

		return err
	})
	if err != nil {
		return nil, ids.VaultID{}, werr.Wrapf(err, "judging the stored acceptance")
	}

	return settled, vaultID, nil
}

// storeAcceptance is the unit that stores a signed acceptance. The vault row
// is locked first, as every unit that reads an account's certificate under
// its vault does, then the account row and the acceptance row; the stored
// rows are judged again under those locks.
func (c *Ceremonies) storeAcceptance(
	ctx context.Context,
	vaultID ids.VaultID,
	certification Certification,
	acceptance artifact.Signed,
) (*account.Certificate, error) {
	_, found, err := c.vaults.GetLockByVaultID(ctx, vaultID)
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

	stored, mark, err := c.storedAcceptance(ctx, certification, c.acceptances.GetLock)
	if err != nil {
		return nil, err
	}

	settled, sign, err := judgeStored(stored, mark, certification)
	if err != nil || !sign {
		return settled, err
	}

	now := c.now()

	persisted, err := c.commitAcceptance(ctx, certification, acceptance, now)
	if err != nil {
		return nil, err
	}

	err = c.recordAcceptance(ctx, vaultID, persisted, now)
	if err != nil {
		return nil, err
	}

	return persisted, nil
}

// recordAcceptance raises the account's acceptance row to a stored
// certificate row and then appends its audit event. The raise comes first so
// that a first acceptance, whose row the raise creates, takes that row before
// the audit chain lock, in the lock order every unit keeps.
func (c *Ceremonies) recordAcceptance(
	ctx context.Context,
	vaultID ids.VaultID,
	persisted *account.Certificate,
	now time.Time,
) error {
	raised, err := c.acceptances.Raise(ctx, account.Acceptance{
		AccountID:       persisted.AccountID,
		VaultID:         vaultID,
		KeyEpoch:        keyEpochOf(persisted.KeyEpoch),
		CertificateHash: persisted.CertificateHash,
		Bytes:           persisted.AcceptanceBytes,
		Hash:            persisted.AcceptanceHash,
		AcceptedAt:      persisted.CreatedAt,
	})
	if err != nil {
		return werr.Wrapf(err, "raising the account's acceptance")
	}

	if !raised {
		return werr.Wrapf(errorz.StorageFailure,
			"the acceptance of account %s raised no row", persisted.AccountID)
	}

	subject := audit.AccountSubject(persisted.AccountID)
	_, err = c.auditor.Append(ctx, subject, audit.EventTypeCertificateAccepted, persisted.AcceptanceHash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the certificate acceptance")
	}

	return nil
}

// storedAcceptance reads the certificate row of the epoch and the account's
// acceptance row, the latter through readAcceptance: a plain read in the
// consistent read, a locking one in the unit that stores.
func (c *Ceremonies) storedAcceptance(
	ctx context.Context,
	certification Certification,
	readAcceptance func(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error),
) (*account.Certificate, *account.Acceptance, error) {
	stored, _, err := c.Certificate(ctx, certification.AccountID, certification.KeyEpoch)
	if err != nil {
		return nil, nil, err
	}

	acceptance, _, err := readAcceptance(ctx, certification.AccountID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the account's acceptance")
	}

	return stored, acceptance, nil
}

// judgeStored judges a certification against the stored certificate row of
// its epoch and the account's acceptance row. It answers the stored
// certificate when it is the same one, sign when the node may sign, and an
// error otherwise.
//
// A certificate row decides whatever the mark: the hub repeats an account's
// certificate after the node signed a later epoch, and the stored row
// answers it. Every writer stores a certificate row with the acceptance row
// at its epoch, and the migration that created the acceptance rows filled
// them from the certificate rows, so an acceptance row absent or below a
// stored certificate's epoch, or one at the mark without its certificate
// row, is a fault of the node's own storage that no answer repairs.
func judgeStored(
	stored *account.Certificate,
	acceptance *account.Acceptance,
	certification Certification,
) (*account.Certificate, bool, error) {
	keyEpoch := keyEpochOf(certification.KeyEpoch)

	if stored != nil {
		if acceptance == nil || acceptance.KeyEpoch < keyEpoch {
			return nil, false, werr.Wrapf(errorz.StorageFailure,
				"account %s epoch %d carries a certificate without its acceptance row",
				certification.AccountID, certification.KeyEpoch)
		}

		settled, err := settleCertificate(stored, certification)

		return settled, false, err
	}

	verdict := account.JudgeAcceptance(acceptance, keyEpoch, certification.CertificateHash)
	if verdict == account.AcceptanceVerdictSign {
		return nil, true, nil
	}

	if verdict == account.AcceptanceVerdictResend {
		return nil, false, werr.Wrapf(errorz.StorageFailure,
			"account %s epoch %d carries an acceptance without its certificate row",
			certification.AccountID, certification.KeyEpoch)
	}

	return nil, false, werr.Wrapf(
		errors.Join(errorz.AccountCertificateConflict, account.ErrCertificateConflict),
		"account %s epoch %d is not above the mark and is not the certificate accepted there",
		certification.AccountID, certification.KeyEpoch,
	)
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
	now time.Time,
) (*account.Certificate, error) {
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

	// What comes back is what is on disk, never what was just built. The
	// caller holds the vault row and judged under it that no certificate row
	// of this epoch is stored, and every writer of a certificate row holds
	// the vault row, so the insert stores this row. The caller also holds the
	// account's acceptance row when one exists; for a first acceptance no such
	// row exists yet, and the invariant rests on the vault row alone.
	persisted, found, err := c.certificates.GetByAccountIDAndKeyEpoch(ctx, candidate.AccountID, candidate.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the account certificate")
	}

	if !inserted && (!found || !persisted.SameImmutableInput(candidate)) {
		// The table is append-only by (account, epoch): a row of this epoch
		// with other input is a different certificate of the epoch, and this
		// one is refused.
		return nil, werr.Wrapf(
			errors.Join(errorz.AccountCertificateConflict, account.ErrCertificateConflict),
			"account certificate was reused with different immutable input",
		)
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the account certificate insert stored no row")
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
