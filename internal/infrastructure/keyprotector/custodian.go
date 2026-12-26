package keyprotector

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

const masterKeyFilename = "master.key"

// IdentityReader is the load-only encrypted identity storage capability used
// by the API process. Absence, the state of a first boot, is false.
type IdentityReader interface {
	Get(ctx context.Context) (*domainsigner.Bundle, bool, error)
}

// IdentityStore adds the signer's one-time singleton insert. Insert returns
// false when another signer process installed the identity first.
type IdentityStore interface {
	IdentityReader
	Insert(ctx context.Context, bundle *domainsigner.Bundle) (bool, error)
}

// APICustodian retains identity signing and distinct narrow TOTP/RPC-purpose keys.
// Root and encryption-private capabilities are destroyed before OpenAPI returns.
type APICustodian struct {
	totp      *TOTPProtector
	rpcSource *RPCSourceProtector
	metadata  domainsigner.Identity
	keys      *identityKeys
}

// SignerCustodian owns the signer process's identity/envelope capabilities
// and its separately exposed account-material, recovery-key and restore
// capabilities.
type SignerCustodian struct {
	metadata domainsigner.Identity
	keys     *identityKeys
	material *MaterialCustodian
	recovery *RecoveryCustodian
	restore  *RestoreCustodian
}

type identityKeys struct {
	gate       chan struct{}
	identity   *secret.Buf
	encryption *secret.Buf
}

func newIdentityKeys(identityKey, encryptionKey *secret.Buf) *identityKeys {
	gate := make(chan struct{}, 1)
	gate <- struct{}{}

	return &identityKeys{gate: gate, identity: identityKey, encryption: encryptionKey}
}

// MaterialCustodian seals and opens account material only with the complete,
// typed material binding. It cannot open identity keys or arbitrary sealed
// objects.
type MaterialCustodian struct {
	gate      chan struct{}
	protector *Protector
	signerID  ids.SignerID
}

func newMaterialCustodian(protector *Protector, signerID ids.SignerID) *MaterialCustodian {
	gate := make(chan struct{}, 1)
	gate <- struct{}{}

	return &MaterialCustodian{gate: gate, protector: protector, signerID: signerID}
}

// RecoveryCustodian seals and opens this signer's recovery private keys only
// under the typed recovery-key binding. It shares the root protector with the
// material custodian but has its own gate, and it cannot open account
// material, identity keys or arbitrary sealed objects.
type RecoveryCustodian struct {
	gate      chan struct{}
	protector *Protector
	signerID  ids.SignerID
}

func newRecoveryCustodian(protector *Protector, signerID ids.SignerID) *RecoveryCustodian {
	gate := make(chan struct{}, 1)
	gate <- struct{}{}

	return &RecoveryCustodian{gate: gate, protector: protector, signerID: signerID}
}

// OpenAPI opens an existing identity without creating either half of it.
func OpenAPI(
	ctx context.Context,
	dataDir string,
	store IdentityReader,
) (*APICustodian, error) {
	bundle, found, err := store.Get(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "loading signer identity")
	}
	if !found {
		return nil, werr.Wrapf(domainsigner.ErrIdentityNotInitialized, "loading signer identity")
	}

	protector, err := Open(filepath.Join(dataDir, masterKeyFilename))
	if err != nil {
		return nil, werr.Wrapf(err, "opening signer identity protector")
	}

	metadata, keys, err := openIdentity(protector, bundle)
	if err != nil {
		_ = protector.Close()

		return nil, err
	}

	return restrictAPICustody(protector, metadata, keys)
}

// restrictAPICustody is the ownership transfer: broad buffers are destroyed
// before returning either a narrowed custodian or an error.
func restrictAPICustody(
	protector *Protector,
	metadata domainsigner.Identity,
	keys *identityKeys,
) (*APICustodian, error) {
	totp, err := protector.deriveTOTP(metadata.SignerID)
	if err != nil {
		keys.identity.Zero()
		keys.encryption.Zero()
		_ = protector.Close()

		return nil, err
	}
	rpcSource, err := protector.deriveRPCSource(metadata.SignerID)
	if err != nil {
		totp.close()
		keys.identity.Zero()
		keys.encryption.Zero()
		_ = protector.Close()

		return nil, err
	}

	// API has no envelope or material capability. Validate both encrypted
	// halves above, then discard the capabilities it must never retain.
	keys.encryption.Zero()
	keys.encryption = nil
	err = protector.Close()
	if err != nil {
		keys.identity.Zero()
		totp.close()
		rpcSource.close()

		return nil, werr.Wrapf(err, "closing API identity protector")
	}

	return &APICustodian{metadata: metadata, keys: keys, totp: totp, rpcSource: rpcSource}, nil
}

// OpenSigner opens the existing identity or completes first boot. It creates
// the root file exclusively and inserts the encrypted singleton without ever
// replacing an identity installed by a concurrent process.
func OpenSigner(
	ctx context.Context,
	dataDir string,
	store IdentityStore,
) (*SignerCustodian, error) {
	bundle, found, err := store.Get(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "loading signer identity")
	}

	masterPath := filepath.Join(dataDir, masterKeyFilename)
	if found {
		return openSignerBundle(masterPath, bundle)
	}

	protector, err := openOrCreate(masterPath)
	if err != nil {
		return nil, werr.Wrapf(err, "preparing signer identity protector")
	}

	candidate, err := createIdentity(protector)
	if err != nil {
		_ = protector.Close()

		return nil, err
	}

	inserted, err := store.Insert(ctx, candidate)
	if err != nil {
		_ = protector.Close()

		return nil, werr.Wrapf(err, "storing signer identity")
	}
	if inserted {
		return openSignerWithProtector(protector, candidate)
	}

	// Another process installed the singleton. Never use or replace our
	// candidate: load and validate the winner under the shared exclusive key.
	winner, found, err := store.Get(ctx)
	if err != nil {
		_ = protector.Close()

		return nil, werr.Wrapf(err, "loading concurrently installed signer identity")
	}
	if !found {
		_ = protector.Close()

		return nil, werr.Wrapf(errorz.StorageFailure, "identity insert lost its race but no winner exists")
	}

	return openSignerWithProtector(protector, winner)
}

func openSignerBundle(masterPath string, bundle *domainsigner.Bundle) (*SignerCustodian, error) {
	protector, err := Open(masterPath)
	if err != nil {
		return nil, werr.Wrapf(err, "opening signer identity protector")
	}

	return openSignerWithProtector(protector, bundle)
}

func openSignerWithProtector(protector *Protector, bundle *domainsigner.Bundle) (*SignerCustodian, error) {
	metadata, keys, err := openIdentity(protector, bundle)
	if err != nil {
		_ = protector.Close()

		return nil, err
	}

	material := newMaterialCustodian(protector, bundle.SignerID)
	recovery := newRecoveryCustodian(protector, bundle.SignerID)

	return &SignerCustodian{
		metadata: metadata,
		keys:     keys,
		material: material,
		recovery: recovery,
		restore:  newRestoreCustodian(bundle.SignerID, keys, material, recovery),
	}, nil
}

func openOrCreate(path string) (*Protector, error) {
	protector, err := Open(path)
	if err == nil {
		return protector, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	err = Create(path)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}

	return Open(path)
}

func createIdentity(protector *Protector) (*domainsigner.Bundle, error) {
	signerID := ids.NewSignerID()

	identityPublic, identityPrivate, err := identity.Generate(rand.Reader)
	if err != nil {
		return nil, werr.Wrapf(err, "generating identity signing key")
	}
	identitySecret := secret.WrapBuf(identityPrivate)
	defer identitySecret.Zero()

	encryptionPublic, encryptionPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	if err != nil {
		return nil, werr.Wrapf(err, "generating identity encryption key")
	}
	encryptionSecret := secret.WrapBuf(encryptionPrivate)
	defer encryptionSecret.Zero()

	sealedIdentity, err := protector.Seal(identitySecret, secret.KeyAAD(secret.KindIdentity, signerID))
	if err != nil {
		return nil, werr.Wrapf(err, "sealing identity signing key")
	}
	sealedEncryption, err := protector.Seal(encryptionSecret, secret.KeyAAD(secret.KindEncryption, signerID))
	if err != nil {
		return nil, werr.Wrapf(err, "sealing identity encryption key")
	}

	return &domainsigner.Bundle{
		SignerID:            signerID,
		PartyName:           ids.PartyName(signerID),
		IdentityPublicKey:   identityPublic,
		EncryptionPublicKey: encryptionPublic,
		SealedIdentityKey:   sealedIdentity,
		SealedEncryptionKey: sealedEncryption,
		CreatedAtUnixMs:     time.Now().UTC().Truncate(time.Millisecond).UnixMilli(),
	}, nil
}

func openIdentity(
	protector *Protector,
	bundle *domainsigner.Bundle,
) (domainsigner.Identity, *identityKeys, error) {
	if bundle == nil {
		return domainsigner.Identity{}, nil, werr.Wrapf(errorz.StorageFailure, "stored identity is absent")
	}
	if bundle.PartyName != ids.PartyName(bundle.SignerID) {
		return domainsigner.Identity{}, nil, werr.Wrapf(errorz.StorageFailure, "stored identity party name is invalid")
	}
	err := bundle.IdentityPublicKey.Valid()
	if err != nil {
		return domainsigner.Identity{}, nil, werr.Wrapf(err, "validating stored identity public key")
	}
	_, err = ecdh.X25519().NewPublicKey(bundle.EncryptionPublicKey)
	if err != nil {
		return domainsigner.Identity{}, nil, werr.Wrapf(err, "validating stored encryption public key")
	}

	identityKey, err := protector.Unseal(
		bundle.SealedIdentityKey,
		secret.KeyAAD(secret.KindIdentity, bundle.SignerID),
	)
	if err != nil {
		return domainsigner.Identity{}, nil, werr.Wrapf(err, "decrypting signer identity key")
	}

	encryptionKey, err := protector.Unseal(
		bundle.SealedEncryptionKey,
		secret.KeyAAD(secret.KindEncryption, bundle.SignerID),
	)
	if err != nil {
		identityKey.Zero()

		return domainsigner.Identity{}, nil, werr.Wrapf(err, "decrypting signer encryption key")
	}

	err = validatePrivateKeys(identityKey, encryptionKey, bundle)
	if err != nil {
		identityKey.Zero()
		encryptionKey.Zero()

		return domainsigner.Identity{}, nil, err
	}

	metadata := domainsigner.Identity{
		SignerID:              bundle.SignerID,
		PartyName:             bundle.PartyName,
		IdentityPublicKey:     bytes.Clone(bundle.IdentityPublicKey),
		EncryptionPublicKey:   bytes.Clone(bundle.EncryptionPublicKey),
		IdentityFingerprint:   bundle.IdentityPublicKey.Fingerprint(),
		EncryptionFingerprint: bundle.EncryptionPublicKey.Fingerprint(),
		CreatedAtUnixMs:       bundle.CreatedAtUnixMs,
	}

	return metadata, newIdentityKeys(identityKey, encryptionKey), nil
}

func validatePrivateKeys(identityKey, encryptionKey *secret.Buf, bundle *domainsigner.Bundle) error {
	if len(identityKey.Bytes()) != ed25519.PrivateKeySize {
		return werr.Wrapf(errorz.StorageFailure, "decrypted identity key has an invalid length")
	}
	derivedPublic := ed25519.PrivateKey(identityKey.Bytes()).Public()
	derivedIdentity, ok := derivedPublic.(ed25519.PublicKey)
	if !ok {
		return werr.Wrapf(errorz.StorageFailure, "decrypted identity key has an invalid public key type")
	}
	if !bytes.Equal(derivedIdentity, bundle.IdentityPublicKey) {
		return werr.Wrapf(errorz.StorageFailure, "decrypted identity key does not match its public key")
	}

	private, err := ecdh.X25519().NewPrivateKey(encryptionKey.Bytes())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "validating decrypted encryption key")
	}
	if !bytes.Equal(private.PublicKey().Bytes(), bundle.EncryptionPublicKey) {
		return werr.Wrapf(errorz.StorageFailure, "decrypted encryption key does not match its public key")
	}

	return nil
}

func (c *APICustodian) Metadata(ctx context.Context) (domainsigner.Identity, error) {
	if c == nil || c.keys == nil {
		return domainsigner.Identity{}, closedError()
	}

	err := c.keys.withIdentity(ctx, func(identity.PrivateKey) error { return nil })
	if err != nil {
		return domainsigner.Identity{}, err
	}

	return c.metadata.Clone(), nil
}

func (c *SignerCustodian) Metadata(ctx context.Context) (domainsigner.Identity, error) {
	if c == nil || c.keys == nil {
		return domainsigner.Identity{}, closedError()
	}

	err := c.keys.withIdentity(ctx, func(identity.PrivateKey) error { return nil })
	if err != nil {
		return domainsigner.Identity{}, err
	}

	return c.metadata.Clone(), nil
}

// Material returns the separately scoped account-material capability. It does
// not expose the underlying root protector.
func (c *SignerCustodian) Material() *MaterialCustodian {
	if c == nil {
		return nil
	}

	return c.material
}

// Recovery returns the separately scoped recovery-key capability. It does not
// expose the underlying root protector.
func (c *SignerCustodian) Recovery() *RecoveryCustodian {
	if c == nil {
		return nil
	}

	return c.recovery
}

func (c *APICustodian) SignEnrollmentChallenge(
	ctx context.Context,
	value domainsigner.EnrollmentChallengeCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainEnrollmentChallenge, []byte(value))
}

func (c *APICustodian) SignVaultDecisionCanonical(
	ctx context.Context,
	value domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainVaultAcceptance, []byte(value))
}

func (c *APICustodian) SignTransactionDecisionCanonical(
	ctx context.Context,
	value domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainTransactionApproval, []byte(value))
}

// SignAuditEvent signs one link of the append-only audit chain. It is on the
// API custodian because the API process is what appends an event for every
// manager decision it commits; the domain is fixed here, not chosen by the
// caller.
func (c *APICustodian) SignAuditEvent(
	ctx context.Context,
	value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainAuditEvent, []byte(value))
}

func (c *SignerCustodian) SignSessionHello(
	ctx context.Context,
	value domainsigner.SessionHelloCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainSignerHello, []byte(value))
}

// SignCertificateAcceptance signs this signer's acceptance of a finished account
// certificate. It is on the signer custodian rather than the API's because
// accepting a certificate is not a manager action: it is derived from a Hub
// announcement and from what this signer already holds, and no HTTP route
// reaches it.
func (c *SignerCustodian) SignCertificateAcceptance(
	ctx context.Context,
	value domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainCertificateAcceptance, []byte(value))
}

// SignActivationAttestation signs this signer's proof that it took part in one
// minimal quorum's self-test. Same custodian, same reason.
func (c *SignerCustodian) SignActivationAttestation(
	ctx context.Context,
	value domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainActivationAttestation, []byte(value))
}

// SignOwnVaultRejection signs this signer's own rejection of one version of a
// vault, and returns it as the stored pair of canonical bytes and signature.
// It is the only way the signer process signs under the vault-acceptance
// domain, and it builds the decision itself: the word is always rejected and
// the signer id is always this signer's, so a caller -- whatever a hub made it
// ask for -- names only the version and the instant, and can obtain neither an
// acceptance nor a signature over bytes of its choosing. Which versions the
// node may reject on its own, and how many, is decided by the caller.
func (c *SignerCustodian) SignOwnVaultRejection(
	ctx context.Context,
	vaultHash string,
	decidedAtUnixMs int64,
) ([]byte, error) {
	if c == nil || c.keys == nil {
		return nil, closedError()
	}

	if decidedAtUnixMs <= 0 {
		return nil, werr.Wrapf(errorz.BackendFailure, "an own vault rejection needs the instant it was decided")
	}

	rejection := artifacts.VaultAcceptance{
		Version:           artifacts.VaultAcceptanceVersion,
		VaultHash:         vaultHash,
		SignerID:          c.metadata.SignerID.UUID(),
		Decision:          artifacts.DecisionRejected,
		DecidedAtUnixMs:   decidedAtUnixMs,
		IdentitySignature: nil,
	}

	err := rejection.Validate()
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "building an own vault rejection")
	}

	canonicalBytes := rejection.Canonical()

	signature, err := signIdentity(ctx, c.keys, canonical.DomainVaultAcceptance, canonicalBytes)
	if err != nil {
		return nil, err
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}.Encode(), nil
}

// SignAuditEvent signs one link of the append-only audit chain. It is on BOTH
// custodians, and deliberately so: the chain is one per signer identity, and
// the signer process appends to it for every control announcement it commits
// exactly as the API process does for every manager decision.
func (c *SignerCustodian) SignAuditEvent(
	ctx context.Context,
	value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainAuditEvent, []byte(value))
}

// SignRecoveryKey signs this signer's announcement of its recovery public key
// issue in one vault. The signer id is always this signer's and the version
// the constructor's, so a caller names only the announcement's content; a
// held list that does not end in the issue, or any other value the artifact
// refuses, fails before anything is signed.
func (c *SignerCustodian) SignRecoveryKey(
	ctx context.Context,
	vaultID ids.VaultID,
	issue uint64,
	heldIssues []uint64,
	publicKey []byte,
	createdAtUnixMs int64,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	value := artifacts.RecoveryKey{
		Version:           artifacts.RecoveryKeyVersion,
		VaultID:           vaultID.UUID(),
		SignerID:          c.metadata.SignerID.UUID(),
		Issue:             issue,
		PublicKey:         publicKey,
		HeldIssues:        heldIssues,
		CreatedAtUnixMs:   createdAtUnixMs,
		IdentitySignature: nil,
	}

	return signArtifact(ctx, c.keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, err := artifacts.NewRecoveryKey(private, value)
		if err != nil {
			return artifact.Signed{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "signing own recovery key")
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// SignKeyAttestation signs this signer's statement about the account key it
// holds a share of. The signer id in value is replaced with this signer's,
// and the identity key it carries is the one that signs it. It is on the
// signer custodian and its restore capability alone: an attestation is
// derived from the share this process holds and from nothing a manager
// said, and no HTTP route reaches it.
func (c *SignerCustodian) SignKeyAttestation(
	ctx context.Context,
	value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	return signKeyAttestation(ctx, c.keys, c.metadata.SignerID, value)
}

// signKeyAttestation signs value as signerID with keys, whatever signer
// value names.
func signKeyAttestation(
	ctx context.Context, keys *identityKeys, signerID ids.SignerID, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	value.SignerID = signerID.UUID()

	return signArtifact(ctx, keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, err := artifacts.NewKeyAttestation(private, value)
		if err != nil {
			return artifact.Signed{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "signing own key attestation")
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// SignShareBackup signs this signer's encrypted copy of its own share. The
// signer id in value is replaced with this signer's; which version and key
// set the copy names is the caller's responsibility, as NewShareBackup
// describes.
func (c *SignerCustodian) SignShareBackup(
	ctx context.Context,
	value artifacts.ShareBackup,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	value.SignerID = c.metadata.SignerID.UUID()

	return signArtifact(ctx, c.keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, err := artifacts.NewShareBackup(private, value)
		if err != nil {
			return artifact.Signed{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "signing own share backup")
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// SignBackupAttestation signs this signer's statement about the copies of
// one backup round it verified. The signer id in value is replaced with this
// signer's; what the statement asserts is the caller's to have checked, as
// BackupAttestation describes.
func (c *SignerCustodian) SignBackupAttestation(
	ctx context.Context,
	value artifacts.BackupAttestation,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	value.SignerID = c.metadata.SignerID.UUID()

	return signArtifact(ctx, c.keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, err := artifacts.NewBackupAttestation(private, value)
		if err != nil {
			return artifact.Signed{}, werr.Wrapf(
				errors.Join(errorz.BackendFailure, err), "signing own backup attestation",
			)
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// signArtifact runs one artifact constructor under the identity gate. The
// caller judges every value a hub sent before it asks for a signature, so a
// constructor refusal is the caller's own mistake, and each build reports
// it as a backend failure.
func signArtifact(
	ctx context.Context,
	keys *identityKeys,
	build func(identity.PrivateKey) (artifact.Signed, error),
) (artifact.Signed, error) {
	var result artifact.Signed
	err := keys.withIdentity(ctx, func(private identity.PrivateKey) error {
		signed, buildErr := build(private)
		if buildErr != nil {
			return buildErr
		}
		result = signed

		return nil
	})
	if err != nil {
		return artifact.Signed{}, err
	}

	return result, nil
}

func (c *SignerCustodian) SealEnvelope(
	ctx context.Context,
	header envelope.Header,
	recipient envelope.EncryptionPublicKey,
	plaintext []byte,
) (*envelope.Envelope, error) {
	if c == nil || c.keys == nil {
		return nil, closedError()
	}

	var result *envelope.Envelope
	err := c.keys.withIdentity(ctx, func(private identity.PrivateKey) error {
		var sealErr error
		result, sealErr = envelope.Seal(rand.Reader, header, private, recipient, plaintext)
		if sealErr != nil {
			return werr.Wrapf(sealErr, "sealing relay envelope")
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

func (c *SignerCustodian) OpenEnvelope(
	ctx context.Context,
	value *envelope.Envelope,
	sender identity.PublicKey,
) ([]byte, error) {
	if c == nil || c.keys == nil {
		return nil, closedError()
	}

	var plaintext []byte
	err := c.keys.withEncryption(ctx, func(private envelope.EncryptionPrivateKey) error {
		var openErr error
		plaintext, openErr = envelope.Open(value, sender, private)
		if openErr != nil {
			return werr.Wrapf(openErr, "opening relay envelope")
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

func (k *identityKeys) withIdentity(ctx context.Context, fn func(identity.PrivateKey) error) error {
	return k.withGate(ctx, func() error {
		if k.identity == nil {
			return closedError()
		}

		return fn(identity.PrivateKey(k.identity.Bytes()))
	})
}

func signIdentity(
	ctx context.Context,
	keys *identityKeys,
	domain canonical.Domain,
	value []byte,
) ([]byte, error) {
	if keys == nil {
		return nil, closedError()
	}

	var signature []byte
	err := keys.withIdentity(ctx, func(private identity.PrivateKey) error {
		var signErr error
		signature, signErr = identity.Sign(private, domain, value)
		if signErr != nil {
			return werr.Wrapf(signErr, "signing identity artifact")
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return signature, nil
}

func (k *identityKeys) withEncryption(
	ctx context.Context,
	fn func(envelope.EncryptionPrivateKey) error,
) error {
	return k.withGate(ctx, func() error {
		if k.encryption == nil {
			return closedError()
		}

		return fn(envelope.EncryptionPrivateKey(k.encryption.Bytes()))
	})
}

func (k *identityKeys) withGate(ctx context.Context, fn func() error) error {
	if k == nil {
		return closedError()
	}

	select {
	case <-ctx.Done():
		return werr.Wrapf(ctx.Err(), "acquiring identity custody")
	case <-k.gate:
	}
	defer func() { k.gate <- struct{}{} }()

	return fn()
}

func (m *MaterialCustodian) Seal(
	ctx context.Context,
	binding domainsigner.MaterialBinding,
	plaintext *secret.Buf,
) (secret.Sealed, error) {
	var result secret.Sealed
	err := m.withProtector(ctx, func(protector *Protector) error {
		var sealErr error
		result, sealErr = protector.Seal(plaintext, materialAAD(m.signerID, binding))

		return sealErr
	})

	return result, err
}

func (m *MaterialCustodian) Open(
	ctx context.Context,
	binding domainsigner.MaterialBinding,
	sealed secret.Sealed,
) (*secret.Buf, error) {
	var result *secret.Buf
	err := m.withProtector(ctx, func(protector *Protector) error {
		var openErr error
		result, openErr = protector.Unseal(sealed, materialAAD(m.signerID, binding))

		return openErr
	})

	return result, err
}

func materialAAD(signerID ids.SignerID, binding domainsigner.MaterialBinding) secret.AAD {
	return secret.MaterialAAD(
		signerID,
		binding.AccountID,
		binding.KeyEpoch,
		binding.Suite,
		binding.BackendVersion,
	)
}

func (r *RecoveryCustodian) Seal(
	ctx context.Context,
	binding domainsigner.RecoveryKeyBinding,
	plaintext *secret.Buf,
) (secret.Sealed, error) {
	var result secret.Sealed
	err := r.withProtector(ctx, func(protector *Protector) error {
		var sealErr error
		result, sealErr = protector.Seal(plaintext, recoveryKeyAAD(r.signerID, binding))

		return sealErr
	})

	return result, err
}

func (r *RecoveryCustodian) Open(
	ctx context.Context,
	binding domainsigner.RecoveryKeyBinding,
	sealed secret.Sealed,
) (*secret.Buf, error) {
	var result *secret.Buf
	err := r.withProtector(ctx, func(protector *Protector) error {
		var openErr error
		result, openErr = protector.Unseal(sealed, recoveryKeyAAD(r.signerID, binding))

		return openErr
	})

	return result, err
}

func recoveryKeyAAD(signerID ids.SignerID, binding domainsigner.RecoveryKeyBinding) secret.RecoveryKeyAAD {
	return secret.RecoveryKeyAAD{SignerID: signerID, VaultID: binding.VaultID, Issue: binding.Issue}
}

func (r *RecoveryCustodian) withProtector(ctx context.Context, fn func(*Protector) error) error {
	if r == nil {
		return closedError()
	}

	select {
	case <-ctx.Done():
		return werr.Wrapf(ctx.Err(), "acquiring recovery key custody")
	case <-r.gate:
	}
	defer func() { r.gate <- struct{}{} }()

	if r.protector == nil {
		return closedError()
	}

	return fn(r.protector)
}

// close drops this custodian's reference to the shared protector. The
// protector itself is closed by the material custodian, after this.
func (r *RecoveryCustodian) close(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return werr.Wrapf(ctx.Err(), "closing recovery key custody")
	case <-r.gate:
	}
	defer func() { r.gate <- struct{}{} }()

	r.protector = nil

	return nil
}

func (m *MaterialCustodian) withProtector(ctx context.Context, fn func(*Protector) error) error {
	if m == nil {
		return closedError()
	}

	select {
	case <-ctx.Done():
		return werr.Wrapf(ctx.Err(), "acquiring material custody")
	case <-m.gate:
	}
	defer func() { m.gate <- struct{}{} }()

	if m.protector == nil {
		return closedError()
	}

	return fn(m.protector)
}

func (c *APICustodian) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.rpcSource.close()
	if c.keys == nil {
		return nil
	}

	err := c.keys.close(ctx)
	if err == nil {
		c.totp.close()
	}

	return err
}

func (c *SignerCustodian) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}

	if c.keys != nil {
		closeErr := c.keys.close(ctx)
		if closeErr != nil {
			return closeErr
		}
	}
	if c.recovery != nil {
		closeErr := c.recovery.close(ctx)
		if closeErr != nil {
			return closeErr
		}
	}
	if c.material != nil {
		return c.material.close(ctx)
	}

	return nil
}

func (k *identityKeys) close(ctx context.Context) error {
	return k.withGate(ctx, func() error {
		k.identity.Zero()
		k.encryption.Zero()
		k.identity = nil
		k.encryption = nil

		return nil
	})
}

func (m *MaterialCustodian) close(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return werr.Wrapf(ctx.Err(), "closing material custody")
	case <-m.gate:
	}
	defer func() { m.gate <- struct{}{} }()

	if m.protector == nil {
		return nil
	}
	err := m.protector.Close()
	m.protector = nil

	return err
}

func closedError() error {
	return werr.Wrapf(errorz.StorageFailure, "identity custodian is closed")
}
