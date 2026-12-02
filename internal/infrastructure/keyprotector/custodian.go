package keyprotector

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

const masterKeyFilename = "master.key"

// APICustodian retains identity signing and distinct narrow TOTP/RPC-purpose keys.
// Root and encryption-private capabilities are destroyed before OpenAPI returns.
type APICustodian struct {
	totp      *totpProtector
	rpcSource *rpcSourceProtector
	metadata  domainsigner.Identity
	keys      *identityKeys
}

// SignerCustodian owns the signer process's identity/envelope capabilities
// and its separately exposed account-material capability.
type SignerCustodian struct {
	metadata domainsigner.Identity
	keys     *identityKeys
	material *MaterialCustodian
}

type identityKeys struct {
	gate       chan struct{}
	identity   *secretbuf.Buf
	encryption *secretbuf.Buf
}

func newIdentityKeys(identityKey, encryptionKey *secretbuf.Buf) *identityKeys {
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

// OpenAPI opens an existing identity without creating either half of it.
func OpenAPI(
	ctx context.Context,
	dataDir string,
	store domainsigner.IdentityReader,
) (*APICustodian, error) {
	bundle, err := store.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading signer identity: %w", err)
	}
	if bundle == nil {
		return nil, fmt.Errorf("loading signer identity: %w", domainsigner.ErrIdentityNotInitialized)
	}

	protector, err := Open(filepath.Join(dataDir, masterKeyFilename))
	if err != nil {
		return nil, fmt.Errorf("opening signer identity protector: %w", err)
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

		return nil, fmt.Errorf("closing API identity protector: %w", err)
	}

	return &APICustodian{metadata: metadata, keys: keys, totp: totp, rpcSource: rpcSource}, nil
}

// OpenSigner opens the existing identity or completes first boot. It creates
// the root file exclusively and inserts the encrypted singleton without ever
// replacing an identity installed by a concurrent process.
func OpenSigner(
	ctx context.Context,
	dataDir string,
	store domainsigner.IdentityStore,
) (*SignerCustodian, error) {
	bundle, err := store.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading signer identity: %w", err)
	}

	masterPath := filepath.Join(dataDir, masterKeyFilename)
	if bundle != nil {
		return openSignerBundle(masterPath, bundle)
	}

	protector, err := openOrCreate(masterPath)
	if err != nil {
		return nil, fmt.Errorf("preparing signer identity protector: %w", err)
	}

	candidate, err := createIdentity(protector)
	if err != nil {
		_ = protector.Close()

		return nil, err
	}

	inserted, err := store.Insert(ctx, candidate)
	if err != nil {
		_ = protector.Close()

		return nil, fmt.Errorf("storing signer identity: %w", err)
	}
	if inserted {
		return openSignerWithProtector(protector, candidate)
	}

	// Another process installed the singleton. Never use or replace our
	// candidate: load and validate the winner under the shared exclusive key.
	winner, err := store.Get(ctx)
	if err != nil {
		_ = protector.Close()

		return nil, fmt.Errorf("loading concurrently installed signer identity: %w", err)
	}
	if winner == nil {
		_ = protector.Close()

		return nil, fmt.Errorf("identity insert lost its race but no winner exists: %w", errorz.StorageFailure)
	}

	return openSignerWithProtector(protector, winner)
}

func openSignerBundle(masterPath string, bundle *domainsigner.Bundle) (*SignerCustodian, error) {
	protector, err := Open(masterPath)
	if err != nil {
		return nil, fmt.Errorf("opening signer identity protector: %w", err)
	}

	return openSignerWithProtector(protector, bundle)
}

func openSignerWithProtector(protector *Protector, bundle *domainsigner.Bundle) (*SignerCustodian, error) {
	metadata, keys, err := openIdentity(protector, bundle)
	if err != nil {
		_ = protector.Close()

		return nil, err
	}

	return &SignerCustodian{
		metadata: metadata,
		keys:     keys,
		material: newMaterialCustodian(protector, bundle.SignerID),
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
	signerID, err := ids.NewSignerID()
	if err != nil {
		return nil, fmt.Errorf("generating signer identity: %w", err)
	}

	identityPublic, identityPrivate, err := identity.Generate(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating identity signing key: %w", err)
	}
	identitySecret := secretbuf.Wrap(identityPrivate)
	defer identitySecret.Zero()

	encryptionPublic, encryptionPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating identity encryption key: %w", err)
	}
	encryptionSecret := secretbuf.Wrap(encryptionPrivate)
	defer encryptionSecret.Zero()

	sealedIdentity, err := protector.Seal(identitySecret, secret.KeyAAD(secret.KindIdentity, signerID))
	if err != nil {
		return nil, fmt.Errorf("sealing identity signing key: %w", err)
	}
	sealedEncryption, err := protector.Seal(encryptionSecret, secret.KeyAAD(secret.KindEncryption, signerID))
	if err != nil {
		return nil, fmt.Errorf("sealing identity encryption key: %w", err)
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
		return domainsigner.Identity{}, nil, fmt.Errorf("stored identity is absent: %w", errorz.StorageFailure)
	}
	if bundle.PartyName != ids.PartyName(bundle.SignerID) {
		return domainsigner.Identity{}, nil, fmt.Errorf(
			"stored identity party name is invalid: %w",
			errorz.StorageFailure,
		)
	}
	err := bundle.IdentityPublicKey.Valid()
	if err != nil {
		return domainsigner.Identity{}, nil, fmt.Errorf("validating stored identity public key: %w", err)
	}
	_, err = ecdh.X25519().NewPublicKey(bundle.EncryptionPublicKey)
	if err != nil {
		return domainsigner.Identity{}, nil, fmt.Errorf("validating stored encryption public key: %w", err)
	}

	identityKey, err := protector.Unseal(
		bundle.SealedIdentityKey,
		secret.KeyAAD(secret.KindIdentity, bundle.SignerID),
	)
	if err != nil {
		return domainsigner.Identity{}, nil, fmt.Errorf("decrypting signer identity key: %w", err)
	}

	encryptionKey, err := protector.Unseal(
		bundle.SealedEncryptionKey,
		secret.KeyAAD(secret.KindEncryption, bundle.SignerID),
	)
	if err != nil {
		identityKey.Zero()

		return domainsigner.Identity{}, nil, fmt.Errorf("decrypting signer encryption key: %w", err)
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

func validatePrivateKeys(identityKey, encryptionKey *secretbuf.Buf, bundle *domainsigner.Bundle) error {
	if len(identityKey.Bytes()) != ed25519.PrivateKeySize {
		return fmt.Errorf("decrypted identity key has an invalid length: %w", errorz.StorageFailure)
	}
	derivedPublic := ed25519.PrivateKey(identityKey.Bytes()).Public()
	derivedIdentity, ok := derivedPublic.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("decrypted identity key has an invalid public key type: %w", errorz.StorageFailure)
	}
	if !bytes.Equal(derivedIdentity, bundle.IdentityPublicKey) {
		return fmt.Errorf("decrypted identity key does not match its public key: %w", errorz.StorageFailure)
	}

	private, err := ecdh.X25519().NewPrivateKey(encryptionKey.Bytes())
	if err != nil {
		return fmt.Errorf("validating decrypted encryption key: %w: %w", errorz.StorageFailure, err)
	}
	if !bytes.Equal(private.PublicKey().Bytes(), bundle.EncryptionPublicKey) {
		return fmt.Errorf("decrypted encryption key does not match its public key: %w", errorz.StorageFailure)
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

// SignDKGAttestation signs this signer's statement of what a finished key
// generation produced. It is on the signer custodian alone: an attestation is
// derived from the share this process holds and from nothing a manager said,
// and no HTTP route reaches it.
func (c *SignerCustodian) SignDKGAttestation(
	ctx context.Context,
	value domainsigner.DKGAttestationCanonical,
) ([]byte, error) {
	if c == nil {
		return nil, closedError()
	}

	return signIdentity(ctx, c.keys, canonical.DomainDKGAttestation, []byte(value))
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
			return fmt.Errorf("sealing relay envelope: %w", sealErr)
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
			return fmt.Errorf("opening relay envelope: %w", openErr)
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
			return fmt.Errorf("signing identity artifact: %w", signErr)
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
		return fmt.Errorf("acquiring identity custody: %w", ctx.Err())
	case <-k.gate:
	}
	defer func() { k.gate <- struct{}{} }()

	return fn()
}

func (m *MaterialCustodian) Seal(
	ctx context.Context,
	binding domainsigner.MaterialBinding,
	plaintext *secretbuf.Buf,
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
) (*secretbuf.Buf, error) {
	var result *secretbuf.Buf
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

func (m *MaterialCustodian) withProtector(ctx context.Context, fn func(*Protector) error) error {
	if m == nil {
		return closedError()
	}

	select {
	case <-ctx.Done():
		return fmt.Errorf("acquiring material custody: %w", ctx.Err())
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
		return fmt.Errorf("closing material custody: %w", ctx.Err())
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
	return fmt.Errorf("identity custodian is closed: %w", errorz.StorageFailure)
}
