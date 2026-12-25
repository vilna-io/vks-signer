//nolint:testpackage // exercises the unexported protector fields, the master key file (masterKeyFilename) and the identity store seam of the custodian.
package keyprotector

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type memoryIdentityStore struct {
	mu      sync.Mutex
	bundle  *domainsigner.Bundle
	inserts int
}

func (s *memoryIdentityStore) Get(_ context.Context) (*domainsigner.Bundle, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.bundle.Clone(), s.bundle != nil, nil
}

func (s *memoryIdentityStore) Insert(_ context.Context, bundle *domainsigner.Bundle) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.inserts++
	if s.bundle != nil {
		return false, nil
	}

	s.bundle = bundle.Clone()

	return true, nil
}

func (s *memoryIdentityStore) snapshot() (*domainsigner.Bundle, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.bundle.Clone(), s.inserts
}

func newSignerDataDir(t *testing.T) string {
	t.Helper()

	return filepath.Join(t.TempDir(), "signer")
}

func createRootKey(t *testing.T, dataDir string) {
	t.Helper()

	require.NoError(t, Create(filepath.Join(dataDir, masterKeyFilename)))
}

func TestOpenSigner_InitializesTheMissingKeyAndIdentity(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(context.WithoutCancel(t.Context()))) })
	metadata, err := custodian.Metadata(t.Context())
	require.NoError(t, err)

	bundle, inserts := store.snapshot()
	require.NotNil(t, bundle)
	require.Equal(t, 1, inserts)
	require.Equal(t, bundle.SignerID, metadata.SignerID)

	info, err := os.Stat(filepath.Join(dataDir, masterKeyFilename))
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
}

func TestOpenSigner_CompletesIdentityCreationWithAnExistingKey(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	createRootKey(t, dataDir)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(context.WithoutCancel(t.Context()))) })

	bundle, inserts := store.snapshot()
	require.NotNil(t, bundle)
	require.Equal(t, 1, inserts)
}

func TestOpenSigner_LoadsTheExistingIdentityWithoutReplacingIt(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	first, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	firstMetadata, err := first.Metadata(t.Context())
	require.NoError(t, err)
	wantSignerID := firstMetadata.SignerID
	require.NoError(t, first.Close(t.Context()))

	second, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close(context.WithoutCancel(t.Context()))) })
	secondMetadata, err := second.Metadata(t.Context())
	require.NoError(t, err)

	_, inserts := store.snapshot()
	require.Equal(t, 1, inserts)
	require.Equal(t, wantSignerID, secondMetadata.SignerID)
}

func TestCustodians_MetadataReturnsClonedPublicKeys(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	signerCustodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	bundle, _ := store.snapshot()
	require.NotNil(t, bundle)

	assertClonedPublicKeys := func(
		t *testing.T,
		metadata func(context.Context) (domainsigner.Identity, error),
	) {
		t.Helper()

		wantIdentity := slices.Clone(bundle.IdentityPublicKey)
		wantEncryption := slices.Clone(bundle.EncryptionPublicKey)
		first, metadataErr := metadata(t.Context())
		require.NoError(t, metadataErr)
		require.Equal(t, wantIdentity, first.IdentityPublicKey)
		require.Equal(t, wantEncryption, first.EncryptionPublicKey)

		first.IdentityPublicKey[0] ^= 0xff
		first.EncryptionPublicKey[0] ^= 0xff

		second, metadataErr := metadata(t.Context())
		require.NoError(t, metadataErr)
		require.Equal(t, wantIdentity, second.IdentityPublicKey)
		require.Equal(t, wantEncryption, second.EncryptionPublicKey)
	}

	assertClonedPublicKeys(t, signerCustodian.Metadata)
	require.NoError(t, signerCustodian.Close(t.Context()))

	apiCustodian, err := OpenAPI(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, apiCustodian.Close(context.WithoutCancel(t.Context()))) })
	assertClonedPublicKeys(t, apiCustodian.Metadata)
}

func TestOpenSigner_RefusesAnIdentityWithoutItsRootKey(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	require.NoError(t, custodian.Close(t.Context()))
	require.NoError(t, os.Remove(filepath.Join(dataDir, masterKeyFilename)))

	_, err = OpenSigner(t.Context(), dataDir, store)
	require.Error(t, err)

	_, inserts := store.snapshot()
	require.Equal(t, 1, inserts)
	_, statErr := os.Stat(filepath.Join(dataDir, masterKeyFilename))
	require.ErrorIs(t, statErr, fs.ErrNotExist)
}

func TestOpenSigner_RefusesUnsafeRootKeyPermissions(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	require.NoError(t, custodian.Close(t.Context()))
	require.NoError(t, os.Chmod(filepath.Join(dataDir, masterKeyFilename), 0o644))

	_, err = OpenSigner(t.Context(), dataDir, store)
	require.Error(t, err)
	require.ErrorContains(t, err, "mode")
}

func TestOpenSigner_RefusesACorruptRootKey(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	require.NoError(t, custodian.Close(t.Context()))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, masterKeyFilename), []byte("corrupt"), 0o600))

	_, err = OpenSigner(t.Context(), dataDir, store)
	require.Error(t, err)
}

func TestOpenSigner_RefusesAnIdentityEncryptedUnderAnotherRootKey(t *testing.T) {
	t.Parallel()

	firstDataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), firstDataDir, store)
	require.NoError(t, err)
	require.NoError(t, custodian.Close(t.Context()))

	secondDataDir := newSignerDataDir(t)
	createRootKey(t, secondDataDir)

	_, err = OpenSigner(t.Context(), secondDataDir, store)
	require.Error(t, err)
	require.ErrorContains(t, err, "decrypt")

	_, inserts := store.snapshot()
	require.Equal(t, 1, inserts)
}

func TestOpenSigner_ConcurrentInitializationNeverReplacesTheWinner(t *testing.T) {
	t.Parallel()

	const attempts = 12

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}
	results := make(chan *SignerCustodian, attempts)
	errorsChannel := make(chan error, attempts)

	var wait sync.WaitGroup
	wait.Add(attempts)
	for range attempts {
		go func() {
			defer wait.Done()

			custodian, err := OpenSigner(t.Context(), dataDir, store)
			if err != nil {
				errorsChannel <- err

				return
			}

			results <- custodian
		}()
	}

	wait.Wait()
	close(results)
	close(errorsChannel)

	bundle, _ := store.snapshot()
	require.NotNil(t, bundle)

	successes := 0
	for custodian := range results {
		successes++
		metadata, metadataErr := custodian.Metadata(t.Context())
		require.NoError(t, metadataErr)
		require.Equal(t, bundle.SignerID, metadata.SignerID)
		require.NoError(t, custodian.Close(t.Context()))
	}
	require.Positive(t, successes)

	for err := range errorsChannel {
		require.NotErrorIs(t, err, context.Canceled)
	}

	reopened, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	metadata, err := reopened.Metadata(t.Context())
	require.NoError(t, err)
	require.Equal(t, bundle.SignerID, metadata.SignerID)
	require.NoError(t, reopened.Close(t.Context()))
}

func TestOpenAPI_NeverInitializesMissingState(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	_, err := OpenAPI(t.Context(), dataDir, store)
	require.Error(t, err)
	require.ErrorIs(t, err, domainsigner.ErrIdentityNotInitialized)

	_, inserts := store.snapshot()
	require.Zero(t, inserts)
	_, statErr := os.Stat(filepath.Join(dataDir, masterKeyFilename))
	require.ErrorIs(t, statErr, fs.ErrNotExist)
}

func TestOpenAPI_RetainsOnlyFixedDomainIdentitySigning(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}
	signerCustodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	require.NoError(t, signerCustodian.Close(t.Context()))
	bundle, _ := store.snapshot()
	rootInfo, err := os.Stat(filepath.Join(dataDir, masterKeyFilename))
	require.NoError(t, err)

	apiCustodian, err := OpenAPI(t.Context(), dataDir, store)
	require.NoError(t, err)
	require.Nil(t, apiCustodian.keys.encryption)
	metadata, err := apiCustodian.Metadata(t.Context())
	require.NoError(t, err)
	require.Equal(t, bundle.SignerID, metadata.SignerID)

	challenge := domainsigner.EnrollmentChallengeCanonical{0x00, 0xff, 0x01}
	signature, err := apiCustodian.SignEnrollmentChallenge(t.Context(), challenge)
	require.NoError(t, err)
	require.NoError(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainEnrollmentChallenge,
		challenge,
		signature,
	))
	require.Error(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainVaultAcceptance,
		challenge,
		signature,
	))

	require.NoError(t, apiCustodian.Close(t.Context()))
	_, err = apiCustodian.Metadata(t.Context())
	require.Error(t, err)
	_, err = apiCustodian.SignEnrollmentChallenge(t.Context(), challenge)
	require.Error(t, err)
	require.NoError(t, apiCustodian.Close(t.Context()))

	rootInfoAfter, err := os.Stat(filepath.Join(dataDir, masterKeyFilename))
	require.NoError(t, err)
	require.Equal(t, rootInfo.ModTime(), rootInfoAfter.ModTime(), "API must not replace the root key")
	_, inserts := store.snapshot()
	require.Equal(t, 1, inserts, "API must not replace the identity")
}

func TestAPICustodian_EachDecisionMethodPinsItsReviewedDomain(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}
	signerCustodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	require.NoError(t, signerCustodian.Close(t.Context()))
	bundle, _ := store.snapshot()

	apiCustodian, err := OpenAPI(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, apiCustodian.Close(context.WithoutCancel(t.Context()))) })

	vaultBytes := domainsigner.VaultDecisionCanonical{0x10, 0x11}
	vaultSignature, err := apiCustodian.SignVaultDecisionCanonical(t.Context(), vaultBytes)
	require.NoError(t, err)
	require.NoError(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainVaultAcceptance,
		vaultBytes,
		vaultSignature,
	))

	transactionBytes := domainsigner.TransactionDecisionCanonical{0x20, 0x21}
	transactionSignature, err := apiCustodian.SignTransactionDecisionCanonical(t.Context(), transactionBytes)
	require.NoError(t, err)
	require.NoError(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainTransactionApproval,
		transactionBytes,
		transactionSignature,
	))
	require.Error(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainVaultAcceptance,
		transactionBytes,
		transactionSignature,
	))

	auditBytes := domainsigner.AuditEventCanonical{0x30, 0x31}
	auditSignature, err := apiCustodian.SignAuditEvent(t.Context(), auditBytes)
	require.NoError(t, err)
	require.NoError(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainAuditEvent,
		auditBytes,
		auditSignature,
	))
	require.Error(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainTransactionApproval,
		auditBytes,
		auditSignature,
	))
}

func TestCustodians_CloseZeroizesPrivateKeysWithinTheDeadline(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	store := &memoryIdentityStore{}

	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	bundle, _ := store.snapshot()
	hello := domainsigner.SessionHelloCanonical{0x30, 0x31}
	signature, err := custodian.SignSessionHello(t.Context(), hello)
	require.NoError(t, err)
	require.NoError(t, identity.Verify(
		bundle.IdentityPublicKey,
		canonical.DomainSignerHello,
		hello,
		signature,
	))
	binding := domainsigner.MaterialBinding{
		AccountID:      ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-000000000301")),
		KeyEpoch:       4,
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		BackendVersion: "cb-mpc/v1",
	}
	plaintext := secret.WrapBuf([]byte{0x00, 0xff, 0x80})
	defer plaintext.Zero()
	sealed, err := custodian.Material().Seal(t.Context(), binding, plaintext)
	require.NoError(t, err)
	opened, err := custodian.Material().Open(t.Context(), binding, sealed)
	require.NoError(t, err)
	require.Equal(t, plaintext.Bytes(), opened.Bytes())
	opened.Zero()

	identityView := custodian.keys.identity.Bytes()
	encryptionView := custodian.keys.encryption.Bytes()
	masterView := custodian.material.protector.master.Bytes()

	closeCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	require.NoError(t, custodian.Close(closeCtx))
	require.Equal(t, make([]byte, len(identityView)), identityView)
	require.Equal(t, make([]byte, len(encryptionView)), encryptionView)
	require.Equal(t, make([]byte, len(masterView)), masterView)

	secondCloseCtx, secondCancel := context.WithTimeout(t.Context(), time.Second)
	defer secondCancel()
	require.NoError(t, custodian.Close(secondCloseCtx))

	_, err = custodian.Metadata(t.Context())
	require.Error(t, err)
	_, err = custodian.SignSessionHello(t.Context(), hello)
	require.Error(t, err)
	_, err = custodian.Material().Open(t.Context(), binding, sealed)
	require.Error(t, err)
}

func TestOpenSigner_WrapsStoreFailuresWithoutLeakingState(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("storage unavailable")
	store := failingIdentityStore{err: wantErr}

	_, err := OpenSigner(t.Context(), newSignerDataDir(t), store)
	require.ErrorIs(t, err, wantErr)
}

type failingIdentityStore struct{ err error }

func (s failingIdentityStore) Get(context.Context) (*domainsigner.Bundle, bool, error) {
	return nil, false, s.err
}

func (s failingIdentityStore) Insert(context.Context, *domainsigner.Bundle) (bool, error) {
	return false, s.err
}

// The worker's own vault decision is a rejection by this signer and nothing
// else: the decision word, the signer id and the signing domain are fixed by
// the custodian, and only the version hash and the instant are the caller's.
func TestOwnVaultRejectionIsARejectionByThisSigner(t *testing.T) {
	t.Parallel()

	store := &memoryIdentityStore{}
	custodian, err := OpenSigner(t.Context(), newSignerDataDir(t), store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(context.WithoutCancel(t.Context()))) })
	bundle, _ := store.snapshot()

	vaultHash := artifact.Hash([]byte("a later version of a vault"))
	decidedAt := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC).UnixMilli()

	stored, err := custodian.SignOwnVaultRejection(t.Context(), vaultHash, decidedAt)
	require.NoError(t, err)

	signed, err := artifact.Decode(stored)
	require.NoError(t, err)

	decision, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	require.NoError(t, err)
	require.Equal(t, artifacts.DecisionRejected, decision.Decision)
	require.Equal(t, bundle.SignerID.UUID(), decision.SignerID)
	require.Equal(t, vaultHash, decision.VaultHash)
	require.Equal(t, decidedAt, decision.DecidedAtUnixMs)
	require.Equal(t, artifacts.VaultAcceptanceVersion, decision.Version)

	decision.IdentitySignature = signed.IdentitySignature
	require.NoError(t, decision.Verify(bundle.IdentityPublicKey))
	require.Error(t, identity.Verify(
		bundle.IdentityPublicKey, canonical.DomainAuditEvent, signed.Canonical, signed.IdentitySignature,
	), "the rejection verifies under another domain")

	for _, refused := range []struct {
		name string
		hash string
		at   int64
	}{
		{name: "a hash that is no version hash", hash: "not a hash", at: decidedAt},
		{name: "no hash at all", hash: "", at: decidedAt},
		{name: "no instant", hash: vaultHash, at: 0},
		{name: "an instant before the epoch", hash: vaultHash, at: -1},
	} {
		_, err = custodian.SignOwnVaultRejection(t.Context(), refused.hash, refused.at)
		require.Error(t, err, refused.name)
	}

	require.NoError(t, custodian.Close(t.Context()))
	_, err = custodian.SignOwnVaultRejection(t.Context(), vaultHash, decidedAt)
	require.Error(t, err, "a closed custodian signed")
}

func openTestSigner(t *testing.T, dataDir string) (*SignerCustodian, *domainsigner.Bundle) {
	t.Helper()

	store := &memoryIdentityStore{}
	custodian, err := OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(context.WithoutCancel(t.Context()))) })
	bundle, _ := store.snapshot()

	return custodian, bundle
}

func TestARecoveryKeyOpensOnlyUnderItsVaultAndIssue(t *testing.T) {
	t.Parallel()

	dataDir := newSignerDataDir(t)
	custodian, bundle := openTestSigner(t, dataDir)
	// Another identity under the same root key: only the signer id differs.
	other, otherBundle := openTestSigner(t, dataDir)
	require.NotEqual(t, bundle.SignerID, otherBundle.SignerID)

	vaultID := ids.VaultID(uuid.New())
	binding := domainsigner.RecoveryKeyBinding{VaultID: vaultID, Issue: 1}
	plaintext := []byte("a recovery private key")

	sealed, err := custodian.Recovery().Seal(t.Context(), binding, secret.WrapBuf(slices.Clone(plaintext)))
	require.NoError(t, err)

	opened, err := custodian.Recovery().Open(t.Context(), binding, sealed)
	require.NoError(t, err)
	require.Equal(t, plaintext, opened.Bytes())
	opened.Zero()

	refusals := map[string]func() error{
		"another vault": func() error {
			_, openErr := custodian.Recovery().Open(t.Context(),
				domainsigner.RecoveryKeyBinding{VaultID: ids.VaultID(uuid.New()), Issue: 1}, sealed)

			return openErr
		},
		"another issue": func() error {
			_, openErr := custodian.Recovery().Open(t.Context(),
				domainsigner.RecoveryKeyBinding{VaultID: vaultID, Issue: 2}, sealed)

			return openErr
		},
		"another signer": func() error {
			_, openErr := other.Recovery().Open(t.Context(), binding, sealed)

			return openErr
		},
		"a material binding with the same id bytes": func() error {
			_, openErr := custodian.recovery.protector.Unseal(sealed, secret.MaterialAAD(
				bundle.SignerID, ids.AccountID(vaultID), 1, "", "",
			))

			return openErr
		},
		"a key binding of the recovery kind": func() error {
			_, openErr := custodian.recovery.protector.Unseal(sealed,
				secret.KeyAAD(secret.KindRecoveryKey, bundle.SignerID))

			return openErr
		},
	}
	for name, open := range refusals {
		require.ErrorIs(t, open(), errorz.BackendFailure, "%s opened the recovery key", name)
	}
}

func TestTheRecoveryCustodianCannotOpenMaterial(t *testing.T) {
	t.Parallel()

	custodian, _ := openTestSigner(t, newSignerDataDir(t))

	accountID := uuid.New()
	sealed, err := custodian.Material().Seal(t.Context(), domainsigner.MaterialBinding{
		AccountID:      ids.AccountID(accountID),
		KeyEpoch:       1,
		Suite:          "",
		BackendVersion: "",
	}, secret.WrapBuf([]byte("account material")))
	require.NoError(t, err)

	_, err = custodian.Recovery().Open(t.Context(),
		domainsigner.RecoveryKeyBinding{VaultID: ids.VaultID(accountID), Issue: 1}, sealed)
	require.ErrorIs(t, err, errorz.BackendFailure)

	require.NoError(t, custodian.Close(t.Context()))
	_, err = custodian.Recovery().Seal(t.Context(),
		domainsigner.RecoveryKeyBinding{VaultID: ids.VaultID(accountID), Issue: 1}, secret.WrapBuf([]byte("x")))
	require.Error(t, err, "a closed custodian sealed")
}

func TestOwnRecoveryKeyIsSignedByThisSigner(t *testing.T) {
	t.Parallel()

	custodian, bundle := openTestSigner(t, newSignerDataDir(t))

	vaultID := ids.VaultID(uuid.New())
	publicKey := []byte("an opaque recovery public key")
	createdAt := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC).UnixMilli()

	signed, err := custodian.SignRecoveryKey(t.Context(), vaultID, 1, []uint64{1}, publicKey, createdAt)
	require.NoError(t, err)

	key, err := artifacts.DecodeRecoveryKey(signed.Canonical)
	require.NoError(t, err)
	key.IdentitySignature = signed.IdentitySignature
	require.NoError(t, key.Verify(bundle.IdentityPublicKey))
	require.Equal(t, bundle.SignerID.UUID(), key.SignerID)
	require.Equal(t, vaultID.UUID(), key.VaultID)
	require.Equal(t, uint64(1), key.Issue)
	require.Equal(t, []uint64{1}, key.HeldIssues)
	require.Equal(t, publicKey, key.PublicKey)
	require.Equal(t, createdAt, key.CreatedAtUnixMs)
	require.Equal(t, artifacts.RecoveryKeyVersion, key.Version)

	_, err = custodian.SignRecoveryKey(t.Context(), vaultID, 1, []uint64{1, 2}, publicKey, createdAt)
	require.ErrorIs(t, err, errorz.BackendFailure, "a held list not ending in the issue was signed")
	_, err = custodian.SignRecoveryKey(t.Context(), vaultID, 2, []uint64{1}, publicKey, createdAt)
	require.ErrorIs(t, err, errorz.BackendFailure, "an issue the held list does not end in was signed")
}

func TestOwnShareBackupAndAttestationCarryThisSignersID(t *testing.T) {
	t.Parallel()

	custodian, bundle := openTestSigner(t, newSignerDataDir(t))

	foreign := uuid.New()
	seat := artifacts.SeatPrefix + uuid.NewString()
	vaultHash := artifact.Hash([]byte("a vault version"))
	keySetHash := artifact.Hash([]byte("a recovery key set"))
	// The secp256k1 generator, compressed: a valid point and no key.
	ownPublicShare, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	require.NoError(t, err)

	backupSigned, err := custodian.SignShareBackup(t.Context(), artifacts.ShareBackup{
		Version:           0,
		VaultID:           uuid.New(),
		AccountID:         uuid.New(),
		Seat:              seat,
		SignerID:          foreign,
		VaultHash:         vaultHash,
		KeySetHash:        keySetHash,
		RoundID:           uuid.New(),
		OwnPublicShare:    ownPublicShare,
		PublicShare:       []byte("an opaque public part"),
		Ciphertext:        []byte("an opaque ciphertext"),
		CreatedAtUnixMs:   1,
		IdentitySignature: nil,
	})
	require.NoError(t, err)

	backup, err := artifacts.DecodeShareBackup(backupSigned.Canonical)
	require.NoError(t, err)
	backup.IdentitySignature = backupSigned.IdentitySignature
	require.NoError(t, backup.Verify(bundle.IdentityPublicKey))
	require.Equal(t, bundle.SignerID.UUID(), backup.SignerID)

	attestationSigned, err := custodian.SignBackupAttestation(t.Context(), artifacts.BackupAttestation{
		Version:           0,
		VaultID:           backup.VaultID,
		AccountID:         backup.AccountID,
		VaultHash:         vaultHash,
		KeySetHash:        keySetHash,
		RoundID:           backup.RoundID,
		SignerID:          foreign,
		Backups:           []artifacts.BackupRef{{Seat: seat, BackupHash: backup.Hash()}},
		CreatedAtUnixMs:   1,
		IdentitySignature: nil,
	})
	require.NoError(t, err)

	attestation, err := artifacts.DecodeBackupAttestation(attestationSigned.Canonical)
	require.NoError(t, err)
	attestation.IdentitySignature = attestationSigned.IdentitySignature
	require.NoError(t, attestation.Verify(bundle.IdentityPublicKey))
	require.Equal(t, bundle.SignerID.UUID(), attestation.SignerID)

	_, err = custodian.SignBackupAttestation(t.Context(), artifacts.BackupAttestation{
		Version:           0,
		VaultID:           backup.VaultID,
		AccountID:         backup.AccountID,
		VaultHash:         vaultHash,
		KeySetHash:        keySetHash,
		RoundID:           backup.RoundID,
		SignerID:          foreign,
		Backups:           nil,
		CreatedAtUnixMs:   1,
		IdentitySignature: nil,
	})
	require.ErrorIs(t, err, errorz.BackendFailure, "an attestation of no copies was signed")
}

// A key attestation is signed with this signer's identity key and carries
// this signer's id and identity key whatever value names; a value the
// attestation's own rules refuse is not signed.
func TestOwnKeyAttestationIsSignedByThisSigner(t *testing.T) {
	t.Parallel()

	custodian, bundle := openTestSigner(t, newSignerDataDir(t))

	// The secp256k1 generator, uncompressed and compressed: valid points and
	// no key.
	publicKey, err := hex.DecodeString("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	require.NoError(t, err)
	ownPublicShare, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	require.NoError(t, err)

	value := artifacts.KeyAttestation{
		Version:             0,
		AccountID:           uuid.New(),
		AccountManifestHash: artifact.Hash([]byte("an account manifest")),
		KeyEpoch:            0,
		AttemptID:           uuid.New(),
		PublicKey:           publicKey,
		Address:             "an address",
		SignerID:            uuid.New(),
		Seat:                artifacts.SeatPrefix + uuid.NewString(),
		OwnPublicShare:      ownPublicShare,
		Origin:              artifacts.KeyOriginDKG,
		BaseCertificateHash: "",
		IdentityPublicKey:   nil,
		CreatedAtUnixMs:     1,
		IdentitySignature:   nil,
	}

	signed, err := custodian.SignKeyAttestation(t.Context(), value)
	require.NoError(t, err)

	attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
	require.NoError(t, err)
	attestation.IdentitySignature = signed.IdentitySignature

	profile, known := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, known)
	require.NoError(t, attestation.Verify(bundle.IdentityPublicKey, profile))
	require.Equal(t, bundle.SignerID.UUID(), attestation.SignerID)
	require.Equal(t, bundle.IdentityPublicKey, attestation.IdentityPublicKey)
	require.Equal(t, value.Seat, attestation.Seat)
	require.Equal(t, ownPublicShare, attestation.OwnPublicShare)

	refused := value
	refused.BaseCertificateHash = artifact.Hash([]byte("a certificate"))
	_, err = custodian.SignKeyAttestation(t.Context(), refused)
	require.ErrorIs(t, err, errorz.BackendFailure, "a generated key naming a base certificate was signed")
}

// The test seam signs a DKG attestation with this signer's identity key and
// id, as the attestations of a first-layout certificate are.
func TestTheDKGAttestationSeamSignsWithThisSigner(t *testing.T) {
	t.Parallel()

	custodian, bundle := openTestSigner(t, newSignerDataDir(t))

	attestation, err := SignDKGAttestationForTest(t.Context(), custodian, artifacts.DKGAttestation{
		AccountID:           uuid.New(),
		AccountManifestHash: artifact.Hash([]byte("an account manifest")),
		AttemptID:           uuid.New(),
		PublicKey:           []byte("an account key"),
		Address:             "an address",
		SignerID:            uuid.New(),
		CreatedAtUnixMs:     1,
	})
	require.NoError(t, err)

	require.Equal(t, bundle.SignerID.UUID(), attestation.SignerID)
	require.Equal(t, bundle.IdentityPublicKey, attestation.IdentityPublicKey)
	require.NoError(t, identity.Verify(bundle.IdentityPublicKey, canonical.DomainDKGAttestation,
		attestation.Canonical(), attestation.IdentitySignature))
}

// The API process never holds a recovery private key and never signs a
// backup artifact: its custodian has none of these methods.
func TestTheAPICustodianHasNoRecoveryCapability(t *testing.T) {
	t.Parallel()

	type recoveryCapable interface {
		Recovery() *RecoveryCustodian
	}
	type recoveryKeySigner interface {
		SignRecoveryKey(ctx context.Context, vaultID ids.VaultID, issue uint64, heldIssues []uint64,
			publicKey []byte, createdAtUnixMs int64) (artifact.Signed, error)
	}
	type shareBackupSigner interface {
		SignShareBackup(ctx context.Context, value artifacts.ShareBackup) (artifact.Signed, error)
	}
	type backupAttestationSigner interface {
		SignBackupAttestation(ctx context.Context, value artifacts.BackupAttestation) (artifact.Signed, error)
	}

	var (
		_ recoveryCapable         = (*SignerCustodian)(nil)
		_ recoveryKeySigner       = (*SignerCustodian)(nil)
		_ shareBackupSigner       = (*SignerCustodian)(nil)
		_ backupAttestationSigner = (*SignerCustodian)(nil)
	)

	var api any = (*APICustodian)(nil)
	_, ok := api.(recoveryCapable)
	require.False(t, ok, "the API custodian exposes recovery key custody")
	_, ok = api.(recoveryKeySigner)
	require.False(t, ok, "the API custodian signs recovery keys")
	_, ok = api.(shareBackupSigner)
	require.False(t, ok, "the API custodian signs share backups")
	_, ok = api.(backupAttestationSigner)
	require.False(t, ok, "the API custodian signs backup attestations")
}

// The API process never opens a recovery key or a restore part and never
// signs a restore artifact: its custodian has none of the restore methods.
func TestTheAPICustodianHasNoRestoreCapability(t *testing.T) {
	t.Parallel()

	restoreMethods := []string{
		"Restore",
		"OpenRecoveryKey",
		"SealRestorePart",
		"SignRestoreRefusal",
		"OpenRestoreParts",
		"SignShareRestoreAttestation",
		"SealMaterial",
	}

	signer := reflect.TypeFor[*SignerCustodian]()
	_, found := signer.MethodByName("Restore")
	require.True(t, found, "the signer custodian has no restore capability")

	restore := reflect.TypeFor[*RestoreCustodian]()
	api := reflect.TypeFor[*APICustodian]()

	for _, name := range restoreMethods {
		if name != "Restore" {
			_, found = restore.MethodByName(name)
			require.True(t, found, "the restore custodian lacks %s", name)
		}

		_, found = api.MethodByName(name)
		require.False(t, found, "the API custodian has %s", name)
	}
}
