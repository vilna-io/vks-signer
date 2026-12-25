package cbmpc

import (
	"bytes"
	"context"
	"errors"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// ownPublicShareLen is the length of a share's own public part: a SEC1
// compressed secp256k1 point.
const ownPublicShareLen = 33

// The share backup calls below share three rules.
//
// Each takes the library gate for ONE library call at a time and gives it
// back between calls, so a ceremony that arrives while a backup runs waits for
// at most one library call.
//
// Every key, blob and ciphertext is opaque: it is handed to cb-mpc as it is
// and never parsed here. What this adapter checks itself is only what it
// builds the call from -- the seats of the version and the key set's entries
// for them -- and the lengths the share backup contract bounds.
//
// The base public-key scheme is cb-mpc's built-in ECIES over P-256, which is
// what passing nil callbacks selects.

// GenerateRecoveryKey generates one recovery key pair: an encryption key
// share backups are made to, returned as is, and its decryption key, which
// belongs to the caller to seal and zero.
func (b *Backend) GenerateRecoveryKey(ctx context.Context) ([]byte, *secret.Buf, error) {
	type pair struct{ ek, dk []byte }

	keys, err := heldCall(ctx, b, func() (pair, error) {
		ek, dk, err := cbmpc.PVEGenerateBasePKEECIESP256Keypair()
		if err != nil {
			return pair{ek: nil, dk: dk}, backendError(opBackupRecoveryKey, err)
		}

		return pair{ek: ek, dk: dk}, nil
	})
	// cb-mpc's own buffer is zeroed however this returns; the caller owns
	// the copy.
	defer cbmpc.Zeroize(keys.dk)

	if err != nil {
		return nil, nil, werr.Wrapf(err, "recovery key")
	}

	if len(keys.ek) == 0 || len(keys.ek) > artifacts.MaxRecoveryPublicKeyBytes {
		return nil, nil, werr.Wrapf(ErrBackendUnclassified,
			"recovery key: the library returned a %d-byte public key, want 1 to %d",
			len(keys.ek), artifacts.MaxRecoveryPublicKeyBytes)
	}

	if len(keys.dk) == 0 {
		return nil, nil, werr.Wrapf(ErrBackendUnclassified, "recovery key: the library returned no private key")
	}

	return keys.ek, secret.WrapBuf(bytes.Clone(keys.dk)), nil
}

// OwnPublicShare returns the public part of this signer's own share: a
// 33-byte compressed point. The material is borrowed, never zeroed.
func (b *Backend) OwnPublicShare(ctx context.Context, material Material) ([]byte, error) {
	_, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return nil, werr.Wrapf(err, "own public share")
	}

	share, err := heldCall(ctx, b, func() ([]byte, error) {
		share, callErr := cbmpc.ECDSAMPGetPublicShareCompressed(keyBlob)
		if callErr != nil {
			return nil, backendError(opBackupPublicShare, callErr)
		}

		return share, nil
	})
	if err != nil {
		return nil, werr.Wrapf(err, "own public share")
	}

	if len(share) != ownPublicShareLen {
		return nil, werr.Wrapf(ErrBackendUnclassified,
			"own public share: the library returned %d bytes, want %d", len(share), ownPublicShareLen)
	}

	return share, nil
}

// EncryptShare encrypts this signer's own share to the recovery keys of
// req.Leaves under req.Label and verifies the result before returning it.
//
// The material must belong to req.Leaves.Version: its framing header must
// name the version's seat rule (MANIFEST_MISMATCH otherwise), and the key set
// must hold one entry for each of the version's seats and no other
// (ErrInvalidAccess otherwise). Both are checked before any library call.
//
// The private scalar is detached from the key blob, encrypted and zeroed on
// every path. The material is borrowed, never zeroed. An error of the
// encryption to the recovery keys, or of its check of its own ciphertext, is
// joined with mpc.ErrShareRefused: those calls run over the keys the caller
// was handed, a malformed recovery key among them. An error of the two calls
// that read only this signer's own key blob (its public share and the
// detached scalar) is this signer's own fault and is not; nor is ending ctx
// before a call.
func (b *Backend) EncryptShare(
	ctx context.Context, req mpc.EncryptShareRequest, material Material,
) (mpc.EncryptedShare, error) {
	none := mpc.EncryptedShare{OwnPublicShare: nil, PublicShare: nil, Ciphertext: nil}

	access, keyBlob, err := ceremonyOf(material, req.Leaves.Version)
	if err != nil {
		return none, werr.Wrapf(err, "encrypt share")
	}

	leaves, err := leavesOf(access, req.Leaves)
	if err != nil {
		return none, werr.Wrapf(err, "encrypt share")
	}

	ownShare, err := heldCall(ctx, b, func() ([]byte, error) {
		share, callErr := cbmpc.ECDSAMPGetPublicShareCompressed(keyBlob)

		return share, ownFault(opBackupPublicShare, callErr)
	})
	if err != nil {
		return none, werr.Wrapf(err, "encrypt share")
	}

	encrypted, err := b.encryptScalar(ctx, keyBlob, leaves, req.Label)
	if err != nil {
		return none, werr.Wrapf(err, "encrypt share")
	}

	err = b.verifyCiphertext(ctx, leaves, encrypted.Ciphertext, ownShare, req.Label)
	if err != nil {
		return none, werr.Wrapf(err, "encrypt share: verifying its own ciphertext")
	}

	encrypted.OwnPublicShare = ownShare

	return encrypted, nil
}

// encryptScalar detaches the private scalar from keyBlob, encrypts it to
// leaves and zeroes it. What it returns carries the detached public blob and
// the ciphertext, not yet the own public share. The two library calls take the
// gate one at a time.
func (b *Backend) encryptScalar(
	ctx context.Context, keyBlob []byte, leaves backupLeaves, label string,
) (mpc.EncryptedShare, error) {
	none := mpc.EncryptedShare{OwnPublicShare: nil, PublicShare: nil, Ciphertext: nil}

	type detached struct{ public, scalar []byte }

	parts, err := heldCall(ctx, b, func() (detached, error) {
		public, scalar, callErr := cbmpc.ECDSAMPDetachPrivateScalar(keyBlob)

		return detached{public: public, scalar: scalar}, ownFault(opBackupDetach, callErr)
	})
	// The scalar is zeroed however this returns, a failed detach included.
	defer cbmpc.Zeroize(parts.scalar)

	if err != nil {
		return none, err
	}

	if b.observe.scalar != nil {
		b.observe.scalar(parts.scalar)
	}

	ciphertext, err := heldCall(ctx, b, func() ([]byte, error) {
		ciphertext, callErr := cbmpc.PVEACEncrypt(nil, cbmpc.CurveSecp256k1, leaves.tree, leaves.names, leaves.keys,
			[]byte(label), [][]byte{parts.scalar})

		return ciphertext, refused(opBackupEncrypt, callErr)
	})
	if err != nil {
		return none, err
	}

	return mpc.EncryptedShare{OwnPublicShare: nil, PublicShare: parts.public, Ciphertext: ciphertext}, nil
}

// VerifyShare checks another holder's encrypted copy of its share, one library
// call at a time:
//
//   - the public share read out of req.PublicShare equals req.OwnPublicShare;
//   - the account key read out of req.PublicShare equals req.AccountPublicKey;
//   - req.Ciphertext encrypts the scalar behind req.OwnPublicShare to
//     req.Leaves under req.Label.
//
// The key set must hold one entry for each seat of req.Leaves.Version
// (ErrInvalidAccess otherwise, before any library call): it is the caller's
// own, not a value of the copy. Every library error and every mismatch is
// joined with mpc.ErrShareRefused; ending ctx before a call is not.
func (b *Backend) VerifyShare(ctx context.Context, req mpc.VerifyShareRequest) error {
	access, err := accessFrom(req.Leaves.Version)
	if err != nil {
		return werr.Wrapf(err, "verify share")
	}

	leaves, err := leavesOf(access, req.Leaves)
	if err != nil {
		return werr.Wrapf(err, "verify share")
	}

	err = checkCopyBounds(req.OwnPublicShare, req.PublicShare, req.Ciphertext)
	if err != nil {
		return werr.Wrapf(err, "verify share")
	}

	share, err := heldCall(ctx, b, func() ([]byte, error) {
		share, callErr := cbmpc.ECDSAMPGetPublicShareCompressed(req.PublicShare)

		return share, refused(opBackupPublicShare, callErr)
	})
	if err != nil {
		return werr.Wrapf(err, "verify share")
	}

	if !bytes.Equal(share, req.OwnPublicShare) {
		return werr.Wrapf(mpc.ErrShareRefused, "verify share: the public blob carries another public share")
	}

	key, err := heldCall(ctx, b, func() ([]byte, error) {
		key, callErr := publicKeySEC1(opBackupPublicKey, req.PublicShare)
		if callErr != nil {
			return nil, werr.Wrap(errors.Join(mpc.ErrShareRefused, callErr))
		}

		return key, nil
	})
	if err != nil {
		return werr.Wrapf(err, "verify share")
	}

	if !bytes.Equal(key, req.AccountPublicKey) {
		return werr.Wrapf(mpc.ErrShareRefused, "verify share: the public blob belongs to another account")
	}

	err = b.verifyCiphertext(ctx, leaves, req.Ciphertext, req.OwnPublicShare, req.Label)
	if err != nil {
		return werr.Wrapf(err, "verify share")
	}

	return nil
}

// checkCopyBounds refuses a copy whose parts are outside the lengths the
// share backup contract allows, before the library sees them.
func checkCopyBounds(ownPublicShare, publicShare, ciphertext []byte) error {
	switch {
	case len(ownPublicShare) != ownPublicShareLen:
		return werr.Wrapf(mpc.ErrShareRefused, "the own public share has %d bytes, want %d",
			len(ownPublicShare), ownPublicShareLen)
	case len(publicShare) == 0 || len(publicShare) > artifacts.MaxBackupPublicShareBytes:
		return werr.Wrapf(mpc.ErrShareRefused, "the public blob has %d bytes, want 1 to %d",
			len(publicShare), artifacts.MaxBackupPublicShareBytes)
	default:
		return checkCiphertextBounds(ciphertext)
	}
}

// checkCiphertextBounds refuses a copy's ciphertext outside the lengths the
// share backup contract allows, before the library sees it.
func checkCiphertextBounds(ciphertext []byte) error {
	if len(ciphertext) == 0 || len(ciphertext) > artifacts.MaxBackupCiphertextBytes {
		return werr.Wrapf(mpc.ErrShareRefused, "the ciphertext has %d bytes, want 1 to %d",
			len(ciphertext), artifacts.MaxBackupCiphertextBytes)
	}

	return nil
}

// verifyCiphertext is one PVEACVerify under the gate.
func (b *Backend) verifyCiphertext(
	ctx context.Context, leaves backupLeaves, ciphertext, ownShare []byte, label string,
) error {
	_, err := heldCall(ctx, b, func() (struct{}, error) {
		callErr := cbmpc.PVEACVerify(nil, cbmpc.CurveSecp256k1, leaves.tree, leaves.names, leaves.keys,
			ciphertext, [][]byte{ownShare}, []byte(label))

		return struct{}{}, refused(opBackupVerify, callErr)
	})

	return err
}

// backupLeaves is what a PVE-AC call takes for one key set: the access tree
// of the version, its leaf names in tree order and the recovery key of each.
type backupLeaves struct {
	tree  *cbmpc.AccessStructure
	names []string
	keys  [][]byte
}

// leavesOf builds the leaves of a backup from the version's seat rule and the
// key set. The set must belong to the version and hold exactly one entry per
// seat: a seat without a key would be a leaf no one can open, and a key for
// a seat the version does not have would be a holder the version never named.
func leavesOf(access accessStructure, leaves mpc.BackupLeaves) (backupLeaves, error) {
	none := backupLeaves{tree: nil, names: nil, keys: nil}

	if leaves.KeySet.VaultID != leaves.Version.VaultID || leaves.KeySet.VaultHash != leaves.Version.Hash() {
		return none, werr.Wrapf(ErrInvalidAccess, "the recovery key set is not for this vault version")
	}

	tree, err := accessTree(access)
	if err != nil {
		return none, err
	}

	names := leafNames(access)

	if len(leaves.KeySet.Entries) != len(names) {
		return none, werr.Wrapf(ErrInvalidAccess, "the recovery key set has %d entries for %d seats",
			len(leaves.KeySet.Entries), len(names))
	}

	bySeat := make(map[string][]byte, len(leaves.KeySet.Entries))

	for _, entry := range leaves.KeySet.Entries {
		if _, repeated := bySeat[entry.Seat]; repeated {
			return none, werr.Wrapf(ErrInvalidAccess, "the recovery key set names one seat twice")
		}

		bySeat[entry.Seat] = entry.PublicKey
	}

	keys := make([][]byte, len(names))

	for i, name := range names {
		key, ok := bySeat[name]
		if !ok {
			return none, werr.Wrapf(ErrInvalidAccess, "the recovery key set has no key for one of the version's seats")
		}

		keys[i] = key
	}

	return backupLeaves{tree: tree, names: names, keys: keys}, nil
}

// leafNames lists the seats in the order accessTree makes their leaves.
func leafNames(access accessStructure) []string {
	names := make([]string, 0, len(access.required)+len(access.optional))
	names = append(names, access.required...)

	return append(names, access.optional...)
}

// ownFault maps a library error of a share backup call over this signer's
// own key blob alone. It is no verdict about any value the caller was
// handed, so it carries no mpc.ErrShareRefused. A nil error stays nil.
func ownFault(operation mpcOperation, err error) error {
	if err == nil {
		return nil
	}

	return werr.Wrap(backendError(operation, err))
}

// refused maps a library error of a share backup call and marks it a verdict
// about the values the call was given. A nil error stays nil.
func refused(operation mpcOperation, err error) error {
	if err == nil {
		return nil
	}

	return werr.Wrap(errors.Join(mpc.ErrShareRefused, backendError(operation, err)))
}
