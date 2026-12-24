package cbmpc

import (
	"bytes"
	"context"
	"errors"
	"slices"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// restoredScalarLen is the length of the private scalar a restore gives
// back: one secp256k1 scalar in fixed width.
const restoredScalarLen = 32

// uncompressedKeyLen is the length of an account key as account certificates
// carry it: an uncompressed SEC1 secp256k1 point.
const uncompressedKeyLen = 65

// The restore calls below are the only calls in this signer that decrypt a
// share backup or assemble key material out of one. They keep the rules of
// the share backup calls (backup.go): the gate is taken for one library call
// at a time, every blob and ciphertext is handed to cb-mpc as it is, and the
// adapter checks only what it builds the calls from and the lengths the
// contract bounds.
//
// cb-mpc's stepwise restore checks less than its one-shot decryption does,
// so the adapter makes the remaining checks itself:
//
//   - a decryption part is not checked against the ciphertext: the issuer
//     decrypts only a copy it verified before it stored it;
//   - the aggregation does not verify the ciphertext, and reports a set of
//     issuers the tree does not accept and a part that is not its leaf's
//     decryption alike: the caller verifies the copy with VerifyShare under
//     the same label and own public share first, and both refusals are
//     mpc.ErrPartsRefused;
//   - the attachment checks that the scalar belongs to the own public share
//     it is given and that this share is the one the public blob carries,
//     and nothing about the account key: a public blob carrying another
//     account key with the right own share passes it. The attached blob's
//     account key is therefore compared with the caller's afterwards, and
//     its public share too, which restates the library's own check so that
//     a change in the library's behaviour cannot pass unnoticed.

// DecryptRestorePart decrypts this issuer's part of a share backup: the leaf
// req.Leaf of the first row of req.Ciphertext, with recoveryKey, under
// req.Label.
//
// req.Leaf must be a seat of req.Version (ErrInvalidAccess otherwise), the
// ciphertext within the share backup contract's bounds and the key non-empty,
// all before any library call. The library's error is joined with
// mpc.ErrShareRefused. The recovery key is borrowed, never zeroed; the part
// returned is a copy that belongs to the caller to seal and zero, and the
// library's own buffer is zeroed however this returns.
func (b *Backend) DecryptRestorePart(
	ctx context.Context, req mpc.DecryptPartRequest, recoveryKey *secret.Buf,
) (*secret.Buf, error) {
	access, err := accessFrom(req.Version)
	if err != nil {
		return nil, werr.Wrapf(err, "decrypt restore part")
	}

	if !slices.Contains(leafNames(access), req.Leaf) {
		return nil, werr.Wrapf(ErrInvalidAccess, "decrypt restore part: the leaf is not a seat of the version")
	}

	err = checkCiphertextBounds(req.Ciphertext)
	if err != nil {
		return nil, werr.Wrapf(err, "decrypt restore part")
	}

	if recoveryKey.Len() == 0 {
		return nil, werr.Wrapf(ErrInvalidBlob, "decrypt restore part: the recovery key is empty")
	}

	tree, err := accessTree(access)
	if err != nil {
		return nil, werr.Wrapf(err, "decrypt restore part")
	}

	part, err := heldCall(ctx, b, func() ([]byte, error) {
		part, callErr := cbmpc.PVEACPartyDecryptRow(nil, cbmpc.CurveSecp256k1, tree, req.Ciphertext, 0, req.Leaf,
			recoveryKey.Bytes(), []byte(req.Label))

		return part, refused(opRestoreDecrypt, callErr)
	})
	// cb-mpc's own buffer is zeroed however this returns; the caller owns
	// the copy.
	defer cbmpc.Zeroize(part)

	if b.observe.part != nil {
		b.observe.part(part)
	}

	if err != nil {
		return nil, werr.Wrapf(err, "decrypt restore part")
	}

	if len(part) == 0 || len(part) > artifacts.MaxRestorePartBytes {
		return nil, werr.Wrapf(ErrBackendUnclassified,
			"decrypt restore part: the library returned a %d-byte part, want 1 to %d",
			len(part), artifacts.MaxRestorePartBytes)
	}

	return secret.WrapBuf(bytes.Clone(part)), nil
}

// RestoreShare rebuilds a lost share from the issuers' decryption parts of
// one share backup and frames it for req.TargetVersion.
//
// Before any library call: the two versions must have the same seat rule and
// req.Leaves must be distinct seats of it, one per part (ErrInvalidAccess
// otherwise); each part must be within the contract's bounds
// (mpc.ErrPartsRefused otherwise), and so must the copy's own public share,
// public blob and ciphertext and the account key (mpc.ErrShareRefused
// otherwise).
//
// Then, one library call at a time: the parts are aggregated into the
// scalar, the scalar is attached to the copy's public blob, and the attached
// blob's account key and public share are compared with
// req.AccountPublicKey and req.OwnPublicShare. Parts that do not give one
// scalar of the own public share are mpc.ErrPartsRefused; an attached blob
// of another key or share is mpc.ErrRestoredShareMismatch.
//
// The parts are borrowed, never zeroed. The scalar and the attached blob are
// zeroed however this returns; the Material returned is a copy that belongs
// to the caller to seal and zero. The blob keeps the party name the copy's
// public blob carries, which is the restored seat, so the material signs
// under the target version's seat rule.
func (b *Backend) RestoreShare(
	ctx context.Context, req mpc.RestoreShareRequest, partials []*secret.Buf,
) (Material, error) {
	tree, target, err := restoreAccess(req, partials)
	if err != nil {
		return nil, werr.Wrapf(err, "restore share")
	}

	parts := make([][]byte, len(partials))
	for i, partial := range partials {
		parts[i] = partial.Bytes()
	}

	rows, err := heldCall(ctx, b, func() ([][]byte, error) {
		rows, callErr := cbmpc.PVEACAggregateToRestoreRow(nil, cbmpc.CurveSecp256k1, tree, req.Leaves, parts,
			req.Ciphertext, 0, []byte(req.Label))

		return rows, partsRefused(opRestoreAggregate, callErr)
	})
	// The scalar is zeroed however this returns, a failed aggregation
	// included.
	defer cbmpc.ZeroizeSlices(rows)

	if err != nil {
		return nil, werr.Wrapf(err, "restore share")
	}

	if len(rows) != 1 || len(rows[0]) != restoredScalarLen {
		return nil, werr.Wrapf(
			mpc.ErrPartsRefused,
			"restore share: the parts gave %d rows, want one of %d bytes",
			len(rows),
			restoredScalarLen,
		)
	}

	if b.observe.scalar != nil {
		b.observe.scalar(rows[0])
	}

	blob, err := heldCall(ctx, b, func() ([]byte, error) {
		blob, callErr := cbmpc.ECDSAMPAttachPrivateScalar(req.PublicShare, rows[0], req.OwnPublicShare)

		return blob, partsRefused(opRestoreAttach, callErr)
	})
	// cb-mpc's own key blob is zeroed however this returns, success
	// included: encodeBlob copies it into the material.
	defer cbmpc.Zeroize(blob)

	if err != nil {
		return nil, werr.Wrapf(err, "restore share")
	}

	if b.observe.blob != nil {
		b.observe.blob(blob)
	}

	err = b.checkRestored(ctx, req, blob)
	if err != nil {
		return nil, werr.Wrapf(err, "restore share")
	}

	return secret.WrapBuf(encodeBlob(target, blob)), nil
}

// restoreAccess makes every check of RestoreShare that needs no library and
// returns the copy's access tree and the target version's seat rule.
func restoreAccess(
	req mpc.RestoreShareRequest, partials []*secret.Buf,
) (*cbmpc.AccessStructure, accessStructure, error) {
	none := accessStructure{required: nil, optional: nil, threshold: 0}

	copied, err := accessFrom(req.CopyVersion)
	if err != nil {
		return nil, none, err
	}

	target, err := accessFrom(req.TargetVersion)
	if err != nil {
		return nil, none, err
	}

	if !sameAccess(copied, target) {
		return nil, none, werr.Wrapf(ErrInvalidAccess, "the copy's version and the target have different seat rules")
	}

	err = checkLeaves(leafNames(copied), req.Leaves, partials)
	if err != nil {
		return nil, none, err
	}

	err = checkCopyBounds(req.OwnPublicShare, req.PublicShare, req.Ciphertext)
	if err != nil {
		return nil, none, err
	}

	if len(req.AccountPublicKey) != uncompressedKeyLen {
		return nil, none, werr.Wrapf(mpc.ErrShareRefused, "the account key has %d bytes, want %d",
			len(req.AccountPublicKey), uncompressedKeyLen)
	}

	tree, err := accessTree(copied)
	if err != nil {
		return nil, none, err
	}

	return tree, target, nil
}

// checkLeaves refuses leaves that are not distinct seats of names, one per
// part, and parts outside the contract's bounds.
func checkLeaves(names, leaves []string, partials []*secret.Buf) error {
	if len(leaves) == 0 {
		return werr.Wrapf(mpc.ErrPartsRefused, "no parts")
	}

	if len(partials) != len(leaves) {
		return werr.Wrapf(ErrInvalidAccess, "%d parts for %d leaves", len(partials), len(leaves))
	}

	for i, leaf := range leaves {
		if !slices.Contains(names, leaf) {
			return werr.Wrapf(ErrInvalidAccess, "leaf %d is not a seat of the copy's version", i)
		}

		if slices.Contains(leaves[:i], leaf) {
			return werr.Wrapf(ErrInvalidAccess, "leaf %d names a seat twice", i)
		}

		if partials[i].Len() == 0 || partials[i].Len() > artifacts.MaxRestorePartBytes {
			return werr.Wrapf(mpc.ErrPartsRefused, "part %d has %d bytes, want 1 to %d",
				i, partials[i].Len(), artifacts.MaxRestorePartBytes)
		}
	}

	return nil
}

// checkRestored compares the attached blob's account key and own public
// share with the ones the caller expects, one library call at a time.
func (b *Backend) checkRestored(ctx context.Context, req mpc.RestoreShareRequest, blob []byte) error {
	key, err := heldCall(ctx, b, func() ([]byte, error) {
		key, callErr := publicKeySEC1(opRestorePublicKey, blob)
		if callErr != nil {
			return nil, werr.Wrap(errors.Join(mpc.ErrRestoredShareMismatch, callErr))
		}

		return key, nil
	})
	if err != nil {
		return err
	}

	if !bytes.Equal(key, req.AccountPublicKey) {
		return werr.Wrapf(mpc.ErrRestoredShareMismatch, "the restored share belongs to another account key")
	}

	share, err := heldCall(ctx, b, func() ([]byte, error) {
		share, callErr := cbmpc.ECDSAMPGetPublicShareCompressed(blob)
		if callErr != nil {
			return nil, werr.Wrap(
				errors.Join(mpc.ErrRestoredShareMismatch, backendError(opRestorePublicShare, callErr)),
			)
		}

		return share, nil
	})
	if err != nil {
		return err
	}

	if !bytes.Equal(share, req.OwnPublicShare) {
		return werr.Wrapf(mpc.ErrRestoredShareMismatch, "the restored share carries another public share")
	}

	return nil
}

// partsRefused maps a library error of a restore call over the parts and
// marks it a verdict about them. A nil error stays nil.
func partsRefused(operation mpcOperation, err error) error {
	if err == nil {
		return nil
	}

	return werr.Wrap(errors.Join(mpc.ErrPartsRefused, backendError(operation, err)))
}
