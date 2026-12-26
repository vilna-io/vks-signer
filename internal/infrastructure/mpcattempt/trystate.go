package mpcattempt

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// TryBindings is what the self-test of a transfer try reads beside the
// vault's versions and this signer's seat: the try a self-test belongs to,
// and the share this signer restored for an account as a seat's new holder.
// Both are reads.
type TryBindings interface {
	TryOf(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error)
	Restored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error)
}

// heldShare is what an opened share of a try is held under: the suite of
// the row it was sealed in and the account key it holds.
type heldShare struct {
	suite     protocol.Suite
	publicKey []byte
}

// tryShare opens the share the self-test of try signs with, and reports
// what it is held under.
//
// The share is the try's and nothing a frame names: a holder that keeps its
// seat signs with its active share at the try's base key epoch, and the
// seat's new holder with the share it restored in this very try or the
// share an acceptance attests on the try's seat. Every row is judged before
// anything is opened; a row of another seat, or a share still attached to
// another try or epoch, is MATERIAL_UNUSABLE, and nothing is opened for it.
//
// The plaintext belongs to the caller, which zeroes it.
func (e *Execution) tryShare(
	ctx context.Context, try *transfer.Try, committed commitment,
) (heldShare, *secret.Buf, error) {
	switch try.Role {
	case transfer.RoleKept:
		return e.keptShare(ctx, try)
	case transfer.RoleNew:
		return e.restoredShare(ctx, try, committed)
	default:
		return heldShare{}, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable, "the transfer try of account %s names no role this signer holds a share in",
			try.AccountID,
		)
	}
}

// knownKey is the account key the share of try holds, as this signer knows
// it without opening anything: for a kept holder, the key of its material
// row at the try's base key epoch; for a new holder, the base certificate's
// key its stored key attestation of the restored share names. The challenge
// is judged against it before any share is opened. A row that names none is
// MATERIAL_UNUSABLE.
func (e *Execution) knownKey(ctx context.Context, try *transfer.Try) ([]byte, error) {
	switch try.Role {
	case transfer.RoleKept:
		material, err := e.keptMaterial(ctx, try)
		if err != nil {
			return nil, err
		}

		return material.PublicKey, nil
	case transfer.RoleNew:
		return attestedKey(try)
	default:
		return nil, werr.Wrapf(
			mpc.ErrMaterialUnusable, "the transfer try of account %s names no role this signer holds a share in",
			try.AccountID,
		)
	}
}

// attestedKey is the key a new holder's stored key attestation of the try's
// restored share names: the node signed it from its own rows in the unit
// that stored the share. An attestation of another try, another origin or
// another seat names no key of this try's share.
func attestedKey(try *transfer.Try) ([]byte, error) {
	if try.KeyAttestation == nil {
		return nil, werr.Wrapf(
			mpc.ErrMaterialUnusable, "the transfer try of account %s holds no key attestation of a restored share",
			try.AccountID,
		)
	}

	attested, err := artifacts.DecodeKeyAttestation(try.KeyAttestation.Canonical)
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(mpc.ErrMaterialUnusable, err),
			"the stored key attestation of the transfer try of account %s does not decode",
			try.AccountID,
		)
	}

	if attested.KeyEpoch != try.KeyEpoch || attested.Seat != try.OwnSeat ||
		attested.Origin != artifacts.KeyOriginRestored || attested.AccountID != try.AccountID.UUID() ||
		attested.AttemptID != try.AttemptID.UUID() {
		return nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"the stored key attestation of the transfer try of account %s does not name the try",
			try.AccountID,
		)
	}

	return attested.PublicKey, nil
}

// keptShare opens the active share a kept holder holds at the try's base key
// epoch, under the row's own binding. Its key is the row's: the key the base
// certificate activated.
func (e *Execution) keptShare(
	ctx context.Context, try *transfer.Try,
) (heldShare, *secret.Buf, error) {
	material, err := e.keptMaterial(ctx, try)
	if err != nil {
		return heldShare{}, nil, err
	}

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return heldShare{}, nil, werr.Wrapf(err, "reading the sealed share of account %s", try.AccountID)
	}

	plaintext, err := e.custody.Open(ctx, materialBinding(material), sealed)
	if err != nil {
		plaintext.Zero()

		return heldShare{}, nil, werr.Wrapf(err, "opening the key material of account %s", try.AccountID)
	}

	return heldShare{suite: material.Suite, publicKey: material.PublicKey}, plaintext, nil
}

// keptMaterial reads a kept holder's material row at the try's base key
// epoch and refuses it unless it is that row and active.
func (e *Execution) keptMaterial(ctx context.Context, try *transfer.Try) (*account.Material, error) {
	baseEpoch := int64(try.BaseKeyEpoch)

	material, held, err := e.bindings.Material(ctx, try.AccountID, baseEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's share of the transfer try's base")
	}

	if !held || material.AccountID != try.AccountID || material.KeyEpoch != baseEpoch {
		return nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"this signer holds no key material for account %s epoch %d",
			try.AccountID,
			try.BaseKeyEpoch,
		)
	}

	if material.State != account.MaterialStateActive {
		return nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"the key material of account %s epoch %d is %s, and a transfer try keeps only an active share",
			try.AccountID,
			try.BaseKeyEpoch,
			material.State,
		)
	}

	return material, nil
}

// restoredShare opens the share a new holder signs with in this try -- the
// one it restored in the try, or the one an acceptance attests on the try's
// seat, whatever key epoch that was sealed under -- under the binding it
// was sealed with, and reads the account key from the opened share through
// the library. The key is the suite's the try's manifest declares; the
// restore compared it with the base's, and the caller compares it with the
// challenge's.
//
// The share is zeroed here on every way this fails, a panic included, and is
// the caller's only once it is returned.
func (e *Execution) restoredShare(
	ctx context.Context, try *transfer.Try, committed commitment,
) (heldShare, *secret.Buf, error) {
	share, held, err := e.tries.Restored(ctx, try.AccountID)
	if err != nil {
		return heldShare{}, nil, werr.Wrapf(err, "reading the share this signer restored")
	}

	if !held || !share.Serves(*try) {
		return heldShare{}, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"this signer holds no share of account %s this transfer try signs with",
			try.AccountID,
		)
	}

	suite := protocol.Suite(share.Suite)

	plaintext, err := e.custody.Open(ctx, domainsigner.MaterialBinding{
		AccountID: share.AccountID, KeyEpoch: share.KeyEpoch, Suite: suite, BackendVersion: share.BackendVersion,
	}, share.Sealed)

	handed := false

	defer func() {
		if !handed {
			plaintext.Zero()
		}
	}()

	if err != nil {
		return heldShare{}, nil, werr.Wrapf(err, "opening the share of account %s this signer restored", try.AccountID)
	}

	publicKey, err := e.backend.PublicKey(ctx, committed.account.Protocol.Suite, plaintext)
	if err != nil {
		return heldShare{}, nil, werr.Wrapf(err, "reading the key of the share of account %s", try.AccountID)
	}

	handed = true

	return heldShare{suite: suite, publicKey: publicKey}, plaintext, nil
}
