package mpcattempt

import (
	"context"

	"github.com/gokern/werr/v2"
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
// seat's new holder with the share it restored in this very try. Every row
// is judged before anything is opened; a row of another epoch, another try
// or another seat is MATERIAL_UNUSABLE, and nothing is opened for it.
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

// keptShare opens the active share a kept holder holds at the try's base key
// epoch, under the row's own binding. Its key is the row's: the key the base
// certificate activated.
func (e *Execution) keptShare(
	ctx context.Context, try *transfer.Try,
) (heldShare, *secret.Buf, error) {
	baseEpoch := int64(try.BaseKeyEpoch)

	material, held, err := e.bindings.Material(ctx, try.AccountID, baseEpoch)
	if err != nil {
		return heldShare{}, nil, werr.Wrapf(err, "reading this signer's share of the transfer try's base")
	}

	if !held || material.AccountID != try.AccountID || material.KeyEpoch != baseEpoch {
		return heldShare{}, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"this signer holds no key material for account %s epoch %d",
			try.AccountID,
			try.BaseKeyEpoch,
		)
	}

	if material.State != account.MaterialStateActive {
		return heldShare{}, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"the key material of account %s epoch %d is %s, and a transfer try keeps only an active share",
			try.AccountID,
			try.BaseKeyEpoch,
			material.State,
		)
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

// restoredShare opens the share a new holder restored in this try, under
// the binding it was sealed with, and reads the account key from the opened
// share through the library. The key is the suite's the try's manifest
// declares; the restore compared it with the base's, and the caller compares
// it with the challenge's.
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

	if !held || share.AccountID != try.AccountID || share.KeyEpoch != try.KeyEpoch ||
		share.AttemptID != try.AttemptID || share.Seat != try.OwnSeat {
		return heldShare{}, nil, werr.Wrapf(
			mpc.ErrMaterialUnusable,
			"this signer holds no share of account %s restored in this transfer try",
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
