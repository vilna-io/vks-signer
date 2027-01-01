package mpcattempt

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ShareReader opens a share the node holds and reads what the library holds
// in it, outside any attempt: what the switch of an account to a later
// certificate compares with the certificate before it erases anything.
type ShareReader struct {
	custody MaterialCustody
	backend MPC
}

// NewShareReader reads shares opened through custody with backend.
func NewShareReader(custody MaterialCustody, backend MPC) *ShareReader {
	return &ShareReader{custody: custody, backend: backend}
}

// OwnPublicShare opens material's sealed share under the binding of its own
// account, key epoch and suite, and reads the public part of the node's own
// share out of it through the library. The opened share is zeroed before it
// returns, whatever the outcome.
//
// A share whose sealed bytes do not decode, do not open under that binding,
// or hold nothing the library reads as a share is refused with
// mpc.ErrMaterialUnusable: no retry makes it one the node can sign with. A
// custody that is closed, or a context that ended, is the node's own
// failure and is returned as it is.
func (r *ShareReader) OwnPublicShare(ctx context.Context, material *account.Material) ([]byte, error) {
	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(mpc.ErrMaterialUnusable, err),
			"reading the sealed share of account %s at key epoch %d", material.AccountID, material.KeyEpoch)
	}

	opened, err := r.custody.Open(ctx, materialBinding(material), sealed)
	if err != nil {
		return nil, unusable(ctx, err, "opening the share of account %s at key epoch %d",
			material.AccountID, material.KeyEpoch)
	}

	defer opened.Zero()

	share, err := r.backend.OwnPublicShare(ctx, opened)
	if err != nil {
		return nil, unusable(ctx, err, "reading the own public share of account %s at key epoch %d",
			material.AccountID, material.KeyEpoch)
	}

	return share, nil
}

// unusable classifies a failure to open or read a share: the node's own
// failure when its context ended or its storage or custody failed, a share
// it cannot use otherwise.
func unusable(ctx context.Context, err error, format string, arguments ...any) error {
	if ctx.Err() != nil || errors.Is(err, errorz.StorageFailure) {
		return werr.Wrapf(err, format, arguments...)
	}

	return werr.Wrapf(errors.Join(mpc.ErrMaterialUnusable, err), format, arguments...)
}
