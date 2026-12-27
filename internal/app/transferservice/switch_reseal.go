package transferservice

import (
	"bytes"
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// reseal opens the source's share under the binding it is sealed with,
// reads its own public share when no cached value named it, and seals it
// again under the certificate's key epoch, outside any unit; the opened
// share is zeroed however that ends. A share that is not the one the
// certificate names for the node's seat is share_mismatch, and nothing is
// sealed.
func (s *Switches) reseal(ctx context.Context, look switchLook) (secret.Sealed, *transfer.Switched, error) {
	accountID := ids.AccountID(look.certificate.AccountID)

	sealed, err := look.source.sealed()
	if err != nil {
		return secret.Sealed{}, nil, err
	}

	plaintext, err := s.custody.OpenMaterial(ctx, look.source.bindingAt(accountID, look.source.keyEpoch()), sealed)
	defer plaintext.Zero()

	if err != nil {
		return secret.Sealed{}, nil, werr.Wrapf(err, "opening the node's share")
	}

	if look.readShare {
		public, readErr := s.library.OwnPublicShare(ctx, plaintext)
		if readErr != nil {
			return secret.Sealed{}, nil, werr.Wrapf(readErr, "reading the node's own public share")
		}

		if !bytes.Equal(public, look.seatShare) {
			var none secret.Sealed

			refused := switchRefused(transfer.ReasonShareMismatch)

			return none, &refused, nil
		}
	}

	resealed, err := s.custody.SealMaterial(ctx, look.source.bindingAt(accountID, look.certificate.KeyEpoch), plaintext)

	plaintext.Zero()

	if err != nil {
		return secret.Sealed{}, nil, werr.Wrapf(err, "sealing the node's share under the final's key epoch")
	}

	return resealed, nil, nil
}
