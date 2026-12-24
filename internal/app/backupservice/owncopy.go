package backupservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ownCopy makes and signs the node's copy of its share, outside any unit.
// The share is in the clear only between opening and encryption, and is
// zeroed however ownCopy returns, a panic included. Only a recovery key of
// the frame the library cannot encrypt to refuses the key set; every other
// failure, the node's own share included, is the node's own.
func (r *Rounds) ownCopy(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, look started, now time.Time,
) (*backup.Signed, error) {
	setHash := look.set.Hash()

	label, err := artifacts.BackupLabel(look.vaultID.UUID(), frame.AccountID.UUID(), look.publish.seat,
		look.current.VaultHash, setHash)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "deriving the copy's label")
	}

	encrypted, err := r.encrypt(ctx, look, label)
	if errors.Is(err, mpc.ErrShareRefused) {
		return nil, refuse(backup.RefusalKeySetRefused)
	}

	if err != nil {
		return nil, err
	}

	signed, err := r.signer.SignShareBackup(ctx, artifacts.ShareBackup{
		Version:           0,
		VaultID:           look.vaultID.UUID(),
		AccountID:         frame.AccountID.UUID(),
		Seat:              look.publish.seat,
		SignerID:          self.SignerID.UUID(),
		VaultHash:         look.current.VaultHash,
		KeySetHash:        setHash,
		RoundID:           frame.RoundID.UUID(),
		OwnPublicShare:    encrypted.OwnPublicShare,
		PublicShare:       encrypted.PublicShare,
		Ciphertext:        encrypted.Ciphertext,
		CreatedAtUnixMs:   now.UnixMilli(),
		IdentitySignature: nil,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "signing the node's copy of its share")
	}

	return &backup.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}, nil
}

// encrypt opens the node's share and encrypts it to the key set under
// label. The opened share is zeroed as encrypt returns, however it returns.
func (r *Rounds) encrypt(ctx context.Context, look started, label string) (mpc.EncryptedShare, error) {
	var none mpc.EncryptedShare

	share, err := r.openShare(ctx, look.publish.material)
	defer share.Zero()

	if err != nil {
		return none, err
	}

	encrypted, err := r.library.EncryptShare(ctx, mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: look.current.Manifest, KeySet: *look.set},
		Label:  label,
	}, share)

	share.Zero()

	if err != nil {
		return none, werr.Wrapf(err, "encrypting the node's share")
	}

	return encrypted, nil
}

// openShare opens the node's sealed share under its binding and returns the
// buffer, which belongs to the caller: the caller defers its zero right
// after the call, before it looks at the error, so the share is zeroed
// however the caller returns, a panic included.
func (r *Rounds) openShare(ctx context.Context, material *account.Material) (*secret.Buf, error) {
	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the sealed share")
	}

	share, err := r.custody.OpenMaterial(ctx, domainsigner.MaterialBinding{
		AccountID:      material.AccountID,
		KeyEpoch:       uint64(material.KeyEpoch),
		Suite:          material.Suite,
		BackendVersion: material.BackendVersion,
	}, sealed)
	if err != nil {
		return share, werr.Wrapf(err, "opening the node's share")
	}

	return share, nil
}
