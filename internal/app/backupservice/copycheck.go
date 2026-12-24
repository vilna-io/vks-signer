package backupservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// copied is one copy of the frame, decoded with the signature the frame
// carried beside it, and the signed pair as it came.
type copied struct {
	backup *artifacts.ShareBackup
	signed backup.Signed
}

// screened is what the checks without the library left of a frame's
// copies: the candidates for the library's checks, and the copies that
// contradict their seat's pin.
type screened struct {
	candidates    []copied
	contradicting []copied
}

// screen runs every check of the frame's copies that needs no library and
// returns the copies left for the library, and those that contradict a
// seat's pin. A list outside the contract's bounds leaves nothing. A copy
// outside its bounds, that does not decode, whose signer the node holds no
// identity key of, that fails the round's checks or whose signer a version
// removed is left out. Of the validly signed copies, every one whose seat
// is pinned to another own public share contradicts the pin, and a seat
// named by two of them keeps neither.
func screen(signed []pairing.SignedArtifact, look verifying) screened {
	var result screened

	if len(signed) == 0 || len(signed) > accessrule.MaxParticipants {
		return result
	}

	setHash := look.round.KeySet.Hash()
	valid := make([]copied, 0, len(signed))
	named := make(map[string]int, len(signed))

	for _, pair := range signed {
		candidate, ok := validCopy(pair, look, setHash)
		if ok {
			valid = append(valid, candidate)
			named[candidate.backup.Seat]++
		}
	}

	for _, candidate := range valid {
		pin := pinOf(look.pins, candidate.backup.Seat)

		switch {
		case pin != nil && !bytes.Equal(pin.OwnPublicShare, candidate.backup.OwnPublicShare):
			result.contradicting = append(result.contradicting, candidate)
		case named[candidate.backup.Seat] > 1:
		default:
			result.candidates = append(result.candidates, candidate)
		}
	}

	return result
}

// validCopy decodes one copy within its bounds and checks it against the
// round under its signer's identity key, as the node holds it: the round's
// version, the account certificate, the round id and the key set's hash.
// Its signer must not be one a version of the vault removed.
func validCopy(pair pairing.SignedArtifact, look verifying, setHash string) (copied, bool) {
	var none copied

	if len(pair.Canonical) == 0 || len(pair.Canonical) > backup.MaxShareBackupCanonicalBytes ||
		len(pair.IdentitySignature) != ed25519.SignatureSize {
		return none, false
	}

	decoded, err := artifacts.DecodeShareBackup(pair.Canonical)
	if err != nil {
		return none, false
	}

	decoded.IdentitySignature = bytes.Clone(pair.IdentitySignature)

	holder, known := look.holders[decoded.SignerID]
	if !known {
		return none, false
	}

	err = artifacts.CheckBackupForRound(decoded, holder, look.current.Manifest, look.certificate,
		look.round.RoundID.UUID(), setHash)
	if err != nil || look.memory.IsRemoved(ids.SignerID(decoded.SignerID)) {
		return none, false
	}

	return copied{backup: decoded, signed: backup.Signed{
		Canonical: bytes.Clone(pair.Canonical), IdentitySignature: bytes.Clone(pair.IdentitySignature),
	}}, true
}

func pinOf(pins []backup.Pin, seat string) *backup.Pin {
	index := slices.IndexFunc(pins, func(pin backup.Pin) bool { return pin.Seat == seat })
	if index < 0 {
		return nil
	}

	return &pins[index]
}

// verifyCopies runs the checks that need the library over the candidates,
// one copy at a time, and returns those that pass. A copy of the node's own
// seat must carry the own public share of the share the node holds. Each
// ciphertext is checked against the node's own current version and the
// round's stored key set, under the label the node derives itself. A copy
// the library refuses is left out; any other failure is the node's own and
// ends the verification.
func (r *Rounds) verifyCopies(ctx context.Context, look verifying, candidates []copied) ([]copied, error) {
	ownShare, err := r.ownPublicShare(ctx, look, candidates)
	if err != nil {
		return nil, err
	}

	setHash := look.round.KeySet.Hash()
	passed := make([]copied, 0, len(candidates))

	for _, candidate := range candidates {
		passes, checkErr := r.checkCopy(ctx, look, ownShare, setHash, candidate.backup)
		if checkErr != nil {
			return nil, checkErr
		}

		if passes {
			passed = append(passed, candidate)
		}
	}

	return passed, nil
}

// checkCopy runs the library's checks over one copy and reports whether it
// passed. Only a refusal of the copy's values is a verdict; any other
// failure is the node's own.
func (r *Rounds) checkCopy(
	ctx context.Context, look verifying, ownShare []byte, setHash string, value *artifacts.ShareBackup,
) (bool, error) {
	if ownShare != nil && value.Seat == look.own.seat && !bytes.Equal(ownShare, value.OwnPublicShare) {
		return false, nil
	}

	label, err := artifacts.BackupLabel(look.round.VaultID.UUID(), look.round.AccountID.UUID(), value.Seat,
		look.current.VaultHash, setHash)
	if err != nil {
		return false, nil //nolint:nilerr // a label the copy's seat cannot make refuses that copy alone.
	}

	err = r.library.VerifyShare(ctx, mpc.VerifyShareRequest{
		Leaves:           mpc.BackupLeaves{Version: look.current.Manifest, KeySet: look.round.KeySet},
		Label:            label,
		OwnPublicShare:   value.OwnPublicShare,
		PublicShare:      value.PublicShare,
		AccountPublicKey: look.certificate.PublicKey,
		Ciphertext:       value.Ciphertext,
	})
	if errors.Is(err, mpc.ErrShareRefused) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(err, "checking a holder's copy")
	}

	return true, nil
}

// ownPublicShare is the own public share of the share the node holds for
// its own seat, read when a candidate names that seat; nil otherwise. The
// opened share is zeroed as it returns, however it returns.
func (r *Rounds) ownPublicShare(ctx context.Context, look verifying, candidates []copied) ([]byte, error) {
	material := look.own.material
	ownSeat := func(c copied) bool { return c.backup.Seat == look.own.seat }

	if material == nil || !slices.ContainsFunc(candidates, ownSeat) {
		return nil, nil
	}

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
	defer share.Zero()

	if err != nil {
		return nil, werr.Wrapf(err, "opening the node's share")
	}

	public, err := r.library.OwnPublicShare(ctx, share)

	share.Zero()

	if err != nil {
		return nil, werr.Wrapf(err, "reading the node's own public share")
	}

	return public, nil
}
