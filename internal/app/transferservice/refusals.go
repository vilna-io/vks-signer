package transferservice

import (
	"context"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// request is a restore request the node admitted the try of, with what the
// admission read: the manifest, the try, the node's current final version
// (the target), the base certificate, the node's memory of the vault, and
// the node itself.
type request struct {
	req      pairing.RestoreRequest
	manifest artifacts.AccountManifest
	try      transfer.Try
	target   vault.Version
	base     *artifacts.AccountCertificate
	memory   vault.Memory
	self     ids.SignerID
}

// source is what an issuer's part is made from, once every refusal passed:
// the holder of the seat in the target, the copy of the seat with the
// request's hash, the version it was made under, the node's own seat in that
// version, the label the node derived for it, and the node's own recovery key
// the copy names for that seat.
type source struct {
	holder  artifacts.Participant
	stored  transfer.StoredCopy
	copy    *artifacts.ShareBackup
	version vault.Version
	leaf    string
	label   string
	key     backup.OwnKey
}

// verdict is the issuer's judgement of an admitted request: the error frame
// it answers, the refusal it signs, or the source of its part.
type verdict struct {
	frame   transfer.Reason
	refusal artifacts.RestoreRefusal
	source  *source
}

func refusing(code artifacts.RestoreRefusal) verdict {
	return verdict{frame: "", refusal: code, source: nil}
}

// refusalOf judges the request against the issuer's refusals that follow the
// version and the node's seat in it, in the order they are declared, on the
// node's own facts:
//
//   - holder_unchanged: the seat's holder in the target is its holder in the
//     base certificate's version, read from the node's chain by the
//     certificate's vault hash. A seat absent from the base's version is
//     judged by the next refusal; one absent from the target is answered
//     with the error frame before the refusals are judged (seatRefusal);
//   - holder_not_eligible: the seat's holder in the target holds
//     it on the node's chain other than as one run up to the target, holds
//     another seat on it, or was removed;
//   - copy_unknown: the node holds no copy of the seat of the account;
//   - copy_mismatch: no copy of the seat has the request's hash, the copy's
//     round is of another vault than the target's, or the label the node
//     derives from the target's vault, the account, the seat and the round's
//     version and key set is not the copy's;
//   - not_a_leaf: the copy's key set names the node on no seat, or the node
//     holds no recovery key of the issue it names.
//
// It runs in the caller's consistent read.
func (t *Transfers) refusalOf(ctx context.Context, r request) (verdict, error) {
	seat := r.req.Seat
	holder, seated := r.target.Manifest.HolderOf(seat)

	unchanged, err := holderUnchanged(r, holder, seated)
	if err != nil {
		return verdict{}, err
	}

	if unchanged {
		return refusing(artifacts.RestoreRefusalHolderUnchanged), nil
	}

	// The caller answered a seat the target does not have; the target's
	// holder of a seat it has passes the admission's check of removed
	// participants and the lineage the node verified, so this refusal is a
	// second line behind them.
	if !seated || !r.memory.EligibleNewHolder(r.target, seat) {
		return refusing(artifacts.RestoreRefusalHolderNotEligible), nil
	}

	held, err := t.copies.HasCopyOfSeat(ctx, r.req.AccountID, seat)
	if err != nil {
		return verdict{}, werr.Wrapf(err, "reading the copies of the seat")
	}

	if !held {
		return refusing(artifacts.RestoreRefusalCopyUnknown), nil
	}

	made, matches, err := t.matchingCopy(ctx, r)
	if err != nil {
		return verdict{}, err
	}

	if !matches {
		return refusing(artifacts.RestoreRefusalCopyMismatch), nil
	}

	made.holder = holder

	return t.ownLeaf(ctx, r, made)
}

// holderUnchanged reports whether the seat's holder in the target, holder
// when seated, is its holder in the base certificate's version.
func holderUnchanged(r request, holder artifacts.Participant, seated bool) (bool, error) {
	depth, onChain := r.memory.ChainIndex(r.base.VaultHash)
	if !onChain {
		// The admission placed the base on the node's chain.
		return false, werr.Wrapf(errorz.StorageFailure, "the base certificate's version left the node's chain")
	}

	was, held := r.memory.Chain[depth].Manifest.HolderOf(r.req.Seat)

	return seated && held && was.SignerID == holder.SignerID, nil
}

// matchingCopy reads the copy of the seat with the request's hash and checks
// it against the target and the label the node derives itself; false when it
// does not match.
//
// Every copy the node stores passed the library's VerifyShare when the node
// attested its round: under the label BackupLabel derives from the round's
// vault, the account, the copy's seat, the round's version and the hash of
// the round's key set, against the copy's own public share and the account's
// certificate key. The round's version and key set hash are stored with the
// round, and a stored key set is read only while it still has that hash. So
// a copy whose own label is the one derived here from those stored values is
// the ciphertext the node verified, under the label it verified it.
func (t *Transfers) matchingCopy(ctx context.Context, r request) (source, bool, error) {
	var none source

	stored, found, err := t.copies.CopyForRestore(ctx, r.req.AccountID, r.req.Seat, r.req.BackupHash)
	if err != nil {
		return none, false, werr.Wrapf(err, "reading the copy of the seat")
	}

	if !found || stored.VaultID != r.target.VaultID {
		return none, false, nil
	}

	value, err := artifacts.DecodeShareBackup(stored.Copy.Canonical)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a stored copy")
	}

	label, err := artifacts.BackupLabel(r.target.VaultID.UUID(), r.req.AccountID.UUID(), r.req.Seat,
		stored.VaultHash, stored.KeySetHash)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deriving a stored copy's label")
	}

	own, err := value.Label()
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a stored copy's label")
	}

	if own != label {
		return none, false, nil
	}

	var (
		holder  artifacts.Participant
		version vault.Version
		key     backup.OwnKey
	)

	return source{
		holder: holder, stored: *stored, copy: value, version: version, leaf: "", label: label, key: key,
	}, true, nil
}

// ownLeaf finds the node's own entry of the copy's key set and the recovery
// key of the issue it names, and the version the copy was made under on the
// node's chain.
func (t *Transfers) ownLeaf(ctx context.Context, r request, made source) (verdict, error) {
	index := slices.IndexFunc(made.stored.Keys, func(entry transfer.KeyEntry) bool { return entry.SignerID == r.self })
	if index < 0 {
		return refusing(artifacts.RestoreRefusalNotALeaf), nil
	}

	entry := made.stored.Keys[index]

	key, found, err := t.keys.OwnByIssue(ctx, r.target.VaultID, entry.Issue)
	if err != nil {
		return verdict{}, werr.Wrapf(err, "reading the node's recovery key")
	}

	if !found {
		return refusing(artifacts.RestoreRefusalNotALeaf), nil
	}

	depth, onChain := r.memory.ChainIndex(made.stored.VaultHash)
	if !onChain {
		// A round runs only under the node's current final version, and
		// the chain only grows: a copy under a version the admission's
		// memory does not hold was made under one that became final
		// since, and the version has moved.
		return verdict{frame: transfer.ReasonVersionMoved, refusal: "", source: nil}, nil
	}

	made.version, made.leaf, made.key = r.memory.Chain[depth], entry.Seat, *key

	return verdict{frame: "", refusal: "", source: &made}, nil
}

// refusalPart is the node's refusal of the request with code, as the
// artifact quotes what it refuses: the base's vault, and the manifest, key
// epoch, seat, attempt and backup hash the request names, at createdAt.
func refusalPart(
	req pairing.RestoreRequest, manifest artifacts.AccountManifest, vaultID ids.VaultID,
	code artifacts.RestoreRefusal, createdAtUnixMs int64,
) artifacts.ShareRestorePart {
	return artifacts.ShareRestorePart{
		VaultID: vaultID.UUID(), AccountID: req.AccountID.UUID(), AccountManifestHash: manifest.Hash(),
		KeyEpoch: manifest.KeyEpoch, Seat: req.Seat, AttemptID: req.AttemptID.UUID(), BackupHash: req.BackupHash,
		Version: 0, IssuerSignerID: uuid.Nil, RecipientSignerID: uuid.Nil, Refusal: code, Part: nil,
		IdentitySignature: nil, CreatedAtUnixMs: createdAtUnixMs,
	}
}
