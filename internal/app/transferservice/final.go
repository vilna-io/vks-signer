package transferservice

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// errFinalVaultMoved ends a unit whose judgement under the locks found the
// final in another vault than the one whose row the unit locked: nothing is
// written, and the final's next delivery is judged again.
var errFinalVaultMoved = errors.New("the final's vault moved between the two judgements")

// errFinalMoved ends a unit whose judgement under the locks came to another
// action than the one the unit took its locks for: a final to switch to
// under the locks of a store, or a switch to another share than the one
// opened before the unit. Nothing is written, and the final's next delivery
// is judged again.
var errFinalMoved = errors.New("the final's judgement moved between the two judgements")

// TakeFinal judges a final certificate of an account, at any key epoch, and
// stores it when the node may: the file, with the node's signed statement
// that it verified and stored it (CertificateStored).
//
// The final is judged twice, each time in this order. The node's row of the
// final's vault must exist (unknown_vault). The final's version must be
// final for the node and on its chain of the vault: a version it holds as
// current or left (version_not_yet for one it does not hold as final yet, a
// vault it only joins included; version_off_chain otherwise). The node's own
// records of the account must place it in that vault: its row of the
// account, or without one the latest final it stores of it, is of the same
// vault, and the row has not ended and is not still in its key generation
// (account_elsewhere); this comes before anything is compared with the
// account's own state. Then the final is verified: against its predecessor
// when the node stores it (artifact.VerifyContinuingFinal), on its own
// otherwise (artifact.VerifyFinalCertificate), each bound to the account,
// to a version on the node's chain of the vault and to a lineage that is
// that chain or a start of it (final_invalid). Only then does
// transfer.DecideFinal decide, on the node's rows at the final's key epoch,
// the account's active key epoch, the node's seats, its share and its own
// acceptance in the final.
//
// What binds a base, a final a holder new to the account stores with no
// predecessor and no run of its own to compare it with, to the node's
// account and vault: the core's checks prove it internally whole and
// accepted by every holder of its version, under the identity keys that
// version records for them; its version is one the node verified and made
// final on its own chain of the vault, and its lineage is that chain or a
// start of it, so those holders and keys are the ones the node verified;
// the account is the one the frame was routed on, and the node's own
// records place no row or final of it in another vault; and the node's
// current final version of that vault seats it. A vault the node only
// joins has no final version for it and stores nothing. The bases a node
// stores of accounts it holds no row of are bounded only by the genuine
// finals of the vaults it sits in, and are not counted in its account
// limit, which counts account rows.
//
// A repeat, and every refusal, answers from the first judgement, on one
// consistent read, with nothing signed or written. A final to store is
// stated first, signed outside any unit, so no lock is held across the
// custodian. Then one unit takes its locks in the node's order: the vault
// row of the final's vault; the account row when the node holds one, and
// otherwise the settings row, which every key generation's admission holds
// while it checks that the node stores no certificate of the account, and
// then the account row if one appeared meanwhile. Under them it judges
// again, and that judgement is the answer: a refusal, the statement another
// unit stored meanwhile, or the store: the final's file and the statement
// on the row at the key epoch, nothing else.
//
// A final DecideFinal switches to takes the switch's own path (switchTo):
// what it rests on is established before its unit, and its unit takes the
// account's live change run and share rows too, erases the shares below the
// final's key epoch and moves the account onto the final.
//
// The statement answered is read back from the row inside the unit, and
// leaves the process only once the unit committed: a failed commit drops it.
// A statement the unit did not store is never answered: it is
// dropped with the unit's refusal or error, and a later delivery that finds
// nothing stored signs again. So every statement that leaves the node is
// one it stored, with the final it names.
func (t *Transfers) TakeFinal(
	ctx context.Context, accountID ids.AccountID, final *artifacts.AccountCertificate,
) (transfer.Final, error) {
	var none transfer.Final

	if final == nil {
		return none, werr.Wrapf(errorz.BackendFailure, "no final certificate was given")
	}

	self, err := t.identity.Metadata(ctx)
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's identity")
	}

	request := finalRequest{accountID: accountID, final: final, hash: final.Hash(), self: self}

	var first finalJudgement

	err = t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		first, judgeErr = t.judgeFinal(ctx, request)

		return judgeErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "judging the final certificate")
	}

	if first.switching {
		return t.switchTo(ctx, request, first)
	}

	if !first.store {
		return first.answer(), nil
	}

	signed, err := t.signStored(ctx, request)
	if err != nil {
		return none, err
	}

	var taken transfer.Final

	err = t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var storeErr error
		taken, storeErr = t.storeFinalLocked(ctx, request, first, signed)

		return storeErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "storing the final certificate")
	}

	return taken, nil
}

// finalRequest is one final being judged: the account it is routed on, the
// final and its hash, and the node's own identity.
type finalRequest struct {
	accountID ids.AccountID
	final     *artifacts.AccountCertificate
	hash      string
	self      domainsigner.Identity
}

// finalJudgement is one judgement of a final: the reason the node does not
// store it, or the statement it stored with it, or, for a final to store or
// to switch to, the vault it is under; for a final to switch to, the node's
// row of the account and the share the final records for it, as the
// judgement read them.
type finalJudgement struct {
	refused   transfer.FinalReason
	stored    *account.SignedArtifact
	store     bool
	switching bool
	vaultID   ids.VaultID
	held      *account.Account
	share     *account.Material
}

// answer is what a judgement that stores nothing comes to.
func (j finalJudgement) answer() transfer.Final {
	return transfer.Final{Refused: j.refused, Stored: j.stored, Ended: nil}
}

// refusedFinal is the judgement that refuses a final for reason.
func refusedFinal(reason transfer.FinalReason) finalJudgement {
	return finalJudgement{
		refused: reason, stored: nil, store: false, switching: false, vaultID: ids.VaultID{}, held: nil, share: nil,
	}
}

// finalView is what a judgement read of the node's records before it
// decides: its memory of the final's vault, its row of the account, and the
// predecessor it stores.
type finalView struct {
	memory      vault.Memory
	held        *account.Account
	predecessor *artifacts.AccountCertificate
}

// judgeFinal reads what a judgement needs, inside the caller's unit, and
// judges the final: the vault, the version, the account and the final's
// own checks in TakeFinal's order, then transfer.DecideFinal.
func (t *Transfers) judgeFinal(ctx context.Context, request finalRequest) (finalJudgement, error) {
	var view finalView

	refused, err := t.judgeFinalVault(ctx, request, &view)
	if err != nil || refused != "" {
		return refusedFinal(refused), err
	}

	refused, err = t.judgeFinalAccount(ctx, request, &view)
	if err != nil || refused != "" {
		return refusedFinal(refused), err
	}

	refused, err = t.judgeFinalChecks(ctx, request, &view)
	if err != nil || refused != "" {
		return refusedFinal(refused), err
	}

	return t.decideFinal(ctx, request, view)
}

// judgeFinalVault reads the node's memory of the final's vault and judges
// how the final's version stands on it.
func (t *Transfers) judgeFinalVault(
	ctx context.Context, request finalRequest, view *finalView,
) (transfer.FinalReason, error) {
	final := request.final
	vaultID := ids.VaultID(final.VaultManifest.VaultID)

	stored, found, err := t.versions.VersionByHash(ctx, final.VaultHash)
	if err != nil {
		return "", werr.Wrapf(err, "reading the final's vault version")
	}

	if found {
		vaultID = stored.VaultID
	}

	view.memory, err = t.versions.LoadMemory(ctx, vaultID)
	if err != nil {
		return "", werr.Wrapf(err, "reading the node's memory of the final's vault")
	}

	if view.memory.Vault == nil {
		return transfer.FinalReasonUnknownVault, nil
	}

	//nolint:exhaustive // current and left go on; off chain refuses, and every other standing is not final yet.
	switch view.memory.Standing(final.VaultHash) {
	case vault.StandingCurrent, vault.StandingLeft:
		return "", nil
	case vault.StandingOffChain:
		return transfer.FinalReasonVersionOffChain, nil
	default:
		return transfer.FinalReasonVersionNotYet, nil
	}
}

// judgeFinalAccount judges whether the node's own records place the account
// in the final's vault: its row of the account, or, without one, the latest
// final it stores of the account. A row that ended, or that is still in its
// key generation, takes no final of another path.
func (t *Transfers) judgeFinalAccount(
	ctx context.Context, request finalRequest, view *finalView,
) (transfer.FinalReason, error) {
	vaultID := view.memory.Vault.VaultID

	held, found, err := t.accounts.GetByAccountID(ctx, request.accountID)
	if err != nil {
		return "", werr.Wrapf(err, "reading the node's row of the final's account")
	}

	if found {
		view.held = held

		inKeyGeneration := held.State == account.StateProvisioning && held.KeyEpoch == 0
		if held.VaultID != vaultID || inKeyGeneration || held.Terminated() {
			return transfer.FinalReasonAccountElsewhere, nil
		}

		return "", nil
	}

	latest, found, err := t.certificates.LatestFinal(ctx, request.accountID)
	if err != nil {
		return "", werr.Wrapf(err, "reading the latest final of the final's account")
	}

	if found && latest.VaultID != vaultID {
		return transfer.FinalReasonAccountElsewhere, nil
	}

	return "", nil
}

// judgeFinalChecks verifies the final: against its predecessor when the
// node stores it, on its own otherwise, and bound to the account and to the
// node's chain of the vault either way. A key epoch past the int64 columns
// names nothing the node can store and is refused with it.
func (t *Transfers) judgeFinalChecks(
	ctx context.Context, request finalRequest, view *finalView,
) (transfer.FinalReason, error) {
	final := request.final

	if !transfer.StorableEpoch(final.KeyEpoch) {
		return transfer.FinalReasonFinalInvalid, nil
	}

	if final.KeyEpoch > 0 {
		predecessor, err := t.storedPredecessor(ctx, final.PreviousCertificateHash)
		if err != nil {
			return "", err
		}

		view.predecessor = predecessor
	}

	chainHashes := make([]string, 0, len(view.memory.Chain))
	for _, link := range view.memory.Chain {
		chainHashes = append(chainHashes, link.VaultHash)
	}

	bound := artifact.FinalBinding{AccountID: request.accountID, Chain: chainHashes}

	var err error
	if view.predecessor != nil {
		err = artifact.VerifyContinuingFinal(view.predecessor, final, bound, t.chains)
	} else {
		err = artifact.VerifyFinalCertificate(final, bound, t.chains)
	}

	if err != nil {
		// The refusal names the check that failed and no byte of the final;
		// the caller answers the rule, so the detail goes no further.
		return transfer.FinalReasonFinalInvalid, nil //nolint:nilerr // a final that fails its checks is refused.
	}

	return "", nil
}

// decideFinal decides by transfer.DecideFinal on what finalInput read. A
// repeat answers the statement the row stores with the final.
func (t *Transfers) decideFinal(
	ctx context.Context, request finalRequest, view finalView,
) (finalJudgement, error) {
	read, err := t.finalInput(ctx, request, view)
	if err != nil {
		return finalJudgement{}, err
	}

	input, row, share := read.input, read.row, read.share
	action := transfer.DecideFinal(input)
	judged := refusedFinal("")

	//nolint:exhaustive // repeat, store and switch answer a statement; every other action is a refusal.
	switch action {
	case transfer.FinalActionRepeat:
		if row.Stored == nil {
			return finalJudgement{}, werr.Wrapf(errorz.StorageFailure,
				"the final at key epoch %d is stored without the node's statement", row.KeyEpoch)
		}

		judged.stored = row.Stored
	case transfer.FinalActionStore:
		judged.store, judged.vaultID = true, view.memory.Vault.VaultID
	case transfer.FinalActionSwitch:
		if view.held == nil || share == nil {
			return finalJudgement{}, werr.Wrapf(errorz.StorageFailure,
				"the node holds a share of the account at key epoch %d and no row of the account", input.KeyEpoch)
		}

		judged.switching, judged.vaultID = true, view.memory.Vault.VaultID
		judged.held, judged.share = view.held, share
	default:
		judged.refused = transfer.RefusalOf(action, input)
	}

	return judged, nil
}

// finalRead is what finalInput read: DecideFinal's input, and the node's
// certificate row and share at the final's key epoch, each nil when the
// node holds none there.
type finalRead struct {
	input transfer.FinalInput
	row   *account.CertificateRow
	share *account.Material
}

// finalInput reads the node's row and share at the final's key epoch and
// puts them, with what the judgement read before, into DecideFinal's input.
func (t *Transfers) finalInput(
	ctx context.Context, request finalRequest, view finalView,
) (finalRead, error) {
	final := request.final
	keyEpoch := int64(final.KeyEpoch)
	self := request.self.SignerID.UUID()

	input := transfer.FinalInput{
		KeyEpoch: final.KeyEpoch, StoredHash: nil, StoredFinal: false, Hash: request.hash, Active: nil,
		SeatsSelf: false, SeatedNow: false, Share: nil, ShareMatches: false,
		OwnAcceptance: artifact.CarriesOwnAcceptance(final, request.self.SignerID, request.self.IdentityPublicKey),
		Predecessor:   final.KeyEpoch == 0 || view.predecessor != nil,
	}

	row, found, err := t.certificates.Get(ctx, request.accountID, keyEpoch)
	if err != nil {
		return finalRead{}, werr.Wrapf(err, "reading the certificate row at the final's key epoch")
	}

	if !found {
		row = nil
	} else {
		input.StoredHash, input.StoredFinal = &row.CertificateHash, row.File != nil
	}

	if view.held != nil && view.held.State == account.StateActive {
		input.Active = new(uint64(view.held.KeyEpoch))
	}

	seat, seated := final.VaultManifest.SeatOf(self)
	input.SeatsSelf = seated

	if current, onChain := view.memory.CurrentFinal(); onChain {
		_, input.SeatedNow = current.Manifest.SeatOf(self)
	}

	share, found, err := t.shares.Get(ctx, request.accountID, keyEpoch)
	if err != nil {
		return finalRead{}, werr.Wrapf(err, "reading the share at the final's key epoch")
	}

	if !found {
		return finalRead{input: input, row: row, share: nil}, nil
	}

	input.Share = &share.State
	input.ShareMatches = seated && shareOfFinal(final, seat, share)

	return finalRead{input: input, row: row, share: share}, nil
}

// shareOfFinal reports whether share is the one the final records for seat:
// produced by the final's run, with the own public share the final's key
// attestation for seat names.
func shareOfFinal(final *artifacts.AccountCertificate, seat string, share *account.Material) bool {
	if share.AttemptID.UUID() != final.DKGAttemptID {
		return false
	}

	recorded := ownShareOfSeat(final, seat)

	return len(recorded) != 0 && len(share.OwnPublicShare) != 0 && bytes.Equal(recorded, share.OwnPublicShare)
}

// ownShareOfSeat is the own public share the final's key attestation for
// seat names, nil when the final attests no share for it.
func ownShareOfSeat(final *artifacts.AccountCertificate, seat string) []byte {
	for _, attestation := range final.KeyAttestations {
		if attestation != nil && attestation.Seat == seat {
			return attestation.OwnPublicShare
		}
	}

	return nil
}

// signStored signs the node's statement that it stored the final.
func (t *Transfers) signStored(ctx context.Context, request finalRequest) (artifact.Signed, error) {
	final := request.final

	signed, err := t.signer.SignCertificateStored(ctx, artifacts.CertificateStored{
		Version: artifacts.CertificateStoredVersion, SignerID: request.self.SignerID.UUID(),
		AccountID: final.AccountID, KeyEpoch: final.KeyEpoch, CertificateHash: request.hash,
		CreatedAtUnixMs: t.now().UnixMilli(), IdentitySignature: nil,
	})
	if err != nil {
		return artifact.Signed{}, werr.Wrapf(err, "signing the statement that the final is stored")
	}

	if len(signed.Canonical) == 0 || len(signed.IdentitySignature) == 0 {
		return artifact.Signed{}, werr.Wrapf(errorz.BackendFailure,
			"the identity custodian returned no statement that the final is stored")
	}

	return signed, nil
}

// storeFinalLocked is TakeFinal's unit: the locks, the judgement under them
// and, only for a final it stores, the write.
func (t *Transfers) storeFinalLocked(
	ctx context.Context, request finalRequest, first finalJudgement, signed artifact.Signed,
) (transfer.Final, error) {
	var none transfer.Final

	_, found, err := t.vaults.GetLockByVaultID(ctx, first.vaultID)
	if err != nil {
		return none, werr.Wrapf(err, "locking the vault of the final")
	}

	if !found {
		return none, werr.Wrapf(errorz.StorageFailure, "the vault of the final has no row")
	}

	err = t.lockAccountOrSettings(ctx, request.accountID)
	if err != nil {
		return none, err
	}

	locked, err := t.judgeFinal(ctx, request)
	if err != nil {
		return none, err
	}

	if locked.switching {
		// A final the first judgement stored without switching to it is
		// not switched to under locks taken for a store: its next delivery
		// is judged again and takes the switch's locks.
		return none, werr.Wrap(errFinalMoved)
	}

	if !locked.store {
		return locked.answer(), nil
	}

	if locked.vaultID != first.vaultID {
		return none, werr.Wrap(errFinalVaultMoved)
	}

	return t.putFinal(ctx, request, locked, signed, t.now())
}

// lockAccountOrSettings locks the node's row of the account when it holds
// one. Otherwise it locks the settings row, after the vault row, as the
// node's order has it: a final stored of an account the node holds no row
// of is a certificate the admission of a key generation checks for under
// that lock. It then locks the account row if an admission that held the
// settings row stored one meanwhile.
func (t *Transfers) lockAccountOrSettings(ctx context.Context, accountID ids.AccountID) error {
	_, held, err := t.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the node's row of the final's account")
	}

	if held {
		return nil
	}

	_, _, err = t.settings.GetLockBySingleton(ctx)
	if err != nil {
		return werr.Wrapf(err, "locking the node's settings")
	}

	_, _, err = t.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the node's row of the final's account")
	}

	return nil
}

// putFinal stores the final's file and the statement on the row at its key
// epoch, and reads the statement back: what is answered is what is on disk,
// never what was just signed.
func (t *Transfers) putFinal(
	ctx context.Context, request finalRequest, locked finalJudgement, signed artifact.Signed, now time.Time,
) (transfer.Final, error) {
	err := t.writeFinal(ctx, request, locked.vaultID, signed, now)
	if err != nil {
		return transfer.Final{}, err
	}

	return t.readStored(ctx, request, nil)
}

// writeFinal writes the final's file and the statement on the row at its
// key epoch.
func (t *Transfers) writeFinal(
	ctx context.Context, request finalRequest, vaultID ids.VaultID, signed artifact.Signed, now time.Time,
) error {
	final := request.final

	stored, err := t.certificates.PutFinal(ctx, &account.CertificateRow{
		AccountID: request.accountID, KeyEpoch: int64(final.KeyEpoch), VaultID: vaultID, VaultHash: final.VaultHash,
		CertificateHash: request.hash, File: final.EncodeFile(), Acceptance: nil,
		Stored:     &account.SignedArtifact{Canonical: signed.Canonical, Signature: signed.IdentitySignature},
		AcceptedAt: time.Time{}, StoredAt: now,
	})
	if err != nil {
		return werr.Wrapf(err, "storing the final certificate")
	}

	if !stored {
		// The unit holds the vault row and judged under it that the row at
		// the key epoch holds no final and no other certificate; every
		// writer of a certificate row holds that row. A row it did not
		// store is a vault that is joining.
		return werr.Wrapf(errorz.StorageFailure, "the final certificate was not stored: its vault is joining")
	}

	return nil
}

// readStored reads back the statement the unit stored with the final, the
// answer, with the runs the unit ended.
func (t *Transfers) readStored(
	ctx context.Context, request finalRequest, ended []ids.AttemptID,
) (transfer.Final, error) {
	row, found, err := t.certificates.Get(ctx, request.accountID, int64(request.final.KeyEpoch))
	if err != nil {
		return transfer.Final{}, werr.Wrapf(err, "reading back the final certificate")
	}

	if !found || row.File == nil || row.Stored == nil || row.CertificateHash != request.hash {
		return transfer.Final{}, werr.Wrapf(errorz.StorageFailure,
			"the final certificate was not stored with its statement")
	}

	return transfer.Final{Refused: "", Stored: row.Stored, Ended: ended}, nil
}
