package transferservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// errDraftVaultMoved ends a unit whose judgement under the locks found the
// draft in another vault than the one whose row the unit locked: nothing is
// written, and the draft's next delivery is judged again.
var errDraftVaultMoved = errors.New("the draft's vault moved between the two judgements")

// AcceptDraft judges a draft of the account's certificate above key epoch
// zero and, when the node may accept it, signs its acceptance and stores it.
//
// The rules are transfer.DraftReason's, in that order, and the draft is
// judged on all of them twice. First on one consistent read of the node's
// records, with no lock: a refusal answers from it, and a row that holds the
// node's acceptance of the same draft answers with that acceptance, byte for
// byte, and neither signs nor writes anything. Then the acceptance is signed,
// outside any unit, so no lock is held across the custodian. Then one unit
// takes its locks in the node's order: the vault row of the draft's vault,
// then the share row at the draft's key epoch, and last the account's count
// row, which the take of an acceptance locks. Under the first two it reads
// everything again and judges again, and that judgement is the answer: a
// refusal, or the acceptance another unit stored meanwhile. Only a judgement
// that lets the draft through writes, in this order: one acceptance taken
// from the account's count; the certificate row at the key epoch with the
// acceptance and no file; the share at the key epoch set accepted, from then
// on kept through every later run until a switch at or above it; and last,
// on the audit chain, transfer_certificate_accepted once per certificate.
//
// The acceptance answered is read back from the row inside the unit, and
// leaves the process only once the unit committed: a failed commit drops it.
// A signature the unit did not store is never answered: it is dropped with
// the unit's refusal or error, and a later delivery that finds
// nothing stored signs again. Two deliveries of one draft at once may each
// sign, and only the acceptance the first unit stored is ever answered. So
// every acceptance that leaves the node is one it stored, and once one is
// stored no later delivery signs over the draft again.
func (t *Transfers) AcceptDraft(
	ctx context.Context, accountID ids.AccountID, draft *artifacts.AccountCertificate,
) (transfer.Accepted, error) {
	var none transfer.Accepted

	if draft == nil {
		return none, werr.Wrapf(errorz.BackendFailure, "no draft was given")
	}

	self, err := t.identity.Metadata(ctx)
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's identity")
	}

	request := draftRequest{accountID: accountID, draft: draft, hash: draft.Hash(), self: self.SignerID}

	var first draftJudgement

	err = t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		first, judgeErr = t.judgeDraft(ctx, request, t.shares.Get, t.now())

		return judgeErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "judging the draft")
	}

	if !first.admits() {
		return first.answer(), nil
	}

	signed, err := t.signAcceptance(ctx, request)
	if err != nil {
		return none, err
	}

	var accepted transfer.Accepted

	err = t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var acceptErr error
		accepted, acceptErr = t.acceptLocked(ctx, request, first, signed)

		return acceptErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "accepting the draft")
	}

	return accepted, nil
}

// draftRequest is one draft being judged: the account it is routed on, the
// draft and its hash, and the node's own signer id.
type draftRequest struct {
	accountID ids.AccountID
	draft     *artifacts.AccountCertificate
	hash      string
	self      ids.SignerID
}

// draftJudgement is one judgement of a draft: the rule it failed, or the
// acceptance the node stores of it, or, when it lets the draft through, the
// vault it is under and the node's share at its key epoch.
type draftJudgement struct {
	refused transfer.DraftReason
	stored  []byte
	vaultID ids.VaultID
	share   *account.Material
}

// decides reports whether the judgement answers the draft: a refusal, or the
// acceptance the node stores of it.
func (j draftJudgement) decides() bool { return j.refused != "" || j.stored != nil }

// admits reports whether the judgement lets the draft through to be signed
// and stored.
func (j draftJudgement) admits() bool { return !j.decides() }

// answer is what a judgement that lets nothing through comes to.
func (j draftJudgement) answer() transfer.Accepted {
	return transfer.Accepted{Refused: j.refused, Acceptance: j.stored}
}

// refusedDraft is the judgement that refuses a draft for reason.
func refusedDraft(reason transfer.DraftReason) draftJudgement {
	return draftJudgement{refused: reason, stored: nil, vaultID: ids.VaultID{}, share: nil}
}

// shareReader reads the node's share of an account at a key epoch: plainly
// on the first read, locking it under the unit's locks.
type shareReader func(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Material, bool, error)

// draftView is what a judgement read of the node's records, rule by rule:
// its memory of the draft's vault and its current final version there, the
// predecessor it stores and its share at the draft's key epoch.
type draftView struct {
	memory      vault.Memory
	current     vault.Version
	predecessor *artifacts.AccountCertificate
	share       *account.Material
}

// judgeDraft reads what a judgement needs, inside the caller's unit, and
// judges the draft by transfer.DraftReason's rules in order. Each read is
// made only once the rules before it hold. A judgement that decides, a
// refusal or a stored acceptance, ends it.
func (t *Transfers) judgeDraft(
	ctx context.Context, request draftRequest, readShare shareReader, now time.Time,
) (draftJudgement, error) {
	var view draftView

	for _, rule := range []func() (draftJudgement, error){
		func() (draftJudgement, error) { return t.judgeStoredRow(ctx, request) },
		func() (draftJudgement, error) { return t.judgeDraftVersion(ctx, request, &view) },
		func() (draftJudgement, error) { return t.judgeDraftHeld(ctx, request, readShare, &view) },
		func() (draftJudgement, error) { return t.judgeDraftCounts(ctx, request, now) },
		func() (draftJudgement, error) { return t.judgeDraftChecks(ctx, request, view) },
	} {
		judged, err := rule()
		if err != nil || judged.decides() {
			return judged, err
		}
	}

	return draftJudgement{refused: "", stored: nil, vaultID: view.memory.Vault.VaultID, share: view.share}, nil
}

// goesOn is the judgement of a rule the draft passes.
func goesOn() draftJudgement {
	return draftJudgement{refused: "", stored: nil, vaultID: ids.VaultID{}, share: nil}
}

// judgeStoredRow judges the row the node stores at the draft's key epoch, if
// any: the node's acceptance of the same draft answers it, and any other row
// refuses it. A key epoch past the int64 columns names no row, and the share
// rule refuses it.
func (t *Transfers) judgeStoredRow(ctx context.Context, request draftRequest) (draftJudgement, error) {
	if !transfer.StorableEpoch(request.draft.KeyEpoch) {
		return goesOn(), nil
	}

	row, found, err := t.certificates.Get(ctx, request.accountID, int64(request.draft.KeyEpoch))
	if err != nil {
		return goesOn(), werr.Wrapf(err, "reading the certificate row at the draft's key epoch")
	}

	switch {
	case !found:
		return goesOn(), nil
	case row.Acceptance != nil && row.CertificateHash == request.hash:
		return draftJudgement{refused: "", stored: row.Acceptance.Bytes, vaultID: ids.VaultID{}, share: nil}, nil
	default:
		return refusedDraft(transfer.DraftReasonStoredOther), nil
	}
}

// judgeDraftVersion reads the node's memory of the draft's vault and judges
// how the draft's version stands on it, and whether it seats the node. It
// keeps the memory and the node's current final version for the rules
// after it.
func (t *Transfers) judgeDraftVersion(
	ctx context.Context, request draftRequest, view *draftView,
) (draftJudgement, error) {
	draft := request.draft
	vaultID := ids.VaultID(draft.VaultManifest.VaultID)

	stored, found, err := t.versions.VersionByHash(ctx, draft.VaultHash)
	if err != nil {
		return goesOn(), werr.Wrapf(err, "reading the draft's vault version")
	}

	if found {
		vaultID = stored.VaultID
	}

	view.memory, err = t.versions.LoadMemory(ctx, vaultID)
	if err != nil {
		return goesOn(), werr.Wrapf(err, "reading the node's memory of the draft's vault")
	}

	if view.memory.Vault == nil {
		return refusedDraft(transfer.DraftReasonUnknownVault), nil
	}

	//nolint:exhaustive // current goes on; every other standing, and one this build does not declare, refuses.
	switch view.memory.Standing(draft.VaultHash) {
	case vault.StandingCurrent:
	case vault.StandingLeft:
		return refusedDraft(transfer.DraftReasonVersionLeft), nil
	case vault.StandingOffChain:
		return refusedDraft(transfer.DraftReasonVersionOffChain), nil
	default:
		return refusedDraft(transfer.DraftReasonVersionNotYet), nil
	}

	view.current, _ = view.memory.CurrentFinal()
	if _, seated := view.current.Manifest.SeatOf(request.self.UUID()); !seated {
		return refusedDraft(transfer.DraftReasonNoSeat), nil
	}

	return goesOn(), nil
}

// judgeDraftHeld reads the predecessor the draft names and the node's share
// at the draft's key epoch, and judges both: the predecessor must be a final
// certificate the node stores, and the share the pending share of the run
// the draft names.
func (t *Transfers) judgeDraftHeld(
	ctx context.Context, request draftRequest, readShare shareReader, view *draftView,
) (draftJudgement, error) {
	draft := request.draft

	predecessor, err := t.storedPredecessor(ctx, draft.PreviousCertificateHash)
	if err != nil {
		return goesOn(), err
	}

	if predecessor == nil {
		return refusedDraft(transfer.DraftReasonPredecessorNotYet), nil
	}

	view.predecessor = predecessor

	if !transfer.StorableEpoch(draft.KeyEpoch) {
		return refusedDraft(transfer.DraftReasonNoShare), nil
	}

	share, found, err := readShare(ctx, request.accountID, int64(draft.KeyEpoch))
	if err != nil {
		return goesOn(), werr.Wrapf(err, "reading the share at the draft's key epoch")
	}

	if !found || share.State != account.MaterialStatePending || share.AttemptID.UUID() != draft.DKGAttemptID {
		return refusedDraft(transfer.DraftReasonNoShare), nil
	}

	view.share = share

	return goesOn(), nil
}

// judgeDraftChecks judges the draft against its predecessor and the node's
// own view of the run that produced its share (artifact.VerifySuccessorDraft).
func (t *Transfers) judgeDraftChecks(
	ctx context.Context, request draftRequest, view draftView,
) (draftJudgement, error) {
	local, err := t.successorLocal(ctx, request, view)
	if err != nil {
		return goesOn(), err
	}

	if !t.continuesPredecessor(view.predecessor, request.draft, local) {
		return refusedDraft(transfer.DraftReasonDraftInvalid), nil
	}

	return goesOn(), nil
}

// continuesPredecessor reports whether the draft passes
// artifact.VerifySuccessorDraft against its predecessor and local. The
// refusal names the check that failed and no byte of either certificate; the
// caller answers the rule, so the detail goes no further.
func (t *Transfers) continuesPredecessor(
	predecessor, draft *artifacts.AccountCertificate, local artifact.SuccessorLocal,
) bool {
	return artifact.VerifySuccessorDraft(predecessor, draft, local, t.chains) == nil
}

// storedPredecessor is the final certificate the node stores under hash,
// nil when it stores none: no row of the hash, or a row without a final
// file.
func (t *Transfers) storedPredecessor(ctx context.Context, hash string) (*artifacts.AccountCertificate, error) {
	row, found, err := t.certificates.ByHash(ctx, hash)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the predecessor the certificate names")
	}

	if !found {
		return nil, nil //nolint:nilnil // no predecessor is stored: the rule that needs one refuses.
	}

	return decodeFinal(row)
}

// judgeDraftCounts judges the node's floor of the account and its count of
// acceptances.
func (t *Transfers) judgeDraftCounts(
	ctx context.Context, request draftRequest, now time.Time,
) (draftJudgement, error) {
	floor, accepted, err := t.certificates.GreatestAccepted(ctx, request.accountID)
	if err != nil {
		return goesOn(), werr.Wrapf(err, "reading the greatest key epoch the node accepted")
	}

	if accepted && request.draft.KeyEpoch <= floor {
		return refusedDraft(transfer.DraftReasonAtFloor), nil
	}

	counts, err := t.counts.Get(ctx, request.accountID, now)
	if err != nil {
		return goesOn(), werr.Wrapf(err, "reading the account's counts")
	}

	if counts.Acceptances >= account.MaxAcceptancesPerCount {
		return refusedDraft(transfer.DraftReasonAcceptanceLimit), nil
	}

	return goesOn(), nil
}

// successorLocal is the node's own view of the change run the draft names,
// from its records alone: the run that produced the share, the manifest its
// stored request holds, the key attestation it answered, the share's own
// public share, the node's seat in its current final version and its chain
// of the vault. The share is the run's output, stored with the run's success
// in one unit, so a run that is not there as such is the node's own storage
// disagreeing with itself.
func (t *Transfers) successorLocal(
	ctx context.Context, request draftRequest, view draftView,
) (artifact.SuccessorLocal, error) {
	var none artifact.SuccessorLocal

	share := view.share

	run, err := t.runOfShare(ctx, share)
	if err != nil {
		return none, err
	}

	manifest, err := runManifest(run)
	if err != nil {
		return none, err
	}

	stored, err := transfer.DecodeChangeRequest(run.RequestBytes)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back the run's request")
	}

	response, err := artifact.DecodeResponse(run.ResponseBytes)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back the run's key attestation")
	}

	seat, _ := view.current.Manifest.SeatOf(request.self.UUID())

	chainHashes := make([]string, 0, len(view.memory.Chain))
	for _, link := range view.memory.Chain {
		chainHashes = append(chainHashes, link.VaultHash)
	}

	return artifact.SuccessorLocal{
		AccountID:           run.AccountID,
		AccountManifestHash: manifest.Hash(),
		KeyEpoch:            uint64(run.KeyEpoch),
		BaseKeyEpoch:        stored.BaseKeyEpoch,
		TargetHash:          manifest.VaultHash,
		Seat:                seat,
		KeyAttestation: artifact.Signed{
			Canonical:         response.Canonical,
			IdentitySignature: response.IdentitySignature,
		},
		OwnPublicShare: share.OwnPublicShare,
		Chain:          chainHashes,
	}, nil
}

// runOfShare is the succeeded change run that produced the share.
func (t *Transfers) runOfShare(ctx context.Context, share *account.Material) (*account.Attempt, error) {
	run, found, err := t.runs.GetByAttemptID(ctx, share.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the change run of the draft's share")
	}

	if !found || run.Kind != account.AttemptKindChange || run.AccountID != share.AccountID ||
		run.KeyEpoch != share.KeyEpoch || run.State != account.AttemptStateSucceeded {
		return nil, werr.Wrapf(errorz.StorageFailure, "the share at key epoch %d has no succeeded change run",
			share.KeyEpoch)
	}

	return run, nil
}

// signAcceptance signs the node's acceptance of the draft.
func (t *Transfers) signAcceptance(ctx context.Context, request draftRequest) (artifact.Signed, error) {
	draft := request.draft

	acceptance := artifacts.CertificateAcceptance{
		Version:             artifacts.CertificateAcceptanceVersion,
		SignerID:            request.self.UUID(),
		AccountID:           draft.AccountID,
		AccountManifestHash: draft.AccountManifestHash,
		KeyEpoch:            draft.KeyEpoch,
		CertificateHash:     request.hash,
		CreatedAtUnixMs:     t.now().UnixMilli(),
		IdentitySignature:   nil,
	}

	canonicalBytes := acceptance.Canonical()

	signature, err := t.signer.SignCertificateAcceptance(
		ctx, domainsigner.CertificateAcceptanceCanonical(canonicalBytes))
	if err != nil {
		return artifact.Signed{}, werr.Wrapf(err, "signing the acceptance of the draft")
	}

	if len(signature) == 0 {
		return artifact.Signed{}, werr.Wrapf(errorz.BackendFailure,
			"the identity custodian returned no signature for the acceptance of the draft")
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}, nil
}

// acceptLocked is AcceptDraft's unit: the locks, the judgement under them
// and, only for a draft it lets through, the writes.
func (t *Transfers) acceptLocked(
	ctx context.Context, request draftRequest, first draftJudgement, signed artifact.Signed,
) (transfer.Accepted, error) {
	var none transfer.Accepted

	_, found, err := t.vaults.GetLockByVaultID(ctx, first.vaultID)
	if err != nil {
		return none, werr.Wrapf(err, "locking the vault of the draft")
	}

	if !found {
		return none, werr.Wrapf(errorz.StorageFailure, "the vault of the draft has no row")
	}

	now := t.now()

	locked, err := t.judgeDraft(ctx, request, t.shares.GetLock, now)
	if err != nil {
		return none, err
	}

	if !locked.admits() {
		return locked.answer(), nil
	}

	if locked.vaultID != first.vaultID {
		return none, werr.Wrap(errDraftVaultMoved)
	}

	return t.storeAcceptance(ctx, request, locked, signed, now)
}

// storeAcceptance writes what a judgement under the locks let through, in
// AcceptDraft's order, and reads the stored acceptance back. A count at its
// limit, which the judgement under the locks read below it, refuses the
// draft with nothing written.
func (t *Transfers) storeAcceptance(
	ctx context.Context, request draftRequest, locked draftJudgement, signed artifact.Signed, now time.Time,
) (transfer.Accepted, error) {
	var none transfer.Accepted

	draft := request.draft
	keyEpoch := locked.share.KeyEpoch

	taken, err := t.counts.TakeAcceptance(ctx, request.accountID, account.MaxAcceptancesPerCount,
		account.AcceptanceCountEnd(now), now)
	if err != nil {
		return none, werr.Wrapf(err, "taking an acceptance of the account's count")
	}

	if !taken {
		return refusedDraft(transfer.DraftReasonAcceptanceLimit).answer(), nil
	}

	encoded := signed.Encode()

	inserted, err := t.certificates.PutAcceptance(ctx, &account.CertificateRow{
		AccountID: request.accountID, KeyEpoch: keyEpoch, VaultID: locked.vaultID, VaultHash: draft.VaultHash,
		CertificateHash: request.hash, File: nil,
		Acceptance: &account.SignedBytes{Bytes: encoded, Hash: artifact.Hash(encoded)},
		Stored:     nil, AcceptedAt: now, StoredAt: time.Time{},
	})
	if err != nil {
		return none, werr.Wrapf(err, "storing the acceptance of the draft")
	}

	if !inserted {
		// The unit holds the vault row and judged under it that no row of
		// the key epoch is stored; every writer of a certificate row holds
		// that row. A row it did not store is the certificate's hash stored
		// under another account or key epoch, or a vault that is joining.
		return none, werr.Wrapf(errorz.StorageFailure,
			"the draft's certificate hash is stored under another account or key epoch, or its vault is joining")
	}

	err = t.acceptShare(ctx, locked.share, now)
	if err != nil {
		return none, err
	}

	_, err = t.auditor.AppendIfAbsent(ctx, audit.AccountSubject(request.accountID),
		audit.EventTypeTransferCertificateAccepted, request.hash, now)
	if err != nil {
		return none, werr.Wrapf(err, "recording the acceptance of the draft")
	}

	return t.storedAcceptance(ctx, request, keyEpoch)
}

// storedAcceptance reads back the acceptance the unit stored: what is
// answered is what is on disk, never what was just built.
func (t *Transfers) storedAcceptance(
	ctx context.Context, request draftRequest, keyEpoch int64,
) (transfer.Accepted, error) {
	var none transfer.Accepted

	row, found, err := t.certificates.Get(ctx, request.accountID, keyEpoch)
	if err != nil {
		return none, werr.Wrapf(err, "reading back the acceptance of the draft")
	}

	if !found || row.Acceptance == nil || row.CertificateHash != request.hash {
		return none, werr.Wrapf(errorz.StorageFailure, "the acceptance of the draft was not stored")
	}

	return transfer.Accepted{Refused: "", Acceptance: row.Acceptance.Bytes}, nil
}

// acceptShare sets the share the unit locked accepted.
func (t *Transfers) acceptShare(ctx context.Context, share *account.Material, now time.Time) error {
	accepted := share.Clone()

	err := accepted.Accept(now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "accepting the share of the draft")
	}

	affected, err := t.shares.SetState(ctx, accepted.AccountID, accepted.KeyEpoch, accepted.State, now)
	if err != nil {
		return werr.Wrapf(err, "accepting the share of the draft")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the share of the draft is not stored")
	}

	return nil
}
