package transferservice

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// draftRows are the node's rows a successor's draft is judged on: the
// account row and the account's acceptance, its try and, for a try of role
// new, its restored share; each nil when the node holds none.
type draftRows struct {
	held       *account.Account
	acceptance *account.Acceptance
	try        *transfer.Try
	restored   *transfer.RestoredShare
}

// draftJudged is what judging a draft came to: the outcome that decides the
// frame, or, with none, the try to sign the acceptance for, the predecessor
// the draft continues and the node's memory of the try's vault the
// judgement read.
type draftJudged struct {
	decided     *transfer.Outcome
	try         transfer.Try
	predecessor *artifacts.AccountCertificate
	memory      vault.Memory
}

func decidedDraft(outcome transfer.Outcome) draftJudged {
	var judged draftJudged

	judged.decided = &outcome

	return judged
}

// AcceptDraft answers the draft of a certificate that moves accountID to a
// key epoch above 0 with the node's acceptance of it: stored and answered
// from storage when the node accepted it already, signed once and stored
// otherwise. Nothing of the account's state is written: no account, epoch,
// material or certificate row; only the acceptance row, the account's count
// of acceptances, the detachment of a new holder's restored share from its
// try, and one audit event.
//
// The draft is judged in one consistent read, with nothing locked, in this
// order: a repeat of a certificate, a history row or an acceptance the node
// holds at the draft's key epoch is answered from it, and another certificate
// at that epoch, or one at or below the mark, is certificate_conflict; the
// account's try must be the one the draft continues (not_matched), the node
// must still stand in it (tryStanding) and must hold the try's base as
// history (predecessor_not_yet, unanswered: the hub sends the base), which,
// for an account the node holds active, is its active certificate
// (base_moved); the account's count of acceptances must be below
// account.MaxAcceptancesPerCount (acceptance_limit); the try must hold the
// node's key attestation (no_key_attestation); the draft must pass
// artifact.VerifySuccessorDraft against that predecessor, the try and every
// own public share the node stores of the other seats
// (certificate_invalid); and a new holder's restored share must be the
// try's or attested, on the try's seat, with the own public share the
// draft names for it (share_mismatch).
//
// The acceptance is signed outside any unit. The unit that stores it takes
// the vault row, the try row, the restored share's row, the acceptance row
// and the account's count of acceptances, in that order, and judges every
// step but the verification again on what it reads: a try replaced
// meanwhile is not_matched, an acceptance stored meanwhile is the answer,
// and a count that reached its cap meanwhile is acceptance_limit, the fresh
// signature returned to no one. Only a newly stored acceptance takes from
// the count.
func (t *Transfers) AcceptDraft(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Outcome, error) {
	draft, reason, err := successorDraft(accountID, frame)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if reason != "" {
		return refusedWith(reason), nil
	}

	self, err := t.signer.Metadata(ctx)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the node's identity")
	}

	judged, err := t.lookDraft(ctx, accountID, draft, self)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if judged.decided != nil {
		return *judged.decided, nil
	}

	signed, err := t.signAcceptance(ctx, draft, self)
	if err != nil {
		return transfer.Outcome{}, err
	}

	return t.storeAcceptance(ctx, judged.try, draft, self, signed)
}

// successorDraft is the frame's draft: a certificate of accountID above key
// epoch 0 that carries no acceptance. Anything else is certificate_invalid.
// A key epoch no column stores names no try of the node: not_matched.
func successorDraft(
	accountID ids.AccountID, frame pairing.CertificateFrame,
) (*artifacts.AccountCertificate, transfer.Reason, error) {
	if len(frame.Acceptances) != 0 {
		return nil, transfer.ReasonCertificateInvalid, nil
	}

	draft, assembled, err := assemble(frame)

	switch {
	case err != nil:
		return nil, "", err
	case !assembled:
		return nil, transfer.ReasonCertificateInvalid, nil
	case draft.KeyEpoch == 0 || ids.AccountID(draft.AccountID) != accountID:
		return nil, transfer.ReasonCertificateInvalid, nil
	case !account.StorableEpoch(draft.KeyEpoch):
		return nil, transfer.ReasonNotMatched, nil
	default:
		return draft, "", nil
	}
}

// lookDraft is the first judgement of a draft, in one consistent read.
func (t *Transfers) lookDraft(
	ctx context.Context, accountID ids.AccountID, draft *artifacts.AccountCertificate, self domainsigner.Identity,
) (draftJudged, error) {
	var judged draftJudged

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		rows, err := t.readDraftRows(ctx, accountID)
		if err != nil {
			return err
		}

		judged, err = t.judgeDraft(ctx, draft, rows, self, t.versions.LoadMemory)
		if err != nil || judged.decided != nil {
			return err
		}

		judged, err = t.verifyDraft(ctx, draft, judged)
		if err != nil || judged.decided != nil {
			return err
		}

		judged = sharedAsDrafted(judged, rows, draft)

		return nil
	})
	if err != nil {
		return draftJudged{}, werr.Wrapf(err, "judging the successor's draft")
	}

	return judged, nil
}

// readDraftRows reads the rows a draft is judged on without a lock.
func (t *Transfers) readDraftRows(ctx context.Context, accountID ids.AccountID) (draftRows, error) {
	try, found, err := t.tries.AccountTry(ctx, accountID)
	if err != nil {
		return draftRows{}, werr.Wrapf(err, "reading the account's try")
	}

	if !found {
		try = nil
	}

	restored, err := restoredOf(ctx, try, t.restores.Restored)
	if err != nil {
		return draftRows{}, err
	}

	acceptance, found, err := t.acceptances.Get(ctx, accountID)
	if err != nil {
		return draftRows{}, werr.Wrapf(err, "reading the account's acceptance")
	}

	if !found {
		acceptance = nil
	}

	held, err := t.heldAccount(ctx, accountID)
	if err != nil {
		return draftRows{}, err
	}

	return draftRows{held: held, acceptance: acceptance, try: try, restored: restored}, nil
}

// restoredOf is the restored share of the account of try, read through
// read, for a try of role new; nil for any other try and when the account
// holds none.
func restoredOf(
	ctx context.Context,
	try *transfer.Try,
	read func(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error),
) (*transfer.RestoredShare, error) {
	if try == nil || try.Role != transfer.RoleNew {
		return nil, nil //nolint:nilnil // a try of another role reads no restored share.
	}

	share, found, err := read(ctx, try.AccountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account's restored share")
	}

	if !found {
		return nil, nil //nolint:nilnil // no restored share is held.
	}

	return share, nil
}

// judgeDraft judges draft on rows and on the memory of the try's vault that
// memoryOf reads, in the order AcceptDraft states: the repeats, the try, the
// node's standing in it, the predecessor and the count of acceptances. The first look goes on with
// verifyDraft, which the unit does not run again, and both end with
// sharedAsDrafted.
func (t *Transfers) judgeDraft(
	ctx context.Context,
	draft *artifacts.AccountCertificate,
	rows draftRows,
	self domainsigner.Identity,
	memoryOf func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error),
) (draftJudged, error) {
	repeated, err := t.repeatedDraft(ctx, draft, rows, self)
	if err != nil || repeated != nil {
		return draftJudgedOr(repeated), err
	}

	if rows.try == nil || !continuesTry(draft, *rows.try) {
		return decidedDraft(refusedWith(transfer.ReasonNotMatched)), nil
	}

	try := *rows.try

	memory, err := memoryOf(ctx, try.VaultID)
	if err != nil {
		return draftJudged{}, werr.Wrapf(err, "reading the try's vault")
	}

	if _, reason := tryStanding(memory, try, self.SignerID, t.now()); reason != "" {
		return decidedDraft(refusedWith(reason)), nil
	}

	judged, err := t.judgePredecessor(ctx, try, rows.held)
	if err != nil || judged.decided != nil {
		return judged, err
	}

	judged.memory = memory

	return t.withinCount(ctx, judged)
}

// withinCount refuses a draft the node would sign while the account's
// count of acceptances is at account.MaxAcceptancesPerCount:
// acceptance_limit. A repeat was answered before, so it never reaches the
// count.
func (t *Transfers) withinCount(ctx context.Context, judged draftJudged) (draftJudged, error) {
	accepted, err := t.acceptances.Counted(ctx, judged.try.AccountID, t.now())
	if err != nil {
		return draftJudged{}, werr.Wrapf(err, "reading the account's count of acceptances")
	}

	if accepted >= account.MaxAcceptancesPerCount {
		return decidedDraft(refusedWith(transfer.ReasonAcceptanceLimit)), nil
	}

	return judged, nil
}

// judgePredecessor is the judgement of a draft of try that reached its
// predecessor (predecessorOf): unanswered while the node does not hold it,
// refused when it moved, and otherwise what the acceptance is signed on.
func (t *Transfers) judgePredecessor(
	ctx context.Context, try transfer.Try, held *account.Account,
) (draftJudged, error) {
	predecessor, reason, err := t.predecessorOf(ctx, try, held)

	switch {
	case err != nil:
		return draftJudged{}, err
	case reason == transfer.ReasonPredecessorNotYet:
		return decidedDraft(silentWith(reason)), nil
	case reason != "":
		return decidedDraft(refusedWith(reason)), nil
	default:
		var judged draftJudged

		judged.try, judged.predecessor = try, predecessor

		return judged, nil
	}
}

// sharedAsDrafted refuses, for a try of role new, a restored share that is
// not the one the draft names for the try's seat (shareAsDrafted):
// share_mismatch. The draft passed verifyDraft, so its attestation of that
// seat is the node's own.
func sharedAsDrafted(judged draftJudged, rows draftRows, draft *artifacts.AccountCertificate) draftJudged {
	if judged.try.Role == transfer.RoleNew && !shareAsDrafted(rows.restored, judged.try, draft) {
		return decidedDraft(refusedWith(transfer.ReasonShareMismatch))
	}

	return judged
}

func draftJudgedOr(decided *transfer.Outcome) draftJudged {
	if decided == nil {
		var none draftJudged

		return none
	}

	return decidedDraft(*decided)
}

// continuesTry reports whether draft is a draft of try: its key epoch, its
// manifest, its target version and its base certificate.
func continuesTry(draft *artifacts.AccountCertificate, try transfer.Try) bool {
	return draft.KeyEpoch == try.KeyEpoch && draft.AccountManifestHash == try.ManifestHash &&
		draft.VaultHash == try.TargetHash && draft.PreviousCertificateHash == try.BaseCertificateHash
}

// verifyDraft runs the steps the first look alone runs, after every other
// passed: the try's key attestation, the node's own public shares of the
// other seats, and the draft's verification against them, the predecessor
// and the node's chain of the try's vault.
func (t *Transfers) verifyDraft(
	ctx context.Context, draft *artifacts.AccountCertificate, judged draftJudged,
) (draftJudged, error) {
	try := judged.try
	if try.KeyAttestation == nil {
		return decidedDraft(refusedWith(transfer.ReasonNoKeyAttestation)), nil
	}

	shares, err := t.copies.SeatShares(ctx, try.AccountID)
	if err != nil {
		return draftJudged{}, werr.Wrapf(err, "reading the own public shares of the other seats")
	}

	err = artifact.VerifySuccessorDraft(judged.predecessor, draft, artifact.SuccessorLocal{
		AccountID: try.AccountID, AccountManifestHash: try.ManifestHash, KeyEpoch: try.KeyEpoch,
		TargetHash: try.TargetHash, Seat: try.OwnSeat,
		KeyAttestation: artifact.Signed{
			Canonical: try.KeyAttestation.Canonical, IdentitySignature: try.KeyAttestation.IdentitySignature,
		},
		Chain: chainHashes(judged.memory), Shares: shares,
	}, t.chains)

	switch {
	case errors.Is(err, artifact.ErrCertificateInvalid), errors.Is(err, artifact.ErrManifestMismatch):
		return decidedDraft(refusedWith(transfer.ReasonCertificateInvalid)), nil
	case err != nil:
		return draftJudged{}, werr.Wrapf(err, "verifying the successor's draft")
	default:
		return judged, nil
	}
}

// repeatedDraft answers a draft at a key epoch the node holds a fact of: a
// certificate row of the account, then a history row, then the acceptance
// row, judged by account.JudgeAcceptance. Nil when the node may sign.
func (t *Transfers) repeatedDraft(
	ctx context.Context, draft *artifacts.AccountCertificate, rows draftRows, self domainsigner.Identity,
) (*transfer.Outcome, error) {
	answered, err := t.certificateAcceptance(ctx, draft, rows.held)
	if err != nil || answered != nil {
		return answered, err
	}

	answered, err = t.historyAcceptance(ctx, draft, self)
	if err != nil || answered != nil {
		return answered, err
	}

	verdict := account.JudgeAcceptance(rows.acceptance, draft.KeyEpoch, draft.Hash())

	if verdict == account.AcceptanceVerdictResend {
		return acceptedFrom(rows.acceptance.Bytes), nil
	}

	if verdict == account.AcceptanceVerdictRefuse {
		return conflicted(), nil
	}

	return nil, nil //nolint:nilnil // no fact of the node's decides the draft: it may sign.
}

// certificateAcceptance answers a draft at a key epoch of which the node
// holds a certificate row of the account held, nil when it holds no account
// row: the row's acceptance for the same certificate, certificate_conflict
// for another. Nil when there is no such row.
func (t *Transfers) certificateAcceptance(
	ctx context.Context, draft *artifacts.AccountCertificate, held *account.Account,
) (*transfer.Outcome, error) {
	if held == nil {
		return nil, nil //nolint:nilnil // no account row holds a certificate row.
	}

	stored, found, err := t.certificates.GetByAccountIDAndKeyEpoch(ctx, held.AccountID, int64(draft.KeyEpoch))

	switch {
	case err != nil:
		return nil, werr.Wrapf(err, "reading the account's certificate at the draft's key epoch")
	case !found:
		return nil, nil //nolint:nilnil // no certificate row at the draft's key epoch.
	case stored.CertificateHash == draft.Hash():
		return acceptedFrom(stored.AcceptanceBytes), nil
	default:
		return conflicted(), nil
	}
}

// acceptedFrom is the answer with the stored acceptance.
func acceptedFrom(stored []byte) *transfer.Outcome {
	outcome := acceptedWith(stored)

	return &outcome
}

// conflicted is certificate_conflict.
func conflicted() *transfer.Outcome {
	outcome := refusedWith(transfer.ReasonCertificateConflict)

	return &outcome
}

func acceptedWith(acceptance []byte) transfer.Outcome {
	return transfer.Outcome{
		Part: nil, Backup: nil, Attestation: nil, KeyAttestation: nil, Refusal: nil, Mark: nil,
		Acceptance: bytes.Clone(acceptance), Silent: "",
	}
}

// historyAcceptance answers a draft at a key epoch the node holds a history
// row of: the node's own acceptance in the row's file when the row is of the
// draft's certificate, and certificate_conflict for another certificate, or
// for the same one when the file carries no acceptance of the node's, which
// then holds the state's final certificate and signed none of it. Nil when
// the node holds no history row at the epoch.
func (t *Transfers) historyAcceptance(
	ctx context.Context, draft *artifacts.AccountCertificate, self domainsigner.Identity,
) (*transfer.Outcome, error) {
	accountID := ids.AccountID(draft.AccountID)

	states, err := t.histories.States(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account history")
	}

	index := slices.IndexFunc(states, func(state transfer.HistoryState) bool {
		return state.KeyEpoch == draft.KeyEpoch
	})
	if index < 0 {
		return nil, nil //nolint:nilnil // no history row at the draft's key epoch.
	}

	if states[index].CertificateHash != draft.Hash() {
		return conflicted(), nil
	}

	certificate, err := t.historyCertificate(ctx, accountID, account.CertifiedState{
		CertificateHash: states[index].CertificateHash, KeyEpoch: states[index].KeyEpoch, ChainIndex: 0,
	})
	if err != nil {
		return nil, err
	}

	own := slices.IndexFunc(certificate.Acceptances, func(acceptance *artifacts.CertificateAcceptance) bool {
		return acceptance != nil && acceptance.SignerID == self.SignerID.UUID()
	})
	if own < 0 {
		return conflicted(), nil
	}

	acceptance := certificate.Acceptances[own]

	return acceptedFrom(artifact.Signed{
		Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
	}.Encode()), nil
}

// predecessorOf is the certificate the try starts from, read from the
// node's history by the try's base hash; predecessor_not_yet when the node
// does not hold it yet. For an account the node holds active, the base must
// be its active certificate, else base_moved.
func (t *Transfers) predecessorOf(
	ctx context.Context, try transfer.Try, held *account.Account,
) (*artifacts.AccountCertificate, transfer.Reason, error) {
	history, found, err := t.histories.ByHash(ctx, try.AccountID, try.BaseCertificateHash)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the try's base from the account history")
	}

	if !found {
		return nil, transfer.ReasonPredecessorNotYet, nil
	}

	predecessor, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || predecessor.Hash() != try.BaseCertificateHash {
		return nil, "", werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	if held != nil && held.State == account.StateActive && !heldOnBase(held, try) {
		return nil, transfer.ReasonBaseMoved, nil
	}

	return predecessor, "", nil
}

// shareAsDrafted reports whether a new holder's restored share is the one
// the draft names for the try's seat: the try's own share or one an
// acceptance attests, on the try's seat, with the draft's own public share
// of that seat.
func shareAsDrafted(share *transfer.RestoredShare, try transfer.Try, draft *artifacts.AccountCertificate) bool {
	if share == nil || !share.Serves(try) {
		return false
	}

	index := slices.IndexFunc(draft.KeyAttestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation != nil && attestation.Seat == try.OwnSeat
	})

	return index >= 0 && bytes.Equal(draft.KeyAttestations[index].OwnPublicShare, share.OwnPublicShare)
}

// signAcceptance signs the node's acceptance of draft outside any unit. The
// caller stores and answers it encoded, as the node stores every
// acceptance.
func (t *Transfers) signAcceptance(
	ctx context.Context, draft *artifacts.AccountCertificate, self domainsigner.Identity,
) (artifact.Signed, error) {
	acceptance := artifacts.CertificateAcceptance{
		Version:             artifacts.CertificateAcceptanceVersion,
		SignerID:            self.SignerID.UUID(),
		AccountID:           draft.AccountID,
		AccountManifestHash: draft.AccountManifestHash,
		KeyEpoch:            draft.KeyEpoch,
		CertificateHash:     draft.Hash(),
		CreatedAtUnixMs:     t.now().UnixMilli(),
		IdentitySignature:   nil,
	}

	canonicalBytes := acceptance.Canonical()

	signature, err := t.signer.SignCertificateAcceptance(
		ctx, domainsigner.CertificateAcceptanceCanonical(canonicalBytes))
	if err != nil {
		return artifact.Signed{}, werr.Wrapf(err, "signing the certificate acceptance")
	}

	if len(signature) == 0 {
		return artifact.Signed{}, werr.Wrapf(errorz.BackendFailure,
			"the identity custodian returned no signature for the certificate acceptance")
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}, nil
}

// storeAcceptance is the unit that stores the acceptance signed for draft
// of try.
func (t *Transfers) storeAcceptance(
	ctx context.Context,
	try transfer.Try,
	draft *artifacts.AccountCertificate,
	self domainsigner.Identity,
	signed artifact.Signed,
) (transfer.Outcome, error) {
	var outcome transfer.Outcome

	err := inVaultUnit(ctx, t.manager, t.vaults, t.versions, try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			outcome, unitErr = t.acceptanceLocked(ctx, try, draft, self, signed, memory)

			return unitErr
		})
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "storing the certificate acceptance")
	}

	return outcome, nil
}

// acceptanceLocked is the body of the acceptance's unit, after the vault
// row lock: the try row, a new holder's restored share and the acceptance
// row are locked in that order, the draft is judged again on what the unit
// reads, and the count is taken and the acceptance, the share's detachment
// and the event are stored. A judgement that decides the frame writes
// nothing.
func (t *Transfers) acceptanceLocked(
	ctx context.Context,
	signedFor transfer.Try,
	draft *artifacts.AccountCertificate,
	self domainsigner.Identity,
	signed artifact.Signed,
	memory vault.Memory,
) (transfer.Outcome, error) {
	rows, err := t.lockDraftRows(ctx, signedFor.AccountID)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if rows.try != nil && !sameTry(*rows.try, signedFor) {
		rows.try = nil
	}

	judged, err := t.judgeDraft(ctx, draft, rows, self, func(context.Context, ids.VaultID) (vault.Memory, error) {
		return memory, nil
	})
	if err != nil || judged.decided != nil {
		return outcomeOf(judged), err
	}

	judged = sharedAsDrafted(judged, rows, draft)
	if judged.decided != nil {
		return *judged.decided, nil
	}

	return t.putAcceptance(ctx, judged.try, rows, draft, signed)
}

func outcomeOf(judged draftJudged) transfer.Outcome {
	if judged.decided == nil {
		var none transfer.Outcome

		return none
	}

	return *judged.decided
}

// lockDraftRows reads the rows a draft is judged on in the acceptance's
// unit, in the node's lock order: the account's try row, a new holder's
// restored share and the acceptance row locked, the account row read.
func (t *Transfers) lockDraftRows(ctx context.Context, accountID ids.AccountID) (draftRows, error) {
	try, found, err := t.tries.LockAccountTry(ctx, accountID)
	if err != nil {
		return draftRows{}, werr.Wrapf(err, "locking the account's try")
	}

	if !found {
		try = nil
	}

	restored, err := restoredOf(ctx, try, t.restores.LockRestored)
	if err != nil {
		return draftRows{}, err
	}

	acceptance, found, err := t.acceptances.GetLock(ctx, accountID)
	if err != nil {
		return draftRows{}, werr.Wrapf(err, "locking the account's acceptance")
	}

	if !found {
		acceptance = nil
	}

	held, err := t.heldAccount(ctx, accountID)
	if err != nil {
		return draftRows{}, err
	}

	return draftRows{held: held, acceptance: acceptance, try: try, restored: restored}, nil
}

// putAcceptance takes the account's count of acceptances, stores the
// acceptance signed of draft as the account's mark, detaches a new holder's
// share from try first when it is still attached, and records the
// acceptance on the audit chain once per fact:
// under the account in the vault when the node holds an account row, under
// the vault otherwise. The answer is what is stored.
func (t *Transfers) putAcceptance(
	ctx context.Context, try transfer.Try, rows draftRows, draft *artifacts.AccountCertificate, signed artifact.Signed,
) (transfer.Outcome, error) {
	now := t.now()

	// The count is taken first, so that a count at its cap writes nothing.
	taken, err := t.acceptances.TakeCount(ctx, try.AccountID, account.MaxAcceptancesPerCount,
		account.AcceptanceCountEnd(now), now)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "taking the account's count of acceptances")
	}

	if !taken {
		return refusedWith(transfer.ReasonAcceptanceLimit), nil
	}

	err = t.detachRestored(ctx, try, rows.restored)
	if err != nil {
		return transfer.Outcome{}, err
	}

	stored := signed.Encode()
	hash := draft.Hash()

	raised, err := t.acceptances.Raise(ctx, account.Acceptance{
		AccountID: try.AccountID, VaultID: try.VaultID, KeyEpoch: draft.KeyEpoch, CertificateHash: hash,
		Bytes: stored, Hash: artifact.Hash(stored), AcceptedAt: now,
	})
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "raising the account's acceptance")
	}

	if !raised {
		return transfer.Outcome{}, werr.Wrapf(errorz.StorageFailure,
			"an acceptance the unit judged above the mark raised no row")
	}

	subject := audit.VaultSubject(try.VaultID)
	if rows.held != nil {
		subject = audit.AccountInVault(try.VaultID, try.AccountID)
	}

	_, err = t.auditor.AppendIfAbsent(ctx, subject, audit.EventTypeTransferCertificateAccepted,
		AcceptedKey(try.AccountID, draft.KeyEpoch, hash), now)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "recording the certificate acceptance")
	}

	return acceptedWith(stored), nil
}

// detachRestored detaches a new holder's restored share from try when it is
// still attached to it; a share detached already, and no share, are left as
// they are.
func (t *Transfers) detachRestored(ctx context.Context, try transfer.Try, restored *transfer.RestoredShare) error {
	if restored == nil || restored.Attested() {
		return nil
	}

	detached, err := t.restores.Detach(ctx, try.AccountID, try.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "detaching the restored share from its try")
	}

	if !detached {
		return werr.Wrapf(errorz.StorageFailure,
			"a restored share the unit locked attached to the try was not detached")
	}

	return nil
}
