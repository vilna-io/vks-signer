package transferservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Histories keeps the final certificates of accounts, held or not, that the
// node verified on its chain. A later transfer to this node of an account it
// holds no row of starts from the row account.CurrentOf takes.
//
// Kind: worker-facing surface.
type Histories struct {
	manager   Manager
	vaults    VaultLocker
	versions  Versions
	histories HistoryStore
	signer    Signer
	chains    chain.Set
	now       func() time.Time
}

// HistoriesParams is NewHistories' argument.
type HistoriesParams struct {
	Manager   Manager
	Vaults    VaultLocker
	Versions  Versions
	Histories HistoryStore
	Signer    Signer
	// Chains is the set of chain families this process serves: a
	// certificate is verified under it.
	Chains chain.Set
	Now    func() time.Time
}

// NewHistories composes Histories. Every dependency is required.
func NewHistories(p HistoriesParams) (*Histories, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, needsManager},
		{p.Vaults == nil, needsVaultLocker},
		{p.Versions == nil, needsVaultMemory},
		{p.Histories == nil, needsHistoryStore},
		{p.Signer == nil, needsIdentitySigner},
		{len(p.Chains) == 0, needsChains},
		{p.Now == nil, needsClock},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Histories{
		manager: p.Manager, vaults: p.Vaults, versions: p.Versions, histories: p.Histories,
		signer: p.Signer, chains: p.Chains, now: p.Now,
	}, nil
}

// Record keeps frame's certificate as the history of accountID, whether or
// not the node holds an account row of accountID, and answers what that came
// to (transfer.Recorded):
//
//   - repeated when the account has a history row of this very certificate,
//     at any key epoch, answered without verifying it again: the hub sends a
//     certificate again on every pass while a transfer is open;
//   - not_yet when the node cannot judge the certificate yet: its vault has
//     no current final version for the node, or the certificate's version is
//     off the node's chain and may still become final for it
//     (vault.Memory.TargetState);
//   - refused when the certificate does not assemble, does not verify as a
//     final certificate of accountID against the node's own chain of its
//     vault, does not continue the certificate it names when the account's
//     history holds that one (artifacts.VerifySuccessor), names a version
//     the node can no longer take, or the node holds no row of the vault, is
//     not a member of it, holds no seat in its current final version or the
//     vault is marked restored from a backup;
//   - stored otherwise: the account has a history row for the key epoch,
//     which is the row stored first when it had one already.
//
// A certificate that continues another is verified on its own, and against
// the certificate it names only when the account's history holds that one: a
// node that joined the vault after the version it continues holds no file
// to check it against, and every holder of a version on the node's chain
// accepted it, each after checking it against its own predecessor.
//
// The certificate is verified in one consistent read; the unit that stores
// it locks the vault row and judges the vault again under the lock. No
// account row is read: a history row stands beside an account row, and an
// account row takes precedence over the history wherever a base is chosen.
func (h *Histories) Record(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Recorded, error) {
	self, err := h.signer.Metadata(ctx)
	if err != nil {
		return "", werr.Wrapf(err, "reading the node's identity")
	}

	var look judged

	err = h.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		look, judgeErr = h.judge(ctx, accountID, frame, self.SignerID)

		return judgeErr
	})
	if err != nil {
		return "", werr.Wrapf(err, "judging the certificate")
	}

	if look.history == nil {
		return look.answer, nil
	}

	recorded := transfer.RecordedStored

	err = inVaultUnit(ctx, h.manager, h.vaults, h.versions, look.history.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var storeErr error
			recorded, storeErr = h.store(ctx, memory, *look.history, self.SignerID)

			return storeErr
		})
	if err != nil {
		return "", werr.Wrapf(err, "storing the account history")
	}

	return recorded, nil
}

// judged is the first judgement of a certificate: the answer when it
// decides the frame, or the history row the unit stores.
type judged struct {
	answer  transfer.Recorded
	history *transfer.History
}

// decided is a judgement that decides the frame with answer.
func decided(answer transfer.Recorded) judged { return judged{answer: answer, history: nil} }

// judge is the first judgement of a certificate, in the open consistent
// read: the cheap checks on the frame and the node's own rows come first,
// and the certificate is verified only for a frame that passed them.
func (h *Histories) judge(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame, self ids.SignerID,
) (judged, error) {
	certificate, assembled, err := assemble(frame)
	if err != nil {
		return judged{}, err
	}

	if !assembled || ids.AccountID(certificate.AccountID) != accountID {
		return decided(transfer.RecordedRefused), nil
	}

	repeated, err := h.repeats(ctx, accountID, certificate)
	if err != nil {
		return judged{}, err
	}

	if repeated {
		return decided(transfer.RecordedRepeated), nil
	}

	return h.verified(ctx, accountID, certificate, self)
}

// verified anchors the certificate on the node's memory of its vault and
// verifies it as a final certificate of accountID against the node's own
// chain of that vault, and is the history row to store when both pass.
func (h *Histories) verified(
	ctx context.Context, accountID ids.AccountID, certificate *artifacts.AccountCertificate, self ids.SignerID,
) (judged, error) {
	vaultID := ids.VaultID(certificate.VaultManifest.VaultID)

	memory, err := h.versions.LoadMemory(ctx, vaultID)
	if err != nil {
		return judged{}, werr.Wrapf(err, "reading the vault")
	}

	answer, anchored := anchor(memory, certificate.VaultHash, self)
	if !anchored {
		return decided(answer), nil
	}

	final, err := h.verifyFinal(certificate, accountID, memory)
	if err != nil {
		return judged{}, err
	}

	if !final {
		return decided(transfer.RecordedRefused), nil
	}

	continues, err := h.continuesHeld(ctx, accountID, certificate)
	if err != nil {
		return judged{}, err
	}

	if !continues {
		return decided(transfer.RecordedRefused), nil
	}

	return judged{answer: "", history: &transfer.History{
		AccountID: accountID, KeyEpoch: certificate.KeyEpoch, VaultID: vaultID, VaultHash: certificate.VaultHash,
		CertificateHash: certificate.Hash(), File: certificate.EncodeFile(), StoredAt: h.now(),
	}}, nil
}

// verifyFinal verifies certificate as a final certificate of accountID
// against the node's own chain of its vault, memory, under the chain
// families this process serves; false when it does not verify.
func (h *Histories) verifyFinal(
	certificate *artifacts.AccountCertificate, accountID ids.AccountID, memory vault.Memory,
) (bool, error) {
	err := artifact.VerifyFinalCertificate(certificate,
		artifact.FinalBinding{AccountID: accountID, Chain: chainHashes(memory)}, h.chains)
	if errors.Is(err, artifact.ErrCertificateInvalid) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(err, "verifying the certificate")
	}

	return true, nil
}

// continuesHeld reports whether certificate continues the certificate it
// names, when the account's history holds that one: vks-core's
// VerifySuccessor must pass in full. A certificate that names none, or one
// the history does not hold, is not judged here. A stored row that is not
// the certificate it is found by is the node's own storage failure.
func (h *Histories) continuesHeld(
	ctx context.Context, accountID ids.AccountID, certificate *artifacts.AccountCertificate,
) (bool, error) {
	if certificate.PreviousCertificateHash == "" {
		return true, nil
	}

	history, found, err := h.histories.ByHash(ctx, accountID, certificate.PreviousCertificateHash)
	if err != nil {
		return false, werr.Wrapf(err, "reading the certificate's predecessor from the account history")
	}

	if !found {
		return true, nil
	}

	predecessor, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || predecessor.Hash() != certificate.PreviousCertificateHash {
		return false, werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	return artifacts.VerifySuccessor(predecessor, certificate, h.chains).OK(), nil
}

// repeats reports whether the account has a stored history row of this very
// certificate, found by its hash at any key epoch. The hash leaves the
// acceptances out, so the same certificate with another set of acceptances
// is a repeat too, and the file stored first stays.
func (h *Histories) repeats(
	ctx context.Context, accountID ids.AccountID, certificate *artifacts.AccountCertificate,
) (bool, error) {
	_, found, err := h.histories.ByHash(ctx, accountID, certificate.Hash())
	if err != nil {
		return false, werr.Wrapf(err, "reading the account history")
	}

	return found, nil
}

// store judges the vault again under its lock and stores the history row
// when it still allows it.
func (h *Histories) store(
	ctx context.Context, memory vault.Memory, history transfer.History, self ids.SignerID,
) (transfer.Recorded, error) {
	answer, anchored := anchor(memory, history.VaultHash, self)
	if !anchored {
		return answer, nil
	}

	_, err := h.histories.Put(ctx, history)
	if err != nil {
		return "", werr.Wrapf(err, "storing the history row")
	}

	return transfer.RecordedStored, nil
}

// assemble is the frame's certificate with its acceptances attached; false
// when it does not assemble.
func assemble(frame pairing.CertificateFrame) (*artifacts.AccountCertificate, bool, error) {
	acceptances := make([]artifact.Signed, 0, len(frame.Acceptances))
	for _, signed := range frame.Acceptances {
		acceptances = append(acceptances, artifact.Signed{
			Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature,
		})
	}

	certificate, err := artifact.AssembleCertificate(frame.Canonical, acceptances)
	if errors.Is(err, artifact.ErrCertificateInvalid) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, werr.Wrapf(err, "assembling the certificate")
	}

	return certificate, true, nil
}

// anchor judges, on the node's memory of the certificate's vault, whether a
// certificate made under the version with vaultHash may be kept, and the
// answer when it may not. A vault the node holds no row of, gave its seat up
// in or marked restored from a backup is refused. A vault with no current
// final version for the node, and a version off the node's chain that may
// still become final for it, are not_yet. Any other version off the chain is
// refused, and so is a current final version that does not seat the node.
func anchor(memory vault.Memory, vaultHash string, self ids.SignerID) (transfer.Recorded, bool) {
	row := memory.Vault
	if row == nil || row.Membership != vault.MembershipMember || restoredMarked(memory) {
		return transfer.RecordedRefused, false
	}

	current, final := memory.CurrentFinal()
	if !final {
		return transfer.RecordedNotYet, false
	}

	if _, onChain := memory.ChainIndex(vaultHash); !onChain {
		if memory.TargetState(vaultHash) == vault.TargetStateNotYet {
			return transfer.RecordedNotYet, false
		}

		return transfer.RecordedRefused, false
	}

	if _, seated := current.Manifest.SeatOf(self.UUID()); !seated {
		return transfer.RecordedRefused, false
	}

	return "", true
}

// chainHashes is the node's chain of final versions of the vault by hash,
// its first version at index 0.
func chainHashes(memory vault.Memory) []string {
	hashes := make([]string, 0, len(memory.Chain))
	for _, link := range memory.Chain {
		hashes = append(hashes, link.VaultHash)
	}

	return hashes
}

// inVaultUnit runs fn as one unit of transfer work on a vault: it opens a
// unit of its own (refused inside an open one, before anything runs), takes
// the vault's row lock first, reads the node's memory of the vault under the
// lock and hands it to fn -- a memory with no row when the node holds none.
// An error from fn rolls the unit back.
func inVaultUnit(
	ctx context.Context,
	manager Manager,
	vaults VaultLocker,
	versions Versions,
	vaultID ids.VaultID,
	fn func(ctx context.Context, memory vault.Memory) error,
) error {
	err := manager.DoOutermost(ctx, func(ctx context.Context) error {
		_, _, err := vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "locking the vault")
		}

		memory, err := versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault under its lock")
		}

		return fn(ctx, memory)
	})
	if err != nil {
		return werr.Wrap(err)
	}

	return nil
}

// RecordHeld keeps frame's certificate as the history of accountID when the
// node holds the account active at key epoch 0 and the certificate is the
// account's own stored one, whether or not a try of the account is stored:
// a holder that keeps its seat holds the complete certificate a later try
// starts from nowhere else, a successor's draft is judged against it, and
// the hub sends it before the try's manifest.
//
// The certificate door hands over every complete certificate of an account
// the node holds at key epoch 0, as often as the hub sends it. One that is
// not the account's own costs one read of the account row and is neither
// verified nor stored. The account's own goes through Histories.Record:
// verified as any history, stored at most once, a repeat answered without
// verifying it again, so the account takes one history row. The answer
// Record comes to is not the door's: a certificate it refuses or cannot
// judge yet is left as it is, and the hub sends it again. An error is the
// node's own failure.
func (t *Transfers) RecordHeld(ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame) error {
	held, err := t.heldAccount(ctx, accountID)
	if err != nil {
		return err
	}

	if held == nil || held.State != account.StateActive || held.KeyEpoch != 0 {
		return nil
	}

	activeHash, active := held.ActiveCertificateHash.Get()

	certificate, err := artifacts.DecodeAccountCertificate(frame.Canonical)
	if err != nil || !active || certificate.Hash() != account.PrefixedHash(activeHash) {
		// The certificate door decoded these very bytes before it accepted
		// and answered them, so they do not fail to decode here; bytes that
		// did would be no certificate of the account, and nothing is
		// recorded.
		return nil //nolint:nilerr // the door decoded the frame already; undecodable bytes are no certificate.
	}

	_, err = t.recorder.Record(ctx, accountID, frame)
	if err != nil {
		return werr.Wrapf(err, "keeping the held account's certificate as history")
	}

	return nil
}
