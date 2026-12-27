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
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// judge is the first look, in the open consistent read.
func (s *Switches) judge(
	ctx context.Context, accountID ids.AccountID, certificate *artifacts.AccountCertificate,
	self domainsigner.Identity,
) (switchLook, error) {
	if certificate.KeyEpoch == 0 {
		return s.judgeFirst(ctx, accountID, certificate)
	}

	held, err := s.heldAccount(ctx, accountID)
	if err != nil {
		return switchLook{}, err
	}

	mark, found, err := s.acceptances.Get(ctx, accountID)
	if err != nil {
		return switchLook{}, werr.Wrapf(err, "reading the account's acceptance")
	}

	if !found {
		mark = nil
	}

	decided, err := s.conflicts(ctx, certificate, held, mark)
	if err != nil || decided != nil {
		return switchLookOr(decided), err
	}

	memory, err := s.versions.LoadMemory(ctx, vaultOf(certificate))
	if err != nil {
		return switchLook{}, werr.Wrapf(err, "reading the certificate's vault")
	}

	seat, standing := switchStanding(memory, certificate, self.SignerID)
	if !standing || !supersedes(memory, held, certificate) {
		return historySwitch(), nil
	}

	return s.judgeSource(ctx, certificate, held, seat, memory, self)
}

// judgeSource goes on with the first look once the node stands in the
// certificate's version and the certificate would supersede its state:
// the source, the predecessor, the verification and the source's own share.
func (s *Switches) judgeSource(
	ctx context.Context, certificate *artifacts.AccountCertificate, held *account.Account, seat string,
	memory vault.Memory, self domainsigner.Identity,
) (switchLook, error) {
	source, decided, err := s.sourceOf(ctx, certificate, held, seat)
	if err != nil || decided != nil {
		return switchLookOr(decided), err
	}

	if source.material == nil && source.restored == nil {
		return historySwitch(), nil
	}

	own, decided, err := s.verified(ctx, certificate, memory, self)
	if err != nil || decided != nil {
		return switchLookOr(decided), err
	}

	seatShare := seatShareOf(certificate, seat)
	if len(seatShare) == 0 {
		return decidedSwitch(switchRefused(transfer.ReasonCertificateInvalid)), nil
	}

	look := switchLook{
		decided: nil, history: false, certificate: certificate, own: own, held: held, source: source,
		seatShare: seatShare, readShare: false,
	}

	return s.judgeShare(ctx, look)
}

func switchLookOr(decided *transfer.Switched) switchLook {
	if decided == nil {
		var none switchLook

		return none
	}

	return decidedSwitch(*decided)
}

// judgeFirst answers a complete certificate at key epoch 0: from the
// account's certificate row of key epoch 0, else from a history row of the
// certificate, which needs nothing stored; any other is certificate_invalid.
func (s *Switches) judgeFirst(
	ctx context.Context, accountID ids.AccountID, certificate *artifacts.AccountCertificate,
) (switchLook, error) {
	stored, err := s.storedAnswer(ctx, accountID, certificate)
	if err != nil || stored != nil {
		return switchLookOr(stored), err
	}

	_, found, err := s.histories.ByHash(ctx, accountID, certificate.Hash())
	if err != nil {
		return switchLook{}, werr.Wrapf(err, "reading the account history")
	}

	if found {
		return decidedSwitch(switchSilent(transfer.SwitchOutcomeHistory)), nil
	}

	return decidedSwitch(switchRefused(transfer.ReasonCertificateInvalid)), nil
}

// storedAnswer answers a certificate of a key epoch at which the account
// has a certificate row: that row's acceptance for the same certificate,
// certificate_conflict for another; nil when there is none.
func (s *Switches) storedAnswer(
	ctx context.Context, accountID ids.AccountID, certificate *artifacts.AccountCertificate,
) (*transfer.Switched, error) {
	stored, found, err := s.certificates.GetByAccountIDAndKeyEpoch(ctx, accountID, int64(certificate.KeyEpoch))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account's certificate at the certificate's key epoch")
	}

	if !found {
		return nil, nil //nolint:nilnil // no certificate row at the key epoch decides nothing.
	}

	answer := switchRefused(transfer.ReasonCertificateConflict)
	if stored.CertificateHash == certificate.Hash() {
		answer = switchAnswered(transfer.SwitchOutcomeStored, stored.AcceptanceBytes)
	}

	return &answer, nil
}

// conflicts is the first look's judgement of the certificate against the
// node's rows of the account, in order: the certificate row of its key
// epoch, the history row of its key epoch, the acceptance at its key epoch,
// and the vault, address format and suite of the account row and the
// acceptance. Nil when none decides the frame.
func (s *Switches) conflicts(
	ctx context.Context, certificate *artifacts.AccountCertificate, held *account.Account, mark *account.Acceptance,
) (*transfer.Switched, error) {
	accountID := ids.AccountID(certificate.AccountID)

	if held != nil {
		stored, err := s.storedAnswer(ctx, accountID, certificate)
		if err != nil || stored != nil {
			return stored, err
		}
	}

	conflicting, err := s.historyConflicts(ctx, certificate)
	if err != nil {
		return nil, err
	}

	if conflicting || markConflicts(mark, certificate) || rowConflicts(held, certificate) {
		answer := switchRefused(transfer.ReasonCertificateConflict)

		return &answer, nil
	}

	return nil, nil //nolint:nilnil // no row of the node's decides the frame.
}

// historyConflicts reports whether the account's history holds another
// certificate at the certificate's key epoch.
func (s *Switches) historyConflicts(ctx context.Context, certificate *artifacts.AccountCertificate) (bool, error) {
	states, err := s.histories.States(ctx, ids.AccountID(certificate.AccountID))
	if err != nil {
		return false, werr.Wrapf(err, "reading the account history")
	}

	hash := certificate.Hash()

	return slices.ContainsFunc(states, func(state transfer.HistoryState) bool {
		return state.KeyEpoch == certificate.KeyEpoch && state.CertificateHash != hash
	}), nil
}

// markConflicts reports whether the node's acceptance of the account is of
// another vault, or at the certificate's key epoch of another certificate:
// the node signs at most one acceptance per account and key epoch, so its
// own valid acceptance of this certificate beside a row of another one is a
// defect it does not resolve.
func markConflicts(mark *account.Acceptance, certificate *artifacts.AccountCertificate) bool {
	if mark == nil {
		return false
	}

	return mark.VaultID != vaultOf(certificate) ||
		(mark.KeyEpoch == certificate.KeyEpoch && mark.CertificateHash != certificate.Hash())
}

// rowConflicts reports whether the account row is of another vault, address
// format or suite than the certificate's: columns the switch cannot move,
// and every unit of the account locks one vault row.
func rowConflicts(held *account.Account, certificate *artifacts.AccountCertificate) bool {
	return held != nil && (held.AddressFormat != certificate.AccountManifest.AddressFormat ||
		held.Suite != certificate.AccountManifest.Protocol.Suite || held.VaultID != vaultOf(certificate))
}

// switchStanding is the node's seat in the certificate's version when the
// node may take a state of it: it is a member of the vault, the vault is
// not marked restored from a backup, and the version is on its chain and
// seats it.
func switchStanding(
	memory vault.Memory, certificate *artifacts.AccountCertificate, self ids.SignerID,
) (string, bool) {
	row := memory.Vault
	if row == nil || row.Membership != vault.MembershipMember || restoredMarked(memory) {
		return "", false
	}

	if _, onChain := memory.ChainIndex(certificate.VaultHash); !onChain {
		return "", false
	}

	return certificate.VaultManifest.SeatOf(self.UUID())
}

// supersedes reports whether the certificate would replace the account's
// state: for an active row, by account.Supersedes against its active
// certificate; a node with no row, or with a row that is not active, takes
// any version on its chain that seats it.
func supersedes(memory vault.Memory, held *account.Account, certificate *artifacts.AccountCertificate) bool {
	if held == nil || held.State != account.StateActive {
		return true
	}

	activeHash, active := held.ActiveCertificateHash.Get()
	currentIndex, currentOnChain := memory.ChainIndex(held.Manifest.VaultHash)
	nextIndex, _ := memory.ChainIndex(certificate.VaultHash)

	return active && currentOnChain && account.Supersedes(
		account.CertifiedState{
			CertificateHash: account.PrefixedHash(activeHash), KeyEpoch: uint64(held.KeyEpoch),
			ChainIndex: currentIndex,
		},
		account.CertifiedState{
			CertificateHash: certificate.Hash(), KeyEpoch: certificate.KeyEpoch, ChainIndex: nextIndex,
		})
}

// sourceOf is the share the node carries into the certificate's state: for
// an active row its active share at the row's key epoch, which must answer
// the certificate's key (certificate_invalid otherwise), and for any other
// the restored share an acceptance attests on the node's seat. No share is
// an empty source.
func (s *Switches) sourceOf(
	ctx context.Context, certificate *artifacts.AccountCertificate, held *account.Account, seat string,
) (switchSource, *transfer.Switched, error) {
	accountID := ids.AccountID(certificate.AccountID)

	var none switchSource

	if held != nil && held.State == account.StateActive {
		return s.activeSource(ctx, certificate, held)
	}

	share, found, err := s.restores.Restored(ctx, accountID)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading the account's restored share")
	}

	if !found || share.Seat != seat || !share.Attested() {
		return none, nil, nil
	}

	return switchSource{material: nil, restored: share}, nil, nil
}

// activeSource is an active row's active share at its key epoch; an empty
// source when it holds none, and certificate_invalid for a share of
// another key than the certificate's.
func (s *Switches) activeSource(
	ctx context.Context, certificate *artifacts.AccountCertificate, held *account.Account,
) (switchSource, *transfer.Switched, error) {
	var none switchSource

	material, found, err := s.materials.GetByAccountIDAndKeyEpoch(ctx, held.AccountID, held.KeyEpoch)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading the account's share")
	}

	if !found || material.State != account.MaterialStateActive {
		return none, nil, nil
	}

	if !bytes.Equal(material.PublicKey, certificate.PublicKey) {
		refused := switchRefused(transfer.ReasonCertificateInvalid)

		return none, &refused, nil
	}

	return switchSource{material: material, restored: nil}, nil, nil
}

// verified verifies the certificate against the certificate it continues,
// read from the account's history (not_yet while the history does not hold
// it), the node's chain of its vault and the node's own identity, and is
// the node's own acceptance in it; certificate_invalid when it does not
// verify.
func (s *Switches) verified(
	ctx context.Context, certificate *artifacts.AccountCertificate, memory vault.Memory,
	self domainsigner.Identity,
) (*artifacts.CertificateAcceptance, *transfer.Switched, error) {
	if certificate.PreviousCertificateHash == "" {
		refused := switchRefused(transfer.ReasonCertificateInvalid)

		return nil, &refused, nil
	}

	accountID := ids.AccountID(certificate.AccountID)

	history, found, err := s.histories.ByHash(ctx, accountID, certificate.PreviousCertificateHash)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the certificate's predecessor from the account history")
	}

	if !found {
		notYet := switchSilent(transfer.SwitchOutcomeNotYet)

		return nil, &notYet, nil
	}

	predecessor, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || predecessor.Hash() != certificate.PreviousCertificateHash {
		return nil, nil, werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	own, err := artifact.VerifySuccessorFinal(predecessor, certificate, artifact.SuccessorBinding{
		AccountID: accountID, Chain: chainHashes(memory), SelfID: self.SignerID, SelfKey: self.IdentityPublicKey,
	}, s.chains)

	switch {
	case errors.Is(err, artifact.ErrCertificateInvalid):
		refused := switchRefused(transfer.ReasonCertificateInvalid)

		return nil, &refused, nil
	case err != nil:
		return nil, nil, werr.Wrapf(err, "verifying the final certificate")
	default:
		return own, nil, nil
	}
}

// seatShareOf is the own public share certificate's key attestation of seat
// names; nil when it carries none.
func seatShareOf(certificate *artifacts.AccountCertificate, seat string) []byte {
	index := slices.IndexFunc(certificate.KeyAttestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation != nil && attestation.Seat == seat
	})
	if index < 0 {
		return nil
	}

	return certificate.KeyAttestations[index].OwnPublicShare
}

// judgeShare compares the source's own public share with the one the
// certificate names for the node's seat: a restored share's own, or the
// cached value of an active share. An active share with no cached value is
// compared once it is opened (readShare).
func (s *Switches) judgeShare(ctx context.Context, look switchLook) (switchLook, error) {
	own := look.source.restored
	if own != nil {
		if !bytes.Equal(own.OwnPublicShare, look.seatShare) {
			return decidedSwitch(switchRefused(transfer.ReasonShareMismatch)), nil
		}

		return look, nil
	}

	material := look.source.material

	cached, found, err := s.shares.Get(ctx, material.AccountID, material.KeyEpoch)
	if err != nil {
		return switchLook{}, werr.Wrapf(err, "reading the cached own public share")
	}

	if !found {
		look.readShare = true

		return look, nil
	}

	if !bytes.Equal(cached, look.seatShare) {
		return decidedSwitch(switchRefused(transfer.ReasonShareMismatch)), nil
	}

	return look, nil
}

// heldAccount is the node's account row of accountID, nil when it holds
// none.
func (s *Switches) heldAccount(ctx context.Context, accountID ids.AccountID) (*account.Account, error) {
	held, found, err := s.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account row")
	}

	if !found {
		return nil, nil //nolint:nilnil // no account row is held.
	}

	return held, nil
}
