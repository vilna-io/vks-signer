package transferservice

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Switches makes a final certificate that continues an account's state the
// account's state on the node, whether or not the node holds an account row
// of it: the one place a complete certificate above key epoch 0 is taken,
// for the control lane and for a backup round alike.
//
// Kind: worker-facing surface.
type Switches struct {
	manager      Manager
	vaults       VaultLocker
	versions     Versions
	accounts     AccountSwitcher
	epochs       EpochWriter
	materials    MaterialWriter
	certificates CertificateWriter
	acceptances  Acceptances
	histories    HistoryStore
	recorder     HistoryRecorder
	tries        TryStore
	restores     RestoreStore
	shares       OwnShares
	transactions TransactionCloser
	settings     Settings
	library      Library
	custody      Custody
	auditor      Auditor
	signer       Signer
	chains       chain.Set
	now          func() time.Time
}

// SwitchesParams is NewSwitches' argument.
type SwitchesParams struct {
	Manager  Manager
	Vaults   VaultLocker
	Versions Versions
	// Accounts, Epochs, Materials and Certificates are the rows of the
	// account's state the switch retires and writes.
	Accounts     AccountSwitcher
	Epochs       EpochWriter
	Materials    MaterialWriter
	Certificates CertificateWriter
	// Acceptances are the node's acceptances of accounts, whose mark the
	// switch judges and raises when it lost the final's key epoch.
	Acceptances Acceptances
	Histories   HistoryStore
	// Recorder keeps a certificate the switch does not take as history.
	Recorder HistoryRecorder
	Tries    TryStore
	// Restores hold a new holder's attested share, which the switch carries
	// into the state and then deletes.
	Restores RestoreStore
	// OwnShares is the cache of the node's own public share of a share.
	OwnShares OwnShares
	// Transactions close the node's own transactions of the previous state.
	Transactions TransactionCloser
	// Settings are locked, for the order of an account insert only, when
	// the node holds no account row: the switch counts no account against
	// the limit.
	Settings Settings
	// Library reads the own public share of the share the switch opens, and
	// Custody opens it and seals it again under the final's key epoch.
	Library Library
	Custody Custody
	Auditor Auditor
	Signer  Signer
	// Chains is the set of chain families this process serves, which a final
	// certificate is verified under.
	Chains chain.Set
	Now    func() time.Time
}

// NewSwitches composes Switches. Every dependency is required.
func NewSwitches(p SwitchesParams) (*Switches, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, needsManager},
		{p.Vaults == nil, needsVaultLocker},
		{p.Versions == nil, needsVaultMemory},
		{p.Accounts == nil, "the account switcher"},
		{p.Epochs == nil, "the epoch writer"},
		{p.Materials == nil, "the share writer"},
		{p.Certificates == nil, "the certificate writer"},
		{p.Acceptances == nil, "the acceptances"},
		{p.Histories == nil, needsHistoryStore},
		{p.Recorder == nil, "the history recorder"},
		{p.Tries == nil, needsTryStore},
		{p.Restores == nil, needsRestoreStore},
		{p.OwnShares == nil, "the own public share cache"},
		{p.Transactions == nil, "the transaction closer"},
		{p.Settings == nil, "the settings"},
		{p.Library == nil, "the MPC library"},
		{p.Custody == nil, "the restore custodian"},
		{p.Auditor == nil, "the audit chain"},
		{p.Signer == nil, needsIdentitySigner},
		{len(p.Chains) == 0, needsChains},
		{p.Now == nil, needsClock},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Switches{
		manager: p.Manager, vaults: p.Vaults, versions: p.Versions, accounts: p.Accounts, epochs: p.Epochs,
		materials: p.Materials, certificates: p.Certificates, acceptances: p.Acceptances, histories: p.Histories,
		recorder: p.Recorder, tries: p.Tries, restores: p.Restores, shares: p.OwnShares,
		transactions: p.Transactions, settings: p.Settings, library: p.Library, custody: p.Custody,
		auditor: p.Auditor, signer: p.Signer, chains: p.Chains, now: p.Now,
	}, nil
}

// Take judges frame, a complete certificate of accountID, by its own first
// look, and switches the account to it, keeps it as history or answers it
// (transfer.Switched).
//
// The first look is one consistent read with nothing locked. A certificate
// at key epoch 0 is answered only from the account's certificate row of key
// epoch 0 (stored, or certificate_conflict for another), else from a
// history row of it (history, nothing stored), and is otherwise
// certificate_invalid. Above key epoch 0, in order: a certificate row of
// the key epoch answers (stored, or certificate_conflict), and a history
// row or an acceptance of the key epoch that names another certificate, or
// an account row or acceptance of another vault, address format or suite,
// is certificate_conflict. The certificate is then kept as history when
// the node is not a member of its vault, the vault is marked restored from
// a backup, its version is off the node's chain or does not seat the node,
// an active account row stands on a state the certificate does not
// supersede (account.Supersedes), or the node holds no share to carry: the
// active share of an active row, or a restored share an acceptance attests
// on its seat. A share of another key is certificate_invalid. Without the
// certificate it continues in the history it is not_yet. It must pass
// artifact.VerifySuccessorFinal, which yields the node's own acceptance in
// it, else certificate_invalid; and the share's own public share must be
// the one the certificate names for the node's seat, else share_mismatch.
//
// The share is then opened under the binding it is sealed with and sealed
// again under the certificate's key epoch outside any unit; the opened
// share is zeroed however that ends. The unit that stores locks the vault
// row of the certificate's vault, the settings row when the first look saw
// no account row, the account row FOR NO KEY UPDATE, the account's try row,
// its restored share and its acceptance row, in that order, and judges
// again on what it reads: a certificate row answers as in the first look;
// an account row, a source share or a vault memory that moved is not_yet;
// a history row or an acceptance at the key epoch of another certificate,
// or an acceptance of another vault, is certificate_conflict. An acceptance
// above the key epoch is a later draft the node signed after this one,
// which completes late: the certificate is taken and the acceptance stays.
// One below it, or none, is raised to the node's own acceptance in the
// certificate. A judgement that decides the frame writes nothing.
//
// The unit then retires the previous state before it activates the new one:
// a provisioning row's open epochs fail and its pending shares are
// abandoned; an active row's epoch and share are retired. A new holder's
// account row is inserted active; the epoch, the share sealed again and the
// certificate row of the key epoch are inserted; an existing row is
// rewritten in place. The certificate joins the history, the node's
// undecided and approved transactions of other key epochs and its signing
// ones whose attempt ended without success fail with
// transaction.ReasonKeyEpochChanged (a signing one whose attempt is live is
// left to it, and the unit that ends the attempt closes it), the account's
// try is deleted unless the certificate is its base, a new holder's attested
// share is deleted, and account_switched is recorded once per account, key
// epoch and certificate. The answer is the node's own acceptance. Nothing is
// counted against the account limit or the count of acceptances, and nothing
// is signed.
//
// A certificate the switch does not take is kept by HistoryRecorder in a
// unit of its own and answered with nothing, whatever the history makes of
// it. An error is the node's own failure, after which the same frame is
// judged again from the start.
func (s *Switches) Take(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Switched, error) {
	certificate, taken, err := finalCertificate(accountID, frame)
	if err != nil || !taken {
		return switchRefused(transfer.ReasonCertificateInvalid), err
	}

	self, err := s.signer.Metadata(ctx)
	if err != nil {
		return transfer.Switched{}, werr.Wrapf(err, "reading the node's identity")
	}

	var look switchLook

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		look, judgeErr = s.judge(ctx, accountID, certificate, self)

		return judgeErr
	})
	if err != nil {
		return transfer.Switched{}, werr.Wrapf(err, "judging the final certificate")
	}

	switch {
	case look.decided != nil:
		return *look.decided, nil
	case look.history:
		return s.keepAsHistory(ctx, accountID, frame)
	}

	resealed, decided, err := s.reseal(ctx, look)
	if err != nil || decided != nil {
		return switchedOr(decided), err
	}

	return s.store(ctx, look, resealed, self)
}

// finalCertificate is the frame's certificate; false when it does not
// assemble, names another account or has a key epoch no column stores.
func finalCertificate(
	accountID ids.AccountID, frame pairing.CertificateFrame,
) (*artifacts.AccountCertificate, bool, error) {
	certificate, assembled, err := assemble(frame)
	if err != nil || !assembled {
		return nil, false, err
	}

	taken := ids.AccountID(certificate.AccountID) == accountID && account.StorableEpoch(certificate.KeyEpoch)

	return certificate, taken, nil
}

// switchLook is the first look's judgement of a final certificate: the
// answer when it decides the frame, history when the certificate is kept as
// history, and otherwise what the switch stands on.
type switchLook struct {
	decided     *transfer.Switched
	history     bool
	certificate *artifacts.AccountCertificate
	// own is the node's own acceptance in the certificate.
	own *artifacts.CertificateAcceptance
	// held is the node's account row, nil when it holds none.
	held   *account.Account
	source switchSource
	// seatShare is the own public share the certificate names for the
	// node's seat; readShare is set when the source's own share is read
	// from the opened share, because no cached value names it.
	seatShare []byte
	readShare bool
}

// decidedSwitch is a first look that decides the frame with switched.
func decidedSwitch(switched transfer.Switched) switchLook {
	var look switchLook

	look.decided = &switched

	return look
}

// historySwitch is a first look that keeps the certificate as history.
func historySwitch() switchLook {
	var look switchLook

	look.history = true

	return look
}

// switchSource is the share the node carries into the certificate's state:
// the active share of its active row, or a restored share an acceptance
// attests. Exactly one is set.
type switchSource struct {
	material *account.Material
	restored *transfer.RestoredShare
}

// keyEpoch is the key epoch the source is sealed under. A restored share's
// is the key epoch of the try it was restored in, which can be below the
// key epoch of the try its acceptance was signed in.
func (s switchSource) keyEpoch() uint64 {
	if s.restored != nil {
		return s.restored.KeyEpoch
	}

	return uint64(s.material.KeyEpoch)
}

func (s switchSource) suite() protocol.Suite {
	if s.restored != nil {
		return protocol.Suite(s.restored.Suite)
	}

	return s.material.Suite
}

func (s switchSource) backendVersion() string {
	if s.restored != nil {
		return s.restored.BackendVersion
	}

	return s.material.BackendVersion
}

// sealedHash is the hash of the sealed bytes, as the source's row stores it.
func (s switchSource) sealedHash() string {
	if s.restored != nil {
		return artifact.Hash(s.restored.Sealed.Encode())
	}

	return s.material.SealedHash
}

// sealed is the source's sealed share.
func (s switchSource) sealed() (secret.Sealed, error) {
	if s.restored != nil {
		return s.restored.Sealed, nil
	}

	sealed, err := secret.DecodeSealed(s.material.SealedBytes)
	if err != nil {
		return secret.Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the sealed share")
	}

	return sealed, nil
}

// bindingAt is the binding of the source's share at keyEpoch.
func (s switchSource) bindingAt(accountID ids.AccountID, keyEpoch uint64) domainsigner.MaterialBinding {
	return domainsigner.MaterialBinding{
		AccountID: accountID, KeyEpoch: keyEpoch, Suite: s.suite(), BackendVersion: s.backendVersion(),
	}
}

func switchRefused(reason transfer.Reason) transfer.Switched {
	return transfer.Switched{
		Outcome: transfer.SwitchOutcomeRefused, Acceptance: nil,
		Refusal: &transfer.Refusal{Expired: false, Reason: reason},
	}
}

func switchSilent(outcome transfer.SwitchOutcome) transfer.Switched {
	return transfer.Switched{Outcome: outcome, Acceptance: nil, Refusal: nil}
}

func switchAnswered(outcome transfer.SwitchOutcome, acceptance []byte) transfer.Switched {
	return transfer.Switched{Outcome: outcome, Acceptance: bytes.Clone(acceptance), Refusal: nil}
}

func switchedOr(decided *transfer.Switched) transfer.Switched {
	if decided == nil {
		var none transfer.Switched

		return none
	}

	return *decided
}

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

// keepAsHistory keeps a certificate the switch does not take as the
// account's history, in a unit of its own, and answers nothing whatever the
// history makes of it.
func (s *Switches) keepAsHistory(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Switched, error) {
	_, err := s.recorder.Record(ctx, accountID, frame)
	if err != nil {
		return transfer.Switched{}, werr.Wrapf(err, "keeping the final certificate as history")
	}

	return switchSilent(transfer.SwitchOutcomeHistory), nil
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

// vaultOf is the vault of the certificate's version.
func vaultOf(certificate *artifacts.AccountCertificate) ids.VaultID {
	return ids.VaultID(certificate.VaultManifest.VaultID)
}

// lockedRows are the rows the switch's unit locks, each nil when the node
// holds none.
type lockedRows struct {
	held     *account.Account
	try      *transfer.Try
	restored *transfer.RestoredShare
	mark     *account.Acceptance
	// material is the source share as the unit reads it, for an active row.
	material *account.Material
}

// store is the unit that switches the account: it takes the vault row of
// the certificate's vault, judges again under its locks and writes the
// state.
func (s *Switches) store(
	ctx context.Context, look switchLook, resealed secret.Sealed, self domainsigner.Identity,
) (transfer.Switched, error) {
	var answer transfer.Switched

	err := inVaultUnit(ctx, s.manager, s.vaults, s.versions, vaultOf(look.certificate),
		func(ctx context.Context, memory vault.Memory) error {
			rows, err := s.lockRows(ctx, look)
			if err != nil {
				return err
			}

			decided, err := s.judgeLocked(ctx, look, &rows, memory, self)
			if err != nil || decided != nil {
				answer = switchedOr(decided)

				return err
			}

			answer, err = s.write(ctx, look, rows, resealed)

			return err
		})
	if err != nil {
		return transfer.Switched{}, werr.Wrapf(err, "switching the account")
	}

	return answer, nil
}

// lockRows takes the unit's locks after the vault row, in the node's order:
// the settings row when the first look saw no account row, since the unit
// may insert one; the account row FOR NO KEY UPDATE, which leaves free the
// key share an audit insert under the account takes; the try row; the
// restored share's row; the acceptance row.
func (s *Switches) lockRows(ctx context.Context, look switchLook) (lockedRows, error) {
	accountID := ids.AccountID(look.certificate.AccountID)

	if look.held == nil {
		_, _, err := s.settings.GetLockBySingleton(ctx)
		if err != nil {
			return lockedRows{}, werr.Wrapf(err, "locking the settings")
		}
	}

	var rows lockedRows

	held, found, err := s.accounts.GetNoKeyLock(ctx, accountID)
	if err != nil {
		return lockedRows{}, werr.Wrapf(err, "locking the account row")
	}

	if found {
		rows.held = held
	}

	err = s.lockLeaves(ctx, accountID, &rows)

	return rows, err
}

// lockLeaves locks, after the account row, the account's try row, its
// restored share's row and its acceptance row, in that order, into rows.
func (s *Switches) lockLeaves(ctx context.Context, accountID ids.AccountID, rows *lockedRows) error {
	try, found, err := s.tries.LockAccountTry(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account's try")
	}

	if found {
		rows.try = try
	}

	restored, found, err := s.restores.LockRestored(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account's restored share")
	}

	if found {
		rows.restored = restored
	}

	mark, found, err := s.acceptances.GetLock(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account's acceptance")
	}

	if found {
		rows.mark = mark
	}

	return nil
}

// judgeLocked judges the certificate again on the rows the unit reads under
// its locks, in order: the certificate row of its key epoch, the account
// row as the first look read it, the history row of its key epoch, the
// node's standing in the vault, the source share as the reseal was made
// from it, and the acceptance row. Nil when the unit switches.
func (s *Switches) judgeLocked(
	ctx context.Context, look switchLook, rows *lockedRows, memory vault.Memory, self domainsigner.Identity,
) (*transfer.Switched, error) {
	certificate := look.certificate
	accountID := ids.AccountID(certificate.AccountID)

	if rows.held != nil {
		stored, err := s.storedAnswer(ctx, accountID, certificate)
		if err != nil || stored != nil {
			return stored, err
		}
	}

	if !sameAccountRow(look.held, rows.held) {
		notYet := switchSilent(transfer.SwitchOutcomeNotYet)

		return &notYet, nil
	}

	conflicting, err := s.historyConflicts(ctx, certificate)
	if err != nil || conflicting {
		refused := switchRefused(transfer.ReasonCertificateConflict)

		return &refused, err
	}

	return s.judgeLockedSource(ctx, look, rows, memory, self)
}

// judgeLockedSource goes on with the unit's judgement: the node's standing
// in the vault and the source share, which are not_yet when they moved,
// then the acceptance row.
func (s *Switches) judgeLockedSource(
	ctx context.Context, look switchLook, rows *lockedRows, memory vault.Memory, self domainsigner.Identity,
) (*transfer.Switched, error) {
	notYet := switchSilent(transfer.SwitchOutcomeNotYet)

	if _, standing := switchStanding(memory, look.certificate, self.SignerID); !standing {
		return &notYet, nil
	}

	same, err := s.sameSource(ctx, look.source, rows)
	if err != nil || !same {
		return &notYet, err
	}

	if markConflicts(rows.mark, look.certificate) {
		refused := switchRefused(transfer.ReasonCertificateConflict)

		return &refused, nil
	}

	return nil, nil //nolint:nilnil // the unit judged again that the account switches.
}

// sameAccountRow reports whether the account row the unit locked is the one
// the first look read: both absent, or the same state, key epoch and active
// certificate.
func sameAccountRow(looked, locked *account.Account) bool {
	if looked == nil || locked == nil {
		return looked == nil && locked == nil
	}

	return looked.State == locked.State && looked.KeyEpoch == locked.KeyEpoch &&
		looked.ActiveCertificateHash == locked.ActiveCertificateHash
}

// sameSource reports whether the source share is still the row the reseal
// was made from: the same state, key epoch and sealed hash. An active share
// is read again under the account row lock, which every writer of it holds;
// a restored share under its own row lock. The share read is kept in rows
// for the retirement.
func (s *Switches) sameSource(ctx context.Context, source switchSource, rows *lockedRows) (bool, error) {
	if restored := rows.restored; source.restored != nil {
		return restored != nil && restored.KeyEpoch == source.restored.KeyEpoch &&
			restored.Seat == source.restored.Seat && restored.Attested() &&
			artifact.Hash(restored.Sealed.Encode()) == source.sealedHash(), nil
	}

	material, found, err := s.materials.GetByAccountIDAndKeyEpoch(ctx, source.material.AccountID,
		source.material.KeyEpoch)
	if err != nil {
		return false, werr.Wrapf(err, "reading the account's share again")
	}

	if !found || material.State != source.material.State || material.SealedHash != source.material.SealedHash {
		return false, nil
	}

	rows.material = material

	return true, nil
}

// write stores the switch, once the unit judged it: the previous state
// retired, the new one written, the mark raised when lost, the history, the
// closure of the node's transactions of other key epochs, the try deleted
// unless the certificate is its base, a new holder's attested share
// deleted, and the event. The answer is the node's own acceptance.
func (s *Switches) write(
	ctx context.Context, look switchLook, rows lockedRows, resealed secret.Sealed,
) (transfer.Switched, error) {
	now := s.now()

	err := s.retire(ctx, rows, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	acceptance, err := s.writeState(ctx, look, rows.held, resealed, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	err = s.raise(ctx, look.certificate, rows.mark, acceptance, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	err = s.afterSwitch(ctx, look, rows, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	return switchAnswered(transfer.SwitchOutcomeSwitched, acceptance), nil
}

// retire ends the previous state before the new one is written, so that
// the account holds one active epoch and one active share at any time: a
// provisioning row's open epochs fail with the closure's code and its
// pending shares are abandoned, as the account's closure writes them; an
// active row's epoch and share are retired. Both are updates that change no
// key, and no row is locked FOR UPDATE.
func (s *Switches) retire(ctx context.Context, rows lockedRows, now time.Time) error {
	held := rows.held

	switch {
	case held == nil || held.State == account.StateFailed:
		return nil
	case held.State == account.StateProvisioning:
		_, err := s.epochs.Close(ctx, held.AccountID, transaction.ReasonKeyEpochChanged, now)
		if err != nil {
			return werr.Wrapf(err, "closing the epochs of the abandoned key generation")
		}

		_, err = s.materials.Abandon(ctx, held.AccountID, now)
		if err != nil {
			return werr.Wrapf(err, "abandoning the shares of the abandoned key generation")
		}

		return nil
	default:
		return s.retireActive(ctx, held, rows.material, now)
	}
}

// retireActive retires the active row's epoch and share at its key epoch.
func (s *Switches) retireActive(
	ctx context.Context, held *account.Account, material *account.Material, now time.Time,
) error {
	epoch, found, err := s.epochs.GetByAccountIDAndKeyEpoch(ctx, held.AccountID, held.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "reading the account's epoch")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "an active account holds no epoch at its key epoch")
	}

	err = epoch.Retire(now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's epoch")
	}

	affected, err := s.epochs.UpdateState(ctx, epoch)
	if err != nil || affected != 1 {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's epoch")
	}

	retired := material.Clone()

	err = retired.Retire(now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's share")
	}

	affected, err = s.materials.UpdateState(ctx, retired)
	if err != nil || affected != 1 {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's share")
	}

	return nil
}

// writeState writes the certificate's state: a new holder's account row
// inserted active, the epoch, the share sealed again and the certificate
// row of the certificate's key epoch, then a row that existed rewritten in
// place. It is the node's own acceptance, encoded as the node stores one.
func (s *Switches) writeState(
	ctx context.Context, look switchLook, held *account.Account, resealed secret.Sealed, now time.Time,
) ([]byte, error) {
	certificate := look.certificate
	accountID := ids.AccountID(certificate.AccountID)
	projection := account.Projection{
		VaultID: vaultOf(certificate), Manifest: certificate.AccountManifest, PublicKey: certificate.PublicKey,
		Address: certificate.Address, CertificateHash: certificate.Hash(),
	}

	if held == nil {
		err := s.insertAccount(ctx, projection, now)
		if err != nil {
			return nil, err
		}
	}

	err := s.insertEpoch(ctx, accountID, int64(certificate.KeyEpoch), now)
	if err != nil {
		return nil, err
	}

	err = s.insertMaterial(ctx, look, resealed, now)
	if err != nil {
		return nil, err
	}

	acceptance := artifact.Signed{Canonical: look.own.Canonical(), IdentitySignature: look.own.IdentitySignature}.
		Encode()

	inserted, err := s.certificates.Insert(ctx, &account.Certificate{
		AccountID: accountID, KeyEpoch: int64(certificate.KeyEpoch), CertificateBytes: certificate.Canonical(),
		CertificateHash: certificate.Hash(), AcceptanceBytes: acceptance, AcceptanceHash: artifact.Hash(acceptance),
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the account's certificate")
	}

	if !inserted {
		return nil, werr.Wrapf(errorz.StorageFailure, "a certificate row the unit judged absent was not inserted")
	}

	if held != nil {
		err = s.rewrite(ctx, held, projection, now)
		if err != nil {
			return nil, err
		}
	}

	return acceptance, nil
}

// insertAccount inserts a seat's new holder's account row active on the
// projection. The unit holds the vault row and the settings row and found
// no account row under them, so the insert stores one.
func (s *Switches) insertAccount(ctx context.Context, projection account.Projection, now time.Time) error {
	row, err := account.NewAccount(projection.VaultID, projection.Manifest, now)
	if err != nil {
		return werr.Wrapf(err, "building the account row")
	}

	err = row.Switch(projection, now)
	if err != nil {
		return werr.Wrapf(err, "building the account row")
	}

	inserted, err := s.accounts.InsertActive(ctx, row)
	if err != nil {
		return werr.Wrapf(err, "inserting the account row")
	}

	if !inserted {
		return werr.Wrapf(errorz.StorageFailure, "an account row the unit's lock showed absent exists")
	}

	return nil
}

// insertEpoch inserts the active epoch of keyEpoch.
func (s *Switches) insertEpoch(ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time) error {
	epoch, err := account.NewEpoch(accountID, keyEpoch, now)
	if err != nil {
		return werr.Wrapf(err, "building the account's epoch")
	}

	_, err = epoch.Advance(account.EpochStateActive, now)
	if err != nil {
		return werr.Wrapf(err, "building the account's epoch")
	}

	inserted, err := s.epochs.Insert(ctx, epoch)
	if err != nil {
		return werr.Wrapf(err, "inserting the account's epoch")
	}

	if !inserted {
		// The insert stores nothing on any conflict: an epoch at the key
		// epoch, or another active epoch of the account, is stored.
		return werr.Wrapf(errorz.StorageFailure,
			"the account holds an epoch at the certificate's key epoch or another active one")
	}

	return nil
}

// insertMaterial inserts the share sealed again under the certificate's key
// epoch, active, with the certificate's key and the source's suite and
// backend version.
func (s *Switches) insertMaterial(ctx context.Context, look switchLook, resealed secret.Sealed, now time.Time) error {
	encoded := resealed.Encode()

	material, err := account.NewMaterial(account.MaterialParams{
		AccountID: ids.AccountID(look.certificate.AccountID), KeyEpoch: int64(look.certificate.KeyEpoch),
		PublicKey: look.certificate.PublicKey, Suite: look.source.suite(),
		BackendVersion: look.source.backendVersion(), SealedBytes: encoded, SealedHash: artifact.Hash(encoded),
	}, now)
	if err != nil {
		return werr.Wrapf(err, "building the account's share")
	}

	err = material.Activate(now)
	if err != nil {
		return werr.Wrapf(err, "building the account's share")
	}

	inserted, err := s.materials.Insert(ctx, material)
	if err != nil {
		return werr.Wrapf(err, "inserting the account's share")
	}

	if !inserted {
		// The insert stores nothing on any conflict: a share at the key
		// epoch, or another active share of the account, is stored.
		return werr.Wrapf(errorz.StorageFailure,
			"the account holds a share at the certificate's key epoch or another active one")
	}

	return nil
}

// rewrite rewrites an account row that existed onto the projection, from
// the state and key epoch the unit locked it in: a provisioning or failed
// row in place, an active one at a greater key epoch.
func (s *Switches) rewrite(
	ctx context.Context, held *account.Account, projection account.Projection, now time.Time,
) error {
	moved := held.Clone()

	err := moved.Switch(projection, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "moving the account row")
	}

	affected, err := s.accounts.Switch(ctx, moved, held.KeyEpoch, held.State)
	if err != nil {
		return werr.Wrapf(err, "moving the account row")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the account row the unit locked was not moved")
	}

	return nil
}

// raise raises the account's acceptance row to the node's own acceptance in
// the certificate when the locked row is below the certificate's key epoch
// or absent; a row at or above it stays.
func (s *Switches) raise(
	ctx context.Context, certificate *artifacts.AccountCertificate, mark *account.Acceptance, acceptance []byte,
	now time.Time,
) error {
	if mark != nil && mark.KeyEpoch >= certificate.KeyEpoch {
		return nil
	}

	raised, err := s.acceptances.Raise(ctx, account.Acceptance{
		AccountID: ids.AccountID(certificate.AccountID), VaultID: vaultOf(certificate), KeyEpoch: certificate.KeyEpoch,
		CertificateHash: certificate.Hash(), Bytes: acceptance, Hash: artifact.Hash(acceptance), AcceptedAt: now,
	})
	if err != nil {
		return werr.Wrapf(err, "raising the account's acceptance")
	}

	if !raised {
		return werr.Wrapf(errorz.StorageFailure, "an acceptance row the unit locked below the key epoch was not raised")
	}

	return nil
}

// afterSwitch writes what follows the state in the switch's unit: the
// certificate in the history, the closure of the node's own transactions
// of other key epochs, the try deleted unless the certificate is its base,
// a new holder's attested share deleted, and the event.
func (s *Switches) afterSwitch(ctx context.Context, look switchLook, rows lockedRows, now time.Time) error {
	certificate := look.certificate
	accountID := ids.AccountID(certificate.AccountID)
	hash := certificate.Hash()

	_, err := s.histories.Put(ctx, transfer.History{
		AccountID: accountID, KeyEpoch: certificate.KeyEpoch, VaultID: vaultOf(certificate),
		VaultHash: certificate.VaultHash, CertificateHash: hash, File: certificate.EncodeFile(), StoredAt: now,
	})
	if err != nil {
		return werr.Wrapf(err, "keeping the certificate in the history")
	}

	err = s.closeTransactions(ctx, accountID, int64(certificate.KeyEpoch), now)
	if err != nil {
		return err
	}

	err = s.deleteSources(ctx, look, rows)
	if err != nil {
		return err
	}

	_, err = s.auditor.AppendIfAbsent(ctx, audit.AccountInVault(vaultOf(certificate), accountID),
		audit.EventTypeAccountSwitched, SwitchedKey(accountID, certificate.KeyEpoch, hash), now)
	if err != nil {
		return werr.Wrapf(err, "recording the switch")
	}

	return nil
}

// deleteSources deletes what the account's state no longer needs: its try,
// unless the certificate is the try's base, with the rows that hang off it,
// and a new holder's attested share, which the switch sealed again as the
// account's share. Nothing else of the previous state is deleted.
func (s *Switches) deleteSources(ctx context.Context, look switchLook, rows lockedRows) error {
	accountID := ids.AccountID(look.certificate.AccountID)

	if rows.try != nil && rows.try.BaseCertificateHash != look.certificate.Hash() {
		err := s.tries.DeleteTry(ctx, accountID, rows.try.KeyEpoch)
		if err != nil {
			return werr.Wrapf(err, "deleting the account's try")
		}
	}

	if look.source.restored == nil {
		return nil
	}

	consumed, err := s.restores.Consume(ctx, accountID, look.source.sealedHash())
	if err != nil {
		return werr.Wrapf(err, "deleting the share sealed again")
	}

	if !consumed {
		return werr.Wrapf(errorz.StorageFailure, "the share the unit locked was not deleted")
	}

	return nil
}

// closeTransactions closes the node's own transactions of the account
// bound to another key epoch than keyEpoch that can no longer sign: the
// undecided and approved ones, since a signing attempt of another key epoch
// fails before any share is opened, and the signing ones whose attempt
// ended without success, which no result reaches. A signing one whose
// attempt is live is left to it.
func (s *Switches) closeTransactions(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time,
) error {
	_, err := s.transactions.FailOfOtherEpochs(ctx, accountID, keyEpoch, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account's transactions of other key epochs")
	}

	_, err = s.transactions.FailSigningOfOtherEpochs(ctx, accountID, keyEpoch, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account's signing transactions of other key epochs")
	}

	return nil
}
