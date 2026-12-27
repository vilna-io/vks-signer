package transferservice

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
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

// vaultOf is the vault of the certificate's version.
func vaultOf(certificate *artifacts.AccountCertificate) ids.VaultID {
	return ids.VaultID(certificate.VaultManifest.VaultID)
}
