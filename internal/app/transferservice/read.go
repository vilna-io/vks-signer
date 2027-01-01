package transferservice

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// read reads everything the judgement of the frame needs from the node's own
// records, inside the caller's unit, with the node's run under the frame's
// attempt id. Nothing of it comes from the frame but the frame itself: the
// vault, the certificates, the share, the account row, the counts and the
// limit are the node's, found under the account id and the key epochs the
// frame names, and the proofs stay unverified until a judgement asks. A
// manifest that did not decode names no vault to read: the frame's own
// rules refuse it.
func (t *Transfers) read(ctx context.Context, request admission) (transfer.ChangeInput, *account.Attempt, error) {
	input := transfer.ChangeInput{
		Frame: request.frame, RequestHash: request.requestHash, Now: request.now, Self: request.self.SignerID,
		Suites: t.suites(), RunOfAttempt: nil, Current: nil, Target: vault.StandingNotYet,
		BaseStanding: vault.StandingNotYet, Base: nil, BaseIsLatest: false, BaseVersion: nil,
		ActiveShare: false, Held: nil, GreatestAccepted: nil, Proofs: nil,
		Counts: account.Counts{Runs: 0, SelfTests: 0, Acceptances: 0}, Counted: 0, MaxAccounts: 0,
	}

	run, found, err := t.runs.GetByAttemptID(ctx, request.frame.AttemptID)
	if err != nil {
		return input, nil, werr.Wrapf(err, "reading the run under the frame's attempt id")
	}

	if found {
		input.RunOfAttempt = &transfer.RunRef{AccountID: run.AccountID, RequestHash: run.RequestHash, Kind: run.Kind}
	} else {
		run = nil
	}

	manifest := request.frame.Decoded
	if manifest == nil {
		return input, run, nil
	}

	memory, err := t.memoryOf(ctx, manifest.VaultHash)
	if err != nil {
		return input, nil, err
	}

	if current, onChain := memory.CurrentFinal(); onChain {
		input.Current = &current
	}

	input.Target = memory.Standing(manifest.VaultHash)

	err = t.readBase(ctx, &input, memory)
	if err != nil {
		return input, nil, err
	}

	err = t.readAccount(ctx, &input)
	if err != nil {
		return input, nil, err
	}

	return input, run, nil
}

// memoryOf is the node's memory of the vault the version with this hash
// belongs to, empty when it stores no such version.
func (t *Transfers) memoryOf(ctx context.Context, vaultHash string) (vault.Memory, error) {
	var none vault.Memory

	version, found, err := t.versions.VersionByHash(ctx, vaultHash)
	if err != nil {
		return none, werr.Wrapf(err, "reading the version the change names")
	}

	if !found {
		return none, nil
	}

	memory, err := t.versions.LoadMemory(ctx, version.VaultID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the node's memory of the vault the change names")
	}

	return memory, nil
}

// readBase reads the final certificate the node stores at the frame's base
// key epoch, whether it is the latest final of the account, how its version
// stands on the node's chain of the manifest's vault and the node's record
// of that version, and whether the node holds its active share at that key
// epoch. A base key epoch past what the node stores names no base.
func (t *Transfers) readBase(ctx context.Context, input *transfer.ChangeInput, memory vault.Memory) error {
	if !transfer.StorableEpoch(input.Frame.BaseKeyEpoch) {
		return nil
	}

	accountID, baseKeyEpoch := input.Frame.AccountID, int64(input.Frame.BaseKeyEpoch)

	row, found, err := t.certificates.Get(ctx, accountID, baseKeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "reading the certificate at the base key epoch")
	}

	if !found {
		return nil
	}

	input.Base, err = decodeFinal(row)
	if err != nil || input.Base == nil {
		return err
	}

	input.BaseStanding = memory.Standing(input.Base.VaultHash)
	input.BaseVersion = chainLink(memory, input.Base.VaultHash)

	return t.readBaseHeld(ctx, input, row)
}

// readBaseHeld reads whether the base is the latest final certificate the
// node holds of the account, and whether it holds its active share at the
// base key epoch.
func (t *Transfers) readBaseHeld(ctx context.Context, input *transfer.ChangeInput, row *account.CertificateRow) error {
	latest, found, err := t.certificates.LatestFinal(ctx, row.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's latest final certificate")
	}

	input.BaseIsLatest = found && latest.KeyEpoch == row.KeyEpoch && latest.CertificateHash == row.CertificateHash

	share, found, err := t.shares.Get(ctx, row.AccountID, row.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "reading the share at the base key epoch")
	}

	input.ActiveShare = found && share.State == account.MaterialStateActive

	return nil
}

// readAccount reads the node's row of the account, the greatest key epoch it
// accepted a certificate of, its counts at the judgement's instant, and the
// account limit with what it counts.
func (t *Transfers) readAccount(ctx context.Context, input *transfer.ChangeInput) error {
	accountID := input.Frame.AccountID

	held, found, err := t.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "reading the node's row of the account")
	}

	if found {
		input.Held = held
	}

	accepted, found, err := t.certificates.GreatestAccepted(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "reading the greatest key epoch the node accepted")
	}

	if found {
		input.GreatestAccepted = &accepted
	}

	input.Counts, err = t.counts.Get(ctx, accountID, input.Now)
	if err != nil {
		return werr.Wrapf(err, "reading the account's counts")
	}

	return t.readLimit(ctx, input)
}

// readLimit reads the account limit and how many accounts it counts. A node
// the manager never named holds no limit to admit a new holder under: its
// limit is none.
func (t *Transfers) readLimit(ctx context.Context, input *transfer.ChangeInput) error {
	counted, err := t.accounts.CountNonterminal(ctx)
	if err != nil {
		return werr.Wrapf(err, "counting the accounts under the account limit")
	}

	input.Counted = counted

	settings, found, err := t.settings.Get(ctx)
	if err != nil {
		return werr.Wrapf(err, "reading the account limit")
	}

	if found {
		input.MaxAccounts = int64(settings.MaxAccounts)
	}

	return nil
}
