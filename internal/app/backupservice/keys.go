package backupservice

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// firstIssue is the issue of the one recovery key this build issues for a
// vault. It holds no other issue, so the announcement names it alone.
const firstIssue uint64 = 1

// Keys issues the node's recovery key for each vault it holds a seat in and
// hands out the announcements of the keys it holds.
//
// A vault gets a key when the node's current final version of it seats the
// node, the node still holds its seat (membership member), the vault is not
// marked as restored from a backup, and the node holds no key for it. A vault
// the node is still joining, has left or gave its seat up in gets none, and
// nothing a hub says changes that. This build issues one key per vault and
// never a second.
//
// Kind: worker-facing surface.
type Keys struct {
	manager  Manager
	vaults   VaultLocker
	versions Versions
	keys     KeyStore
	library  Library
	custody  Custody
	signer   Signer
	auditor  Auditor
	now      func() time.Time

	// resume is the last vault the previous pass handled, so the next one
	// lists the vaults after it, and the zero id once a pass reached the end
	// of the list. It is for fairness only: a vault that keeps failing does
	// not keep the vaults after it from their turn. Nothing about a key's
	// correctness depends on it -- two passes at once may handle the same
	// vaults, and the judgement under the vault's lock decides between them
	// -- and a restarted process begins from the first vault.
	mu     sync.Mutex
	resume ids.VaultID
}

// KeysParams is NewKeys' argument.
type KeysParams struct {
	Manager  Manager
	Vaults   VaultLocker
	Versions Versions
	Keys     KeyStore
	Library  Library
	Custody  Custody
	Signer   Signer
	Auditor  Auditor
	Now      func() time.Time
}

// NewKeys composes Keys. Every dependency is required.
func NewKeys(p KeysParams) (*Keys, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, "the transaction manager"},
		{p.Vaults == nil, "the vault locker"},
		{p.Versions == nil, "the vault memory"},
		{p.Keys == nil, "the recovery key store"},
		{p.Library == nil, "the library"},
		{p.Custody == nil, "the custody"},
		{p.Signer == nil, "the identity signer"},
		{p.Auditor == nil, "the audit appender"},
		{p.Now == nil, "the clock"},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Keys{
		manager: p.Manager, vaults: p.Vaults, versions: p.Versions, keys: p.Keys, library: p.Library,
		custody: p.Custody, signer: p.Signer, auditor: p.Auditor, now: p.Now,
		mu: sync.Mutex{}, resume: ids.VaultID{},
	}, nil
}

// IssueDue handles at most limit vaults that have no recovery key, issuing
// each one's key when it is due, and returns the keys it committed. limit is
// 1 to backup.KeyPassBatch, so a pass makes at most limit library calls.
//
// It reads one page of the vaults without a key, ascending by vault id after
// the vault the previous pass stopped at, and handles each vault of it once:
// issued, judged not due, or failed alike. A page shorter than limit sends
// the next pass back to the first vault. A failing vault does not stop the
// pass: the pass returns what it committed and the failures joined, at most
// one per vault it handled. A cancelled context ends the pass.
func (k *Keys) IssueDue(ctx context.Context, limit int) ([]backup.OwnKey, error) {
	if limit < 1 || limit > backup.KeyPassBatch {
		return nil, werr.Wrapf(errorz.BackendFailure,
			"a pass issues 1 to %d recovery keys, not %d", backup.KeyPassBatch, limit)
	}

	self, err := selfID(ctx, k.signer)
	if err != nil {
		return nil, err
	}

	page, err := k.keys.VaultsWithoutKey(ctx, k.resumeAfter(), int32(limit))
	if err != nil {
		return nil, werr.Wrapf(err, "listing the vaults without a recovery key")
	}

	issued, failures, last := k.handle(ctx, self, page)

	next := last
	if len(page) < limit {
		next = ids.VaultID{}
	}

	k.resumeAt(next)

	if len(failures) > 0 {
		return issued, werr.Wrap(errors.Join(failures...))
	}

	return issued, nil
}

// Newest returns the newest recovery key of every vault for which the node
// would still issue one -- its current final version seats the node, it
// holds the seat and the vault is not marked restored -- read in one
// consistent view. A key of any other vault stays stored and is not handed
// out.
//
// A vault whose memory or key row was read and does not decode is skipped
// and reported: Newest returns the keys of the others and those failures
// joined, at most one per vault. Any other failure -- a cancelled context, a
// statement the database refused -- is not about one vault and ends the
// read: Newest returns no key and that error.
func (k *Keys) Newest(ctx context.Context) ([]backup.OwnKey, error) {
	self, err := selfID(ctx, k.signer)
	if err != nil {
		return nil, err
	}

	var (
		newest   []backup.OwnKey
		failures []error
	)

	err = k.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		vaults, listErr := k.keys.VaultsWithKey(ctx)
		if listErr != nil {
			return werr.Wrapf(listErr, "listing the vaults with a recovery key")
		}

		var readErr error

		newest, failures, readErr = k.newestIn(ctx, self, vaults)

		return readErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "reading the newest recovery keys")
	}

	if len(failures) > 0 {
		return newest, werr.Wrap(errors.Join(failures...))
	}

	return newest, nil
}

// newestIn reads, in the open consistent read, the newest key of each vault
// the node still holds a seat in, and the failure of each vault whose rows
// do not decode. Any other failure ends it and is returned as its error.
func (k *Keys) newestIn(
	ctx context.Context, self ids.SignerID, vaults []ids.VaultID,
) ([]backup.OwnKey, []error, error) {
	var (
		newest   []backup.OwnKey
		failures []error
	)

	for _, vaultID := range vaults {
		if ctx.Err() != nil {
			return nil, nil, werr.Wrap(ctx.Err())
		}

		key, handed, err := k.newestOf(ctx, self, vaultID)

		switch {
		case err != nil && undecodable(err) && ctx.Err() == nil:
			failures = append(failures, err)
		case err != nil:
			return nil, nil, err
		case handed:
			newest = append(newest, key)
		default:
		}
	}

	return newest, failures, nil
}

// undecodable reports whether err is about one vault's stored rows: a row
// that was read and does not decode.
func undecodable(err error) bool {
	return errors.Is(err, vault.ErrUndecodableMemory) || errors.Is(err, backup.ErrUndecodableKey)
}

// newestOf reads, in the open consistent read, the vault's newest key when
// the node still holds a seat in the vault.
func (k *Keys) newestOf(ctx context.Context, self ids.SignerID, vaultID ids.VaultID) (backup.OwnKey, bool, error) {
	var none backup.OwnKey

	memory, err := k.versions.LoadMemory(ctx, vaultID)
	if err != nil {
		return none, false, werr.Wrapf(err, "reading vault %s", vaultID)
	}

	if !seatedMember(memory, self) {
		return none, false, nil
	}

	key, found, err := k.keys.Newest(ctx, vaultID)
	if err != nil {
		return none, false, werr.Wrapf(err, "reading the recovery key of vault %s", vaultID)
	}

	return key, found, nil
}

// handle handles each vault of page once, in turn, and returns the keys it
// committed, the failures and the last vault it handled. A cancelled context
// ends it.
func (k *Keys) handle(
	ctx context.Context, self ids.SignerID, page []ids.VaultID,
) ([]backup.OwnKey, []error, ids.VaultID) {
	var (
		issued   []backup.OwnKey
		failures []error
		last     ids.VaultID
	)

	for _, vaultID := range page {
		if ctx.Err() != nil {
			failures = append(failures, werr.Wrap(ctx.Err()))

			break
		}

		last = vaultID

		key, stored, err := k.issue(ctx, self, vaultID)

		switch {
		case err != nil:
			failures = append(failures, werr.Wrapf(err, "issuing the recovery key of vault %s", vaultID))
		case stored:
			issued = append(issued, key)
		default:
		}
	}

	return issued, failures, last
}

// resumeAfter is the vault the next pass lists after.
func (k *Keys) resumeAfter() ids.VaultID {
	k.mu.Lock()
	defer k.mu.Unlock()

	return k.resume
}

// resumeAt records the vault the next pass lists after: the zero id sends it
// to the first vault.
func (k *Keys) resumeAt(next ids.VaultID) {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.resume = next
}

// issue issues the vault's recovery key and reports whether it stored one:
//
//  1. judge the vault in one consistent read that ends before anything else;
//  2. outside any unit, generate the key pair (the library gate), seal the
//     private key under (vault, issue 1) and zero it (the recovery custody
//     gate), then sign the announcement (the identity gate);
//  3. in one unit that locks the vault row first, judge again on the memory
//     read under the lock, store the key and append one recovery_key_issued
//     event over the announcement.
//
// A key made for a vault that no longer qualifies under the lock, or that
// another pass stored a key for first, is discarded and reported as not
// stored. Nothing that was made is kept unless the unit commits.
func (k *Keys) issue(ctx context.Context, self ids.SignerID, vaultID ids.VaultID) (backup.OwnKey, bool, error) {
	var none backup.OwnKey

	due, err := k.firstLook(ctx, self, vaultID)
	if err != nil || !due {
		return none, false, err
	}

	publicKey, sealed, err := k.generate(ctx, vaultID)
	if err != nil {
		return none, false, err
	}

	issuedAt := k.now().UTC().Truncate(time.Millisecond)

	signed, err := k.signer.SignRecoveryKey(ctx, vaultID, firstIssue, []uint64{firstIssue}, publicKey,
		issuedAt.UnixMilli())
	if err != nil {
		return none, false, werr.Wrapf(err, "signing the recovery key announcement")
	}

	key := backup.OwnKey{
		VaultID:      vaultID,
		Issue:        firstIssue,
		PublicKey:    publicKey,
		Sealed:       sealed,
		Announcement: backup.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature},
		CreatedAt:    issuedAt,
	}

	stored, err := k.keep(ctx, self, key, artifact.Hash(signed.Encode()))
	if err != nil || !stored {
		return none, false, err
	}

	return key, true, nil
}

// firstLook judges, in one consistent read, whether the vault is due a key.
func (k *Keys) firstLook(ctx context.Context, self ids.SignerID, vaultID ids.VaultID) (bool, error) {
	var due bool

	err := k.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		memory, err := k.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault")
		}

		due, err = k.dueOn(ctx, memory, self, vaultID)

		return err
	})
	if err != nil {
		return false, werr.Wrapf(err, "judging the vault for a recovery key")
	}

	return due, nil
}

// dueOn reports whether the vault is due a key on memory, read in the open
// unit or consistent read, and the keys the node holds for it.
func (k *Keys) dueOn(ctx context.Context, memory vault.Memory, self ids.SignerID, vaultID ids.VaultID) (bool, error) {
	if memory.Vault == nil || memory.Vault.VaultID != vaultID || !seatedMember(memory, self) {
		return false, nil
	}

	_, held, err := k.keys.Newest(ctx, vaultID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the vault's recovery key")
	}

	return !held, nil
}

// generate makes the vault's recovery key pair and seals its private key,
// returning the public key and the sealed private key. The private key is in
// the clear only between the two calls: it is zeroed as generate returns,
// however it returns, a panic included, so before anything is signed.
func (k *Keys) generate(ctx context.Context, vaultID ids.VaultID) ([]byte, secret.Sealed, error) {
	var none secret.Sealed

	publicKey, private, err := k.library.GenerateRecoveryKey(ctx)
	defer private.Zero()

	if err != nil {
		return nil, none, werr.Wrapf(err, "generating a recovery key")
	}

	if len(publicKey) == 0 || private.Len() == 0 {
		return nil, none, werr.Wrapf(errorz.BackendFailure, "the library returned an empty recovery key")
	}

	sealed, err := k.custody.SealRecoveryKey(ctx,
		domainsigner.RecoveryKeyBinding{VaultID: vaultID, Issue: firstIssue}, private)

	if err != nil {
		return nil, none, werr.Wrapf(err, "sealing the recovery key")
	}

	return publicKey, sealed, nil
}

// keep stores key in one unit on the vault, when the vault is still due a
// key under its lock, with one recovery_key_issued event over payload; it
// reports whether it did.
func (k *Keys) keep(ctx context.Context, self ids.SignerID, key backup.OwnKey, payload string) (bool, error) {
	stored := false

	err := inVaultUnit(ctx, k.manager, k.vaults, k.versions, key.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			err := k.store(ctx, self, memory, key, payload)
			if err != nil {
				return err
			}

			stored = true

			return nil
		})
	if err != nil {
		return false, werr.Wrapf(err, "keeping the recovery key")
	}

	return stored, nil
}

// store judges the vault again on memory, read under its lock, and stores
// key with its audit event; errDiscard when the vault is no longer due a key
// or holds one already.
func (k *Keys) store(
	ctx context.Context, self ids.SignerID, memory vault.Memory, key backup.OwnKey, payload string,
) error {
	due, err := k.dueOn(ctx, memory, self, key.VaultID)
	if err != nil {
		return err
	}

	if !due {
		return errDiscard
	}

	written, err := k.keys.Insert(ctx, key)

	switch {
	case errors.Is(err, backup.ErrVaultJoining):
		return errDiscard
	case err != nil:
		return werr.Wrapf(err, "storing the recovery key")
	case !written:
		return errDiscard
	}

	_, err = k.auditor.Append(ctx, audit.VaultSubject(key.VaultID), audit.EventTypeRecoveryKeyIssued,
		payload, key.CreatedAt)
	if err != nil {
		return werr.Wrapf(err, "recording the recovery key issue")
	}

	return nil
}

// seatedMember reports whether the node holds a seat in the vault on its own
// memory of it: the current final version seats the node, the node did not
// give its seat up, and the vault is not marked as restored from a backup. A
// memory the domain does not understand has no current final version and
// answers false.
func seatedMember(memory vault.Memory, self ids.SignerID) bool {
	row := memory.Vault
	if row == nil || row.Membership != vault.MembershipMember || row.RestoredFromBackup {
		return false
	}

	current, onChain := memory.CurrentFinal()
	if !onChain {
		return false
	}

	_, seated := current.Manifest.SeatOf(self.UUID())

	return seated
}
