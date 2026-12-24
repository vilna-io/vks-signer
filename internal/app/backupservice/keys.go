package backupservice

import (
	"context"
	"errors"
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
	}, nil
}

// IssueDue issues the recovery keys of up to limit vaults that have none,
// oldest vault first, and returns the keys it committed. limit is 1 to
// backup.KeyPassBatch.
//
// It pages through the vaults the store lists as having no key, passing
// every vault it has handled as tried, until limit keys were issued or the
// list ends; a vault judged ineligible, or whose issue failed, does not hold
// the pass up. Each vault is its own issue: one that fails is left for the
// next pass and the others go on. The failures are returned joined, beside
// the keys that were committed. A cancelled context ends the pass.
func (k *Keys) IssueDue(ctx context.Context, limit int) ([]backup.OwnKey, error) {
	if limit < 1 || limit > backup.KeyPassBatch {
		return nil, werr.Wrapf(errorz.BackendFailure,
			"a pass issues 1 to %d recovery keys, not %d", backup.KeyPassBatch, limit)
	}

	self, err := selfID(ctx, k.signer)
	if err != nil {
		return nil, err
	}

	pass := issuePass{limit: limit, issued: nil, tried: nil, failures: nil}

	for !pass.full() {
		page, listErr := k.keys.VaultsWithoutKey(ctx, pass.tried, pass.room())
		if listErr != nil {
			pass.fail(werr.Wrapf(listErr, "listing the vaults without a recovery key"))

			break
		}

		if len(page) == 0 {
			break
		}

		pageErr := k.issuePage(ctx, self, &pass, page)
		if pageErr != nil {
			pass.fail(pageErr)

			break
		}
	}

	return pass.issued, pass.err()
}

// issuePass is what one IssueDue pass has done so far: the keys it
// committed, the vaults it handled and the issues that failed.
type issuePass struct {
	limit    int
	issued   []backup.OwnKey
	tried    []ids.VaultID
	failures []error
}

func (p *issuePass) full() bool { return len(p.issued) >= p.limit }

// room is how many more keys the pass may issue; IssueDue bounds the limit
// by backup.KeyPassBatch, so it fits a page limit.
func (p *issuePass) room() int32 {
	return int32(p.limit - len(p.issued))
}

func (p *issuePass) fail(err error) { p.failures = append(p.failures, err) }

func (p *issuePass) err() error {
	if len(p.failures) == 0 {
		return nil
	}

	return werr.Wrap(errors.Join(p.failures...))
}

// Newest returns the newest recovery key of every vault for which the node
// would still issue one -- its current final version seats the node, it
// holds the seat and the vault is not marked restored -- read in one
// consistent view. A key of any other vault stays stored and is not handed
// out.
func (k *Keys) Newest(ctx context.Context) ([]backup.OwnKey, error) {
	self, err := selfID(ctx, k.signer)
	if err != nil {
		return nil, err
	}

	var newest []backup.OwnKey

	err = k.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var readErr error

		newest, readErr = k.newestIn(ctx, self)

		return readErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "reading the newest recovery keys")
	}

	return newest, nil
}

// newestIn reads, in the open consistent read, the newest key of every vault
// the node holds a key for and still holds a seat in.
func (k *Keys) newestIn(ctx context.Context, self ids.SignerID) ([]backup.OwnKey, error) {
	vaults, err := k.keys.VaultsWithKey(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "listing the vaults with a recovery key")
	}

	var newest []backup.OwnKey

	for _, vaultID := range vaults {
		key, handed, readErr := k.newestOf(ctx, self, vaultID)
		if readErr != nil {
			return nil, readErr
		}

		if handed {
			newest = append(newest, key)
		}
	}

	return newest, nil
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

// issuePage issues the key of each vault of page in turn, until the pass is
// full. A failed issue is recorded and the page goes on; a cancelled context
// ends it with the context's error.
func (k *Keys) issuePage(ctx context.Context, self ids.SignerID, pass *issuePass, page []ids.VaultID) error {
	for _, vaultID := range page {
		if pass.full() {
			return nil
		}

		if ctx.Err() != nil {
			return werr.Wrap(ctx.Err())
		}

		pass.tried = append(pass.tried, vaultID)

		key, stored, err := k.issue(ctx, self, vaultID)

		switch {
		case err != nil:
			pass.fail(werr.Wrapf(err, "issuing the recovery key of vault %s", vaultID))
		case stored:
			pass.issued = append(pass.issued, key)
		default:
		}
	}

	return nil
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
