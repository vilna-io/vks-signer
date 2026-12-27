package backupservice

import (
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Rounds takes the node's part in the backup rounds a hub runs for the
// accounts of the vaults it holds a seat in.
//
// A hub is not trusted. The node takes part in a round only under its own
// current final version of the vault, with a recovery key set it builds
// itself from announcements it verified under the holders' identity keys,
// and only when its own entry of that set is its own newest recovery key.
// When it holds the account and its seat's share, it encrypts that share to
// the set and signs the copy; a holder without the account takes part
// without a copy of its own, under the account certificate it verified. A
// node that holds the account takes part only under its own active
// certificate; a round start that carries a later certificate of the
// account takes the node through its switch of the account first.
// It then checks every holder's copy of the round itself, under the same
// version and key set, stores the copies that pass and signs an attestation
// that lists exactly them. Last, it confirms the round when every holder
// attested exactly the copies it attested itself, and only then deletes the
// older copies of the seats the confirmed round holds.
//
// Apart from the rounds, it lists for the hub the copies it holds of one
// account of a vault it holds a seat in (Inventory).
//
// Kind: worker-facing surface.
type Rounds struct {
	manager  Manager
	vaults   VaultLocker
	versions Versions
	keys     KeyStore
	backups  BackupStore
	copies   CopyStore
	results  ResultStore
	listing  InventoryStore
	accounts AccountReader
	library  Library
	custody  Custody
	signer   Signer
	auditor  Auditor
	switches Switcher
	chains   chain.Set
	now      func() time.Time
}

// RoundsParams is NewRounds' argument.
type RoundsParams struct {
	Manager   Manager
	Vaults    VaultLocker
	Versions  Versions
	Keys      KeyStore
	Backups   BackupStore
	Copies    CopyStore
	Results   ResultStore
	Inventory InventoryStore
	Accounts  AccountReader
	Library   Library
	Custody   Custody
	Signer    Signer
	Auditor   Auditor
	// Switches takes a round start's later certificate of an account
	// through the node's switch of the account before the round is judged.
	Switches Switcher
	// Chains is the set of chain families this process serves: a holder
	// without the account verifies the frame's certificate under it.
	Chains chain.Set
	Now    func() time.Time
}

// NewRounds composes Rounds. Every dependency is required.
func NewRounds(p RoundsParams) (*Rounds, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, "the transaction manager"},
		{p.Vaults == nil, "the vault locker"},
		{p.Versions == nil, "the vault memory"},
		{p.Keys == nil, "the recovery key store"},
		{p.Backups == nil, "the backup store"},
		{p.Copies == nil, "the copy store"},
		{p.Results == nil, "the result store"},
		{p.Inventory == nil, "the inventory store"},
		{p.Accounts == nil, "the account reader"},
		{p.Library == nil, "the library"},
		{p.Custody == nil, "the custody"},
		{p.Signer == nil, "the identity signer"},
		{p.Auditor == nil, "the audit appender"},
		{p.Switches == nil, "the account switch"},
		{len(p.Chains) == 0, "the chain set"},
		{p.Now == nil, "the clock"},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Rounds{
		manager: p.Manager, vaults: p.Vaults, versions: p.Versions, keys: p.Keys, backups: p.Backups,
		copies: p.Copies, results: p.Results, listing: p.Inventory, accounts: p.Accounts, library: p.Library,
		custody: p.Custody, signer: p.Signer, auditor: p.Auditor, switches: p.Switches, chains: p.Chains,
		now: p.Now,
	}, nil
}
