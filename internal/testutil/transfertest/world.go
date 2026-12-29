// Package transfertest builds, at test time, the world a transfer test runs
// in: the holders of a vault, each a node with a database of its own, that
// hold a certified account, have issued their recovery keys and have taken
// part in a real backup round of the account, so that every holder keeps a
// verified copy of every seat it can help to decrypt; and the later versions
// that replace a lost holder with a newcomer.
//
// Nothing here is a stand-in. The nodes are stored by the backup fixture's
// builders, the recovery keys are issued by the product's own key pass and
// the rounds run through each node's own backup service, on its own backend
// and custodian. Every key, share and copy is made at run time; nothing is
// read from or written to a file of the repository, and nothing is printed.
//
// A world of the rules every caller passes is built once per test binary
// (pgtest.Built) and reopened for every test that asks for its variant: each
// party's database is a copy of a sealed template, its master key file a copy
// in the test's own temporary directory, and its custodians, backend,
// identity store and lineages are the test's own; every share is opened
// anew from its holder's row and zeroed when the test ends. The build keeps
// canonical bytes, identity bundles and key file paths, never an open share.
// The builders take a pgtest.Setup, and every artifact and every product
// service composed in the build run on the build's clock (pgtest.Now), so a
// back-dated build stores rows as old as its artifacts. The one real time a
// built world holds is each identity's own creation time, which keyprotector
// stamps when it creates the identity and which no window applies to. A test
// that declares pgtest.RealPath is refused a built world.
//
// The package composes the live transfer service for tests, which hands the
// library backend and the restore custodian to the service as its ports.
package transfertest

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Layout is the shape the world's vault and account are made in.
type Layout int

const (
	// LayoutTwo is the shape the product makes a new vault and account in: a
	// first version that names seats and a certificate of the second layout.
	LayoutTwo Layout = iota
	// LayoutOne is the shape an earlier build made them in: a first-layout
	// first version, whose seats are its signers' names, and a certificate of
	// the first layout.
	LayoutOne
)

// worldParties is how many parties hold the world's vault.
const worldParties = 3

// GenerousLimit is the account limit every node of the world is settled
// with: no test reaches it unless it sets a lower one.
const GenerousLimit = 100

// Party is one node of the world: the signer, its database, and the handle
// of the signer process's role over it.
type Party struct {
	backuptest.Party

	Database *pgtest.Database
	Worker   postgres.Handle
	Owner    postgres.Handle
}

// World is the holders of a vault and the account they hold. Parties lists
// every node the world made, those a later version left included; Current is
// the newest version of the vault, final for every node that holds a seat in
// it.
type World struct {
	Layout  Layout
	Parties []*Party
	First   artifacts.VaultManifest
	Current artifacts.VaultManifest
	Account backuptest.Account

	// lineage is the vault's versions from First to Current, each with the
	// acceptances it was made final with, as a certificate of the second
	// layout carries them.
	lineage []artifacts.LineageEntry
	mu      sync.Mutex
	minted  time.Time
}

// NewWorld makes a vault of three parties under the access rule made by rule,
// in layout, with one account certified on its first version. Every party is
// stored as a holder of the vault and the account in a database of its own,
// with its settings, issues its recovery key of the vault, and takes part in
// one backup round of the account under the first version: every party then
// holds a verified copy of every seat.
func NewWorld(t *testing.T, rule func([]backuptest.Party) accessrule.Rule, layout Layout) *World {
	t.Helper()

	return NewWorldOf(t, worldParties, rule, layout)
}

// NewWorldOf is NewWorld with parties holders, each with a database of its
// own: up to accessrule.MaxParticipants, the largest vault a node holds.
//
// A world of backuptest.AnyTwo or backuptest.AnyThree is built once per test
// binary for its count and layout and reopened for t: every party's database
// is a copy of a sealed template, its master key file a copy in t's own
// temporary directory, and its custodians, backend, identity store and
// lineages are t's own; every share is opened anew from its holder's row.
// Two tests of one variant hold the same identities, vault, account and
// round, and share no memory and no file. A world of any other rule is built
// for t alone, through every ceremony.
func NewWorldOf(
	t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout,
) *World {
	t.Helper()

	kept, ok := builtWorld(t, parties, rule, layout)
	if !ok {
		return realWorldOf(t, parties, rule, layout)
	}

	return kept.open(t)
}

// realWorldOf makes the world NewWorldOf names through every ceremony, for
// setup alone.
func realWorldOf(
	setup pgtest.Setup, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout,
) *World {
	setup.Helper()

	signers := backuptest.NewParties(setup, parties)

	var (
		first     artifacts.VaultManifest
		certified backuptest.Account
	)

	if layout == LayoutOne {
		first = backuptest.FirstVersion(setup, signers, rule(signers))
		certified = backuptest.CertifiedAccountV1(setup, signers, first, Chains())
	} else {
		first = backuptest.FirstVersionV2(setup, signers, rule(signers))
		certified = backuptest.CertifiedAccount(setup, signers, first, Chains())
	}

	world := &World{
		Layout: layout, Parties: nil, First: first, Current: first, Account: certified,
		lineage: firstLineage(first, certified.Certificate), mu: sync.Mutex{}, minted: time.Time{},
	}

	for _, signer := range signers {
		party := newParty(setup, signer)
		backuptest.StoreNode(setup, party.Database, party.Party, first, &certified)
		world.Settle(setup, party, GenerousLimit)
		world.issueKey(setup, party)
		world.Parties = append(world.Parties, party)
	}

	world.Round(setup)

	return world
}

// firstLineage is the lineage of the vault's first version: the one the
// account's certificate of the second layout carries, and for the first
// layout the version alone, as a certificate of the second layout that
// continues it carries it.
func firstLineage(first artifacts.VaultManifest, certificate *artifacts.AccountCertificate) []artifacts.LineageEntry {
	if certificate.Version == artifacts.AccountCertificateVersion2 {
		return slices.Clone(certificate.Lineage)
	}

	return []artifacts.LineageEntry{{Manifest: first, Acceptances: nil}}
}

// Chains is the chain set the world's EVM account is certified and verified
// under.
//
//nolint:exhaustive // the world's account names one format, so the set carries exactly its family.
func Chains() chain.Set { return chain.Set{protocol.FamilyEVM: evm.Family{}} }

// The widths of a party's pools: the owner's, and each process login's.
const (
	ownerConnections = 3
	roleConnections  = 4
)

// newParty gives signer a database of its own and the handles over it.
func newParty(t pgtest.Setup, signer backuptest.Party) *Party {
	t.Helper()

	return partyOn(t, signer, pgtest.Clone(t))
}

// partyOn is signer on database, with the handles over it.
func partyOn(t pgtest.Setup, signer backuptest.Party, database *pgtest.Database) *Party {
	t.Helper()

	return &Party{
		Party: signer, Database: database,
		Worker: postgres.NewHandle(database.Pool(t, pgtest.Worker, roleConnections)),
		Owner:  postgres.NewHandle(database.Pool(t, pgtest.Owner, ownerConnections)),
	}
}

// VaultID is the world's vault.
func (w *World) VaultID() ids.VaultID { return ids.VaultID(w.First.VaultID) }

// Holders are the parties that hold a seat in the current version, in the
// order of their signer ids.
func (w *World) Holders() []*Party {
	holders := make([]*Party, 0, len(w.Current.Participants))

	for _, party := range w.Parties {
		if _, seated := w.Current.SeatOf(party.ID.UUID()); seated {
			holders = append(holders, party)
		}
	}

	slices.SortFunc(holders, compareParties)

	return holders
}

// SeatOf is party's seat in the current version; it fails the test when the
// version does not seat it.
func (w *World) SeatOf(t *testing.T, party *Party) string {
	t.Helper()

	seat, seated := w.Current.SeatOf(party.ID.UUID())
	require.True(t, seated, "the current version does not seat party %s", party.ID)

	return seat
}

// Replace makes the version that follows the current one with lost's seat
// given to a newcomer, kept by every other holder, and stores it final for
// every holder of it, the newcomer joining with a database of its own. The
// newcomer is settled, issues its recovery key of the vault and holds no
// history of the account. lost is left as it was.
func (w *World) Replace(t *testing.T, lost *Party) *Party {
	t.Helper()

	keep := make([]backuptest.Party, 0, len(w.Current.Participants))

	for _, holder := range w.Holders() {
		if holder.ID != lost.ID {
			keep = append(keep, holder.Party)
		}
	}

	require.Len(t, keep, len(w.Current.Participants)-1, "party %s holds no seat in the current version", lost.ID)

	newcomer := newParty(t, backuptest.NewParties(t, 1)[0])
	entry := backuptest.Successor(t, w.Current, keep, newcomer.Party, lost.ID)

	for _, holder := range w.Holders() {
		if holder.ID != lost.ID {
			backuptest.StoreFinalSuccessor(t, holder.Database, holder.Party, entry)
		}
	}

	backuptest.StoreFinalSuccessor(t, newcomer.Database, newcomer.Party, entry)

	w.Current = entry.Manifest
	w.lineage = append(w.lineage, entry)
	w.Parties = append(w.Parties, newcomer)
	w.Settle(t, newcomer, GenerousLimit)
	w.issueKey(t, newcomer)

	return newcomer
}

// Round runs one backup round of the account under the current version
// through every holder's own backup service: each starts it with every
// holder's recovery key announcement and publishes a copy of its share when
// it holds one, verifies and attests every copy published, and confirms the
// round on every holder's attestation. A holder without the account's state
// takes part with the account's certificate the frames carry, and a holder
// the certificate is a later state of the account for is taken through its
// switch first.
func (w *World) Round(t pgtest.Setup) {
	t.Helper()

	holders := w.Holders()
	start := w.RoundStart(t)
	roundID := start.RoundID

	var copies []pairing.SignedArtifact

	for _, holder := range holders {
		outcome, err := w.Rounds(t, holder).Start(t.Context(), start)
		require.NoError(t, err)
		require.False(t, outcome.Refused, "party %s refused the round: %s", holder.ID, outcome.Reason)

		if outcome.Answer != nil {
			copies = append(copies, pairing.SignedArtifact{
				Canonical: outcome.Answer.Canonical, IdentitySignature: outcome.Answer.IdentitySignature,
			})
		}
	}

	relayed := pairing.BackupFrame{
		Class: pairing.BackupClassShareBackups, AccountID: w.Account.ID, RoundID: roundID,
		VaultHash: w.Current.Hash(), VaultID: ids.VaultID{}, KeySetHash: "", RecoveryKeys: nil, Certificate: nil,
		Backups: copies, Attestations: nil, Abort: nil, Request: nil, Bundle: nil,
	}

	attestations := make([]pairing.SignedBackupAttestation, 0, len(holders))

	for _, holder := range holders {
		outcome, err := w.Rounds(t, holder).Verify(t.Context(), relayed)
		require.NoError(t, err)
		require.False(t, outcome.Refused, "party %s refused the copies: %s", holder.ID, outcome.Reason)
		require.NotNil(t, outcome.Answer, "party %s attested nothing", holder.ID)

		attestations = append(attestations, pairing.SignedBackupAttestation{
			Canonical: outcome.Answer.Canonical, IdentitySignature: outcome.Answer.IdentitySignature,
			IdentityPublicKey: holder.Identity.IdentityPublicKey,
		})
	}

	round := w.storedRound(t, holders[0], roundID)
	result := pairing.BackupFrame{
		Class:        pairing.BackupClassRoundResult,
		AccountID:    w.Account.ID,
		RoundID:      roundID,
		VaultHash:    round.VaultHash,
		VaultID:      round.VaultID,
		KeySetHash:   round.KeySet.Hash(),
		RecoveryKeys: nil,
		Certificate:  nil,
		Backups:      nil,
		Attestations: attestations,
		Abort:        nil,
		Request:      nil,
		Bundle:       nil,
	}

	for _, holder := range holders {
		outcome, err := w.Rounds(t, holder).Confirm(t.Context(), result)
		require.NoError(t, err)
		require.False(t, outcome.Refused, "party %s refused the result: %s", holder.ID, outcome.Reason)
	}
}

// RoundStart is the start of a fresh backup round of the account under the
// current version, as an honest hub sends it to every holder: every
// holder's recovery key announcement and the account's certificate.
func (w *World) RoundStart(t pgtest.Setup) pairing.BackupFrame {
	t.Helper()

	holders := w.Holders()
	keys := make([]pairing.SignedArtifact, 0, len(holders))

	for _, holder := range holders {
		keys = append(keys, w.announcement(t, holder))
	}

	return pairing.BackupFrame{
		Class: pairing.BackupClassRoundStart, AccountID: w.Account.ID, RoundID: w.roundID(t),
		VaultHash: w.Current.Hash(), VaultID: ids.VaultID{}, KeySetHash: "", RecoveryKeys: keys,
		Certificate: CertificateFrame(w.Account.Certificate), Backups: nil, Attestations: nil, Abort: nil,
		Request: nil, Bundle: nil,
	}
}

// RoundsParams is what the signer process composes party's backup rounds
// with, over its database under the signer process's role, its own backend
// and custodian, and its own switch of accounts, which a round start's
// certificate is taken through. A test may change any of it before it
// composes the service.
func (w *World) RoundsParams(t pgtest.Setup, party *Party) backupservice.RoundsParams {
	t.Helper()

	return backupservice.RoundsParams{
		Manager:   postgres.NewManager(party.Worker),
		Vaults:    postgres.NewVaultRepo(party.Worker),
		Versions:  postgres.NewVaultVersionRepo(party.Worker),
		Keys:      postgres.NewRecoveryKeyRepo(party.Worker),
		Backups:   postgres.NewBackupRepo(party.Worker),
		Copies:    postgres.NewBackupRepo(party.Worker),
		Results:   postgres.NewBackupRepo(party.Worker),
		Inventory: postgres.NewBackupRepo(party.Worker),
		Accounts:  accountReader{handle: party.Worker},
		Library:   party.Backend,
		Custody:   backupCustody{custodian: party.Custodian},
		Signer:    party.Custodian,
		Auditor:   auditservice.NewChain(postgres.NewAuditEventRepo(party.Worker), party.Custodian),
		Switches:  w.Switches(t, party),
		Chains:    Chains(),
		Now:       func() time.Time { return pgtest.Now(t).UTC() },
	}
}

// Rounds composes party's backup rounds as the signer process does.
func (w *World) Rounds(t pgtest.Setup, party *Party) *backupservice.Rounds {
	t.Helper()

	rounds, err := backupservice.NewRounds(w.RoundsParams(t, party))
	require.NoError(t, err)

	return rounds
}

// WorkerHandle is a handle over party's database under the signer
// process's role, over a pool of its own.
func (*World) WorkerHandle(t *testing.T, party *Party) postgres.Handle {
	t.Helper()

	return postgres.NewHandle(party.Database.Pool(t, pgtest.Worker, roleConnections))
}

// APIHandle is a handle over party's database under the management API
// process's role, which stores the managers' decisions.
func (*World) APIHandle(t *testing.T, party *Party) postgres.Handle {
	t.Helper()

	return postgres.NewHandle(party.Database.Pool(t, pgtest.API, roleConnections))
}

// Settle names party's node and sets its account limit, as its managers do.
func (*World) Settle(t pgtest.Setup, party *Party, maxAccounts int) {
	t.Helper()

	settings := postgres.NewSettingsRepo(party.Owner)

	name, err := domainsettings.ParseName("signer-01")
	require.NoError(t, err)
	require.NoError(t, settings.SetName(t.Context(), name, pgtest.Now(t).UTC()))
	require.NoError(t, settings.SetMaxAccounts(t.Context(), maxAccounts, pgtest.Now(t).UTC()))
}

// Histories composes party's history of accounts over its database under
// the signer process's role.
func (*World) Histories(t pgtest.Setup, party *Party) *transferservice.Histories {
	t.Helper()

	histories, err := transferservice.NewHistories(transferservice.HistoriesParams{
		Manager:   postgres.NewManager(party.Worker),
		Vaults:    postgres.NewVaultRepo(party.Worker),
		Versions:  postgres.NewVaultVersionRepo(party.Worker),
		Histories: postgres.NewHistoryRepo(party.Worker),
		Signer:    party.Custodian,
		Chains:    Chains(),
		Now:       func() time.Time { return pgtest.Now(t).UTC() },
	})
	require.NoError(t, err)

	return histories
}

// TransfersParams is what the signer process composes party's transfers
// with, over its database under the signer process's role, its own backend
// and its own restore custodian. A test may change any of it before it
// composes the service.
func (w *World) TransfersParams(t *testing.T, party *Party) transferservice.TransfersParams {
	t.Helper()

	return transferservice.TransfersParams{
		Manager:      postgres.NewManager(party.Worker),
		Vaults:       postgres.NewVaultRepo(party.Worker),
		Versions:     postgres.NewVaultVersionRepo(party.Worker),
		Accounts:     postgres.NewAccountRepo(party.Worker),
		Materials:    postgres.NewMaterialRepo(party.Worker),
		Certificates: postgres.NewCertificateRepo(party.Worker),
		Acceptances:  postgres.NewAcceptanceRepo(party.Worker),
		Histories:    postgres.NewHistoryRepo(party.Worker),
		Recorder:     w.Histories(t, party),
		Tries:        postgres.NewTransferRepo(party.Worker),
		OwnShares:    postgres.NewOwnShareRepo(party.Worker),
		Restores:     postgres.NewTransferRepo(party.Worker),
		Copies:       postgres.NewBackupRepo(party.Worker),
		Keys:         postgres.NewRecoveryKeyRepo(party.Worker),
		Library:      party.Backend,
		Custody:      party.Custodian.Restore(),
		Settings:     postgres.NewSettingsRepo(party.Worker),
		Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(party.Worker), party.Custodian),
		Audits:       postgres.NewAuditEventRepo(party.Worker),
		Signer:       party.Custodian,
		Chains:       Chains(),
		Now:          func() time.Time { return time.Now().UTC() },
	}
}

// Transfers composes party's transfers as the signer process does.
func (w *World) Transfers(t *testing.T, party *Party) *transferservice.Transfers {
	t.Helper()

	return Compose(t, w.TransfersParams(t, party))
}

// Compose composes the transfers params says.
func Compose(t *testing.T, params transferservice.TransfersParams) *transferservice.Transfers {
	t.Helper()

	transfers, err := transferservice.NewTransfers(params)
	require.NoError(t, err)

	return transfers
}

// SwitchesParams is what the signer process composes party's switch of
// accounts to a later certificate with, over its database under the signer
// process's role, its own backend and its own restore custodian. A test may
// change any of it before it composes the service.
func (w *World) SwitchesParams(t pgtest.Setup, party *Party) transferservice.SwitchesParams {
	t.Helper()

	return transferservice.SwitchesParams{
		Manager:      postgres.NewManager(party.Worker),
		Vaults:       postgres.NewVaultRepo(party.Worker),
		Versions:     postgres.NewVaultVersionRepo(party.Worker),
		Accounts:     postgres.NewAccountRepo(party.Worker),
		Epochs:       postgres.NewEpochRepo(party.Worker),
		Materials:    postgres.NewMaterialRepo(party.Worker),
		Certificates: postgres.NewCertificateRepo(party.Worker),
		Acceptances:  postgres.NewAcceptanceRepo(party.Worker),
		Histories:    postgres.NewHistoryRepo(party.Worker),
		Recorder:     w.Histories(t, party),
		Tries:        postgres.NewTransferRepo(party.Worker),
		Restores:     postgres.NewTransferRepo(party.Worker),
		OwnShares:    postgres.NewOwnShareRepo(party.Worker),
		Transactions: postgres.NewTransactionRepo(party.Worker),
		Settings:     postgres.NewSettingsRepo(party.Worker),
		Library:      party.Backend,
		Custody:      party.Custodian.Restore(),
		Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(party.Worker), party.Custodian),
		Signer:       party.Custodian,
		Chains:       Chains(),
		Now:          func() time.Time { return pgtest.Now(t).UTC() },
	}
}

// Switches composes party's switch of accounts as the signer process does.
func (w *World) Switches(t pgtest.Setup, party *Party) *transferservice.Switches {
	t.Helper()

	return ComposeSwitches(t, w.SwitchesParams(t, party))
}

// ComposeSwitches composes the switch params says.
func ComposeSwitches(t pgtest.Setup, params transferservice.SwitchesParams) *transferservice.Switches {
	t.Helper()

	switches, err := transferservice.NewSwitches(params)
	require.NoError(t, err)

	return switches
}

// Directory answers every party's keys as the party's own identity holds
// them: an honest hub's directory.
func (w *World) Directory() *Directory {
	keys := make(map[ids.SignerID]pairing.SignerBundle, len(w.Parties))

	for _, party := range w.Parties {
		keys[party.ID] = pairing.SignerBundle{
			SignerID: party.ID, IdentityPublicKey: party.Identity.IdentityPublicKey,
			EncryptionPublicKey: party.Identity.EncryptionPublicKey,
		}
	}

	return &Directory{mu: sync.Mutex{}, keys: keys, asked: 0}
}

// Directory is a hub's directory of signers' keys; it answers the keys it
// holds, in the order asked, and nothing for a signer it holds none of.
type Directory struct {
	mu    sync.Mutex
	keys  map[ids.SignerID]pairing.SignerBundle
	asked int
}

// ResolveSigners answers the keys of the signers asked for that it holds.
func (d *Directory) ResolveSigners(_ context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.asked++

	answered := make([]pairing.SignerBundle, 0, len(signerIDs))

	for _, id := range signerIDs {
		if bundle, held := d.keys[id]; held {
			answered = append(answered, bundle)
		}
	}

	return answered, nil
}

// Answer makes the directory answer bundle for its signer from now on.
func (d *Directory) Answer(bundle pairing.SignerBundle) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.keys[bundle.SignerID] = bundle
}

// Asked is how many times the directory was asked.
func (d *Directory) Asked() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.asked
}

// Manifest is the account manifest of a transfer of the world's account to
// the current version at keyEpoch, its window open for an hour.
func (w *World) Manifest(keyEpoch uint64) artifacts.AccountManifest {
	instant := time.Now().UTC()
	manifest := w.Account.Manifest
	manifest.VaultHash = w.Current.Hash()
	manifest.KeyEpoch = keyEpoch
	manifest.CreatedAtUnixMs = instant.Add(-time.Minute).UnixMilli()
	manifest.ExpiresAtUnixMs = instant.Add(time.Hour).UnixMilli()

	return manifest
}

// roundID mints a round id after every one the world minted before.
func (w *World) roundID(t pgtest.Setup) ids.RoundID {
	t.Helper()

	w.mu.Lock()
	defer w.mu.Unlock()

	instant := pgtest.Now(t).UTC().Truncate(time.Millisecond)
	if !instant.After(w.minted) {
		instant = w.minted.Add(time.Millisecond)
	}

	w.minted = instant

	return backuptest.RoundID(t, instant)
}

// storedRound reads a round the party stored.
func (w *World) storedRound(t pgtest.Setup, party *Party, roundID ids.RoundID) backup.Round {
	t.Helper()

	var round backup.Round

	require.NoError(t, postgres.NewManager(party.Owner).DoConsistentRead(t.Context(),
		func(ctx context.Context) error {
			stored, found, err := postgres.NewBackupRepo(party.Owner).Round(ctx, w.Account.ID, roundID)
			require.NoError(t, err)
			require.True(t, found, "party %s stored no round %s", party.ID, roundID)

			round = stored

			return nil
		}))

	return round
}

// announcement is party's announcement of its newest recovery key of the
// vault, as a round start carries it.
func (w *World) announcement(t pgtest.Setup, party *Party) pairing.SignedArtifact {
	t.Helper()

	key, found, err := postgres.NewRecoveryKeyRepo(party.Owner).Newest(t.Context(), w.VaultID())
	require.NoError(t, err)
	require.True(t, found, "party %s holds no recovery key of the vault", party.ID)

	return pairing.SignedArtifact{
		Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
	}
}

// issueKey runs party's key pass, which issues its recovery key of the vault.
func (w *World) issueKey(t pgtest.Setup, party *Party) {
	t.Helper()

	keys, err := backupservice.NewKeys(backupservice.KeysParams{
		Manager:  postgres.NewManager(party.Worker),
		Vaults:   postgres.NewVaultRepo(party.Worker),
		Versions: postgres.NewVaultVersionRepo(party.Worker),
		Keys:     postgres.NewRecoveryKeyRepo(party.Worker),
		Library:  party.Backend,
		Custody:  backupCustody{custodian: party.Custodian},
		Signer:   party.Custodian,
		Auditor:  auditservice.NewChain(postgres.NewAuditEventRepo(party.Worker), party.Custodian),
		Now:      func() time.Time { return pgtest.Now(t).UTC() },
	})
	require.NoError(t, err)

	issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(issued, func(key backup.OwnKey) bool { return key.VaultID == w.VaultID() }),
		"party %s issued no recovery key of the vault", party.ID)
}

// CertificateFrame is certificate as a frame carries it.
func CertificateFrame(certificate *artifacts.AccountCertificate) *pairing.CertificateFrame {
	frame := &pairing.CertificateFrame{Canonical: certificate.Canonical(), Acceptances: nil}

	for _, acceptance := range certificate.Acceptances {
		frame.Acceptances = append(frame.Acceptances, pairing.SignedArtifact{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		})
	}

	return frame
}

// compareParties orders parties by signer id, as a vault manifest lists them.
func compareParties(a, b *Party) int {
	left, right := a.ID.UUID(), b.ID.UUID()

	return slices.Compare(left[:], right[:])
}

// backupCustody is the party's recovery and material custodians under the
// backup port's names, as the signer process composes them.
type backupCustody struct {
	custodian *keyprotector.SignerCustodian
}

func (c backupCustody) SealRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	return c.custodian.Recovery().Seal(ctx, binding, plaintext) //nolint:wrapcheck // a test composition.
}

func (c backupCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	return c.custodian.Material().Open(ctx, binding, sealed) //nolint:wrapcheck // a test composition.
}

// accountReader is the party's account, share and certificate repositories
// under the backup port's names, as the signer process composes them.
type accountReader struct {
	handle postgres.Handle
}

func (r accountReader) GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	return postgres.NewAccountRepo(r.handle).GetByAccountID(ctx, accountID) //nolint:wrapcheck // a test composition.
}

func (r accountReader) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	//nolint:wrapcheck // a test composition.
	return postgres.NewMaterialRepo(r.handle).GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

func (r accountReader) Certificate(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Certificate, bool, error) {
	//nolint:wrapcheck // a test composition.
	return postgres.NewCertificateRepo(r.handle).GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}
