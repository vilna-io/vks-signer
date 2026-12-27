package transferservice_test

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/faketransaction"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// switching is the final certificate of the honest draft of accepting's try,
// with every holder's acceptance: each holder of the target signed its
// acceptance of the draft, the kept holders keep the base as history, and
// the new holder holds the share it restored attested.
type switching struct {
	accepting

	final *artifacts.AccountCertificate
	// marks are each party's acceptance row before it accepted the draft.
	marks map[ids.SignerID]*account.Acceptance
}

func newSwitching(t *testing.T) switching {
	t.Helper()

	made := newAccepting(t, transfertest.LayoutTwo)
	marks := make(map[ids.SignerID]*account.Acceptance, len(made.restoration.Kept))

	for _, kept := range made.restoration.Kept {
		marks[kept.ID] = made.storedAcceptanceOf(t, kept)
	}

	return switching{accepting: made, final: made.finalOf(t), marks: marks}
}

// takeWith hands certificate to switches as the certificate door does.
func (s switching) takeWith(
	t *testing.T, switches *transferservice.Switches, certificate *artifacts.AccountCertificate,
) transfer.Switched {
	t.Helper()

	switched, err := switches.Take(t.Context(), s.world.Account.ID, frameOf(certificate))
	require.NoError(t, err)

	return switched
}

// take hands the final certificate to party's switch.
func (s switching) take(t *testing.T, party *transfertest.Party) transfer.Switched {
	t.Helper()

	return s.takeWith(t, s.world.Switches(t, party), s.final)
}

// ownIn is party's acceptance in the final certificate, encoded as the node
// stores and answers it.
func (s switching) ownIn(t *testing.T, party *transfertest.Party) []byte {
	t.Helper()

	index := slices.IndexFunc(s.final.Acceptances, func(acceptance *artifacts.CertificateAcceptance) bool {
		return acceptance.SignerID == party.ID.UUID()
	})
	require.GreaterOrEqual(t, index, 0, "the final certificate carries no acceptance of party %s", party.ID)

	own := s.final.Acceptances[index]

	return artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature}.Encode()
}

// seatShare is the own public share the final certificate's key attestation
// of party's seat names.
func (s switching) seatShare(t *testing.T, party *transfertest.Party) []byte {
	t.Helper()

	seat := s.world.SeatOf(t, party)
	index := slices.IndexFunc(s.final.KeyAttestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation.Seat == seat
	})
	require.GreaterOrEqual(t, index, 0)

	return s.final.KeyAttestations[index].OwnPublicShare
}

// requireSwitched checks that switched is switched, answered with
// acceptance.
func requireSwitched(t *testing.T, switched transfer.Switched, acceptance []byte) {
	t.Helper()

	require.Equal(t, transfer.SwitchOutcomeSwitched, switched.Outcome, "refusal: %+v", switched.Refusal)
	require.Nil(t, switched.Refusal)
	require.Equal(t, acceptance, switched.Acceptance, "the answer is not the node's own acceptance")
}

// requireSwitchRefused checks that switched is refused with reason, with no
// acceptance.
func requireSwitchRefused(t *testing.T, switched transfer.Switched, reason transfer.Reason) {
	t.Helper()

	require.Equal(t, transfer.SwitchOutcomeRefused, switched.Outcome)
	require.NotNil(t, switched.Refusal)
	require.Equal(t, reason, switched.Refusal.Reason)
	require.False(t, switched.Refusal.Expired)
	require.Nil(t, switched.Acceptance)
}

// requireSwitchSilent checks that switched is outcome and answers nothing.
func requireSwitchSilent(t *testing.T, switched transfer.Switched, outcome transfer.SwitchOutcome) {
	t.Helper()

	require.Equal(t, outcome, switched.Outcome, "refusal: %+v", switched.Refusal)
	require.Nil(t, switched.Refusal)
	require.Nil(t, switched.Acceptance)
}

// switchRows is a digest of every row of the tables the switch reads or
// writes, by table: equal digests are equal rows, and no row's bytes are
// rendered, so a failure prints no sealed share.
func switchRows(t *testing.T, party *transfertest.Party) map[string][]string {
	t.Helper()

	tables := []string{
		"accounts", "account_epochs", "key_material", "account_certificates", "account_history",
		"account_acceptances", "account_acceptance_counts", "restored_shares", "transfer_tries",
		"transfer_self_tests", "own_public_shares", "transactions", "audit_events",
	}
	digests := make(map[string][]string, len(tables))

	for _, table := range tables {
		rows, err := party.Database.Owner.Query(t.Context(),
			"SELECT md5(to_jsonb(row)::text) FROM "+table+" AS row ORDER BY 1")
		require.NoError(t, err)

		var digest []string

		for rows.Next() {
			var value string
			require.NoError(t, rows.Scan(&value))

			digest = append(digest, value)
		}

		require.NoError(t, rows.Err())
		rows.Close()

		digests[table] = digest
	}

	return digests
}

// requireRowsBut checks that after holds the rows of before, but in the
// tables named.
func requireRowsBut(t *testing.T, before, after map[string][]string, changed ...string) {
	t.Helper()

	for table, rows := range before {
		if !slices.Contains(changed, table) {
			require.Equal(t, rows, after[table], "the switch changed %s", table)
		}
	}
}

// heldRow is party's account row of the world's account; false when it
// holds none.
func (s switching) heldRow(t *testing.T, party *transfertest.Party) (*account.Account, bool) {
	t.Helper()

	held, found, err := postgres.NewAccountRepo(party.Owner).GetByAccountID(t.Context(), s.world.Account.ID)
	require.NoError(t, err)

	return held, found
}

// epochStates are the states of party's epochs of the world's account, by
// key epoch.
func (s switching) epochStates(t *testing.T, party *transfertest.Party) map[int64]account.EpochState {
	t.Helper()

	epochs, err := postgres.NewEpochRepo(party.Owner).ListByAccountID(t.Context(), s.world.Account.ID)
	require.NoError(t, err)

	states := make(map[int64]account.EpochState, len(epochs))
	for _, epoch := range epochs {
		states[epoch.KeyEpoch] = epoch.State
	}

	return states
}

// materialStates are the states of party's shares of the world's account,
// by key epoch.
func (s switching) materialStates(t *testing.T, party *transfertest.Party) map[int64]account.MaterialState {
	t.Helper()

	rows, err := party.Database.Owner.Query(t.Context(),
		"SELECT key_epoch, state FROM key_material WHERE account_id = $1", s.world.Account.ID.UUID())
	require.NoError(t, err)

	defer rows.Close()

	states := map[int64]account.MaterialState{}

	for rows.Next() {
		var (
			keyEpoch int64
			state    string
		)

		require.NoError(t, rows.Scan(&keyEpoch, &state))

		states[keyEpoch] = account.MaterialState(state)
	}

	require.NoError(t, rows.Err())

	return states
}

// switchedEvents counts party's account_switched events.
func switchedEvents(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM audit_events WHERE event_type = 'account_switched'")
}

// requireOnTheFinal checks that party stands on the final certificate: the
// account row at its key epoch with its manifest and hash, its key and
// address, the epoch and share at that key epoch active, its certificate row
// holding party's acceptance, its history row and one account_switched
// event.
func (s switching) requireOnTheFinal(t *testing.T, party *transfertest.Party) {
	t.Helper()

	held, found := s.heldRow(t, party)
	require.True(t, found, "party %s holds no account row", party.ID)
	require.Equal(t, account.StateActive, held.State)
	require.Equal(t, int64(s.final.KeyEpoch), held.KeyEpoch)
	require.Equal(t, s.final.AccountManifest, held.Manifest)
	require.Equal(t, account.ManifestHash(s.final.AccountManifest), held.AccountManifestHash)
	require.Equal(t, null.From(s.final.Hash()), held.ActiveCertificateHash)
	require.Equal(t, s.final.PublicKey, held.PublicKey)
	require.Equal(t, null.From(s.final.Address), held.Address)
	require.False(t, held.FailureCode.Valid)

	require.Equal(t, account.EpochStateActive, s.epochStates(t, party)[held.KeyEpoch])
	require.Equal(t, account.MaterialStateActive, s.materialStates(t, party)[held.KeyEpoch])

	certificate, found, err := postgres.NewCertificateRepo(party.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), s.world.Account.ID, held.KeyEpoch)
	require.NoError(t, err)
	require.True(t, found, "party %s holds no certificate row at the final's key epoch", party.ID)
	require.Equal(t, s.final.Hash(), certificate.CertificateHash)
	require.Equal(t, s.final.Canonical(), certificate.CertificateBytes)
	require.Equal(t, s.ownIn(t, party), certificate.AcceptanceBytes)

	history, found, err := postgres.NewHistoryRepo(party.Owner).ByHash(t.Context(), s.world.Account.ID, s.final.Hash())
	require.NoError(t, err)
	require.True(t, found, "party %s holds the final certificate in no history row", party.ID)
	require.Equal(t, s.final.KeyEpoch, history.KeyEpoch)

	require.Equal(t, 1, switchedEvents(t, party))
}

// A holder that keeps its seat switches to the final certificate in one
// unit: the account row moves to the final's key epoch, manifest and
// certificate with its key and address, the epoch and share of key epoch 0
// are retired and kept, those of the final's key epoch are active, and the
// certificate row holds the node's own acceptance, which is the answer. The
// final is in the history, the try and its self-tests are gone, and one
// account_switched event is written.
func TestAKeptHolderSwitchesToTheFinalCertificate(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	before, found := made.heldRow(t, party)
	require.True(t, found)
	require.NotZero(t, tryRows(t, party))
	require.NotZero(t, count(t, party, "SELECT count(*) FROM transfer_self_tests"))

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)

	after, _ := made.heldRow(t, party)
	require.Equal(t, before.PublicKey, after.PublicKey, "the switch changed the account's key")
	require.Equal(t, before.Address, after.Address, "the switch changed the account's address")

	require.Equal(t, map[int64]account.EpochState{0: account.EpochStateRetired, 1: account.EpochStateActive},
		made.epochStates(t, party))
	require.Equal(t, map[int64]account.MaterialState{0: account.MaterialStateRetired, 1: account.MaterialStateActive},
		made.materialStates(t, party))
	require.Zero(t, tryRows(t, party), "the try stayed")
	require.Zero(t, count(t, party, "SELECT count(*) FROM transfer_self_tests"), "the try's self-tests stayed")
}

// A seat's new holder holds no account row before its first final
// certificate: the switch inserts one at the final's key epoch, active, with
// the share it attested sealed again under that key epoch as its material,
// deletes the attested share and counts the account once under the limit.
func TestANewHolderIsInsertedOnTheFinalCertificate(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New

	_, found := made.heldRow(t, party)
	require.False(t, found)

	share, found, err := postgres.NewTransferRepo(party.Owner).Restored(t.Context(), made.world.Account.ID)
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, share.Attested())

	accounts := postgres.NewAccountRepo(party.Owner)
	counted, err := accounts.CountNonterminal(t.Context())
	require.NoError(t, err)

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)

	material, found, err := postgres.NewMaterialRepo(party.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), made.world.Account.ID, int64(made.final.KeyEpoch))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, made.final.PublicKey, material.PublicKey)
	require.Equal(t, made.seatShare(t, party), openedOwnShare(t, party, material),
		"the material is not the attested share sealed under the final's key epoch")

	require.Zero(t, count(t, party, "SELECT count(*) FROM restored_shares"), "the attested share stayed")

	after, err := accounts.CountNonterminal(t.Context())
	require.NoError(t, err)
	require.Equal(t, counted, after, "the account counts other than once")
	require.Equal(t, int64(1), after)
}

// openedOwnShare is the own public share of material, opened under its own
// binding with party's custodian and zeroed before it returns.
func openedOwnShare(t *testing.T, party *transfertest.Party, material *account.Material) []byte {
	t.Helper()

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	require.NoError(t, err)

	share, err := party.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: material.AccountID, KeyEpoch: uint64(material.KeyEpoch), Suite: material.Suite,
		BackendVersion: material.BackendVersion,
	}, sealed)
	defer share.Zero()

	require.NoError(t, err, "the material does not open under its own binding")

	public, err := party.Backend.OwnPublicShare(t.Context(), share)
	require.NoError(t, err)

	return public
}

// switchCustody is a custodian that keeps every buffer it opened, to see
// whether it was zeroed, and runs sealed once a share is sealed again,
// before the unit that stores it.
type switchCustody struct {
	transferservice.Custody

	mu     sync.Mutex
	opened []*secret.Buf
	sealed func(ctx context.Context)
}

func (c *switchCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	share, err := c.Custody.OpenMaterial(ctx, binding, sealed)

	c.mu.Lock()
	c.opened = append(c.opened, share)
	c.mu.Unlock()

	return share, err
}

func (c *switchCustody) SealMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	sealed, err := c.Custody.SealMaterial(ctx, binding, plaintext)
	if err == nil && c.sealed != nil {
		c.sealed(ctx)
	}

	return sealed, err
}

// requireZeroed checks that the custodian opened a share and that every
// share it opened is zeroed. It names no byte.
func (c *switchCustody) requireZeroed(t *testing.T) {
	t.Helper()

	c.mu.Lock()
	defer c.mu.Unlock()

	require.NotEmpty(t, c.opened, "no share was opened")

	for index, share := range c.opened {
		require.False(t, slices.ContainsFunc(share.Bytes(), func(b byte) bool { return b != 0 }),
			"opened share %d is not zeroed", index)
	}
}

// watching composes party's switch with its custodian watched by custody.
func (s switching) watching(
	t *testing.T, party *transfertest.Party, custody *switchCustody,
) *transferservice.Switches {
	t.Helper()

	params := s.world.SwitchesParams(t, party)
	custody.Custody = params.Custody
	params.Custody = custody

	return transfertest.ComposeSwitches(t, params)
}

// resealShare seals party's attested share of the world's account again,
// as its owner: the same share under a fresh seal, so its bytes and their
// hash change. The opened share is zeroed.
func (s switching) resealShare(ctx context.Context, t *testing.T, party *transfertest.Party) {
	t.Helper()

	share, found, err := postgres.NewTransferRepo(party.Owner).Restored(ctx, s.world.Account.ID)
	require.NoError(t, err)
	require.True(t, found)

	binding := domainsigner.MaterialBinding{
		AccountID: share.AccountID, KeyEpoch: share.KeyEpoch, Suite: protocol.Suite(share.Suite),
		BackendVersion: share.BackendVersion,
	}

	plaintext, err := party.Custodian.Material().Open(ctx, binding, share.Sealed)
	defer plaintext.Zero()

	require.NoError(t, err)

	resealed, err := party.Custodian.Material().Seal(ctx, binding, plaintext)
	require.NoError(t, err)

	plaintext.Zero()

	encoded := resealed.Encode()
	_, err = party.Database.Owner.Exec(ctx,
		"UPDATE restored_shares SET sealed_bytes = $2, sealed_hash = $3 WHERE account_id = $1",
		s.world.Account.ID.UUID(), encoded, artifact.Hash(encoded))
	require.NoError(t, err)
}

// The unit judges the source again: a share the owner sealed again between
// the switch's reseal and its unit is not the one the reseal was made from,
// so the unit drops the reseal, writes nothing and answers not_yet. The
// next delivery switches from the share as it stands.
func TestTheSwitchDropsAResealOfAMovedSource(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New
	before := switchRows(t, party)

	custody := &switchCustody{}
	custody.sealed = func(ctx context.Context) { made.resealShare(ctx, t, party) }

	requireSwitchSilent(t, made.takeWith(t, made.watching(t, party, custody), made.final),
		transfer.SwitchOutcomeNotYet)
	requireRowsBut(t, before, switchRows(t, party), "restored_shares")

	_, found := made.heldRow(t, party)
	require.False(t, found, "the dropped reseal wrote an account row")

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)
}

// Two deliveries of one final certificate at once, as the control lane and a
// backup round deliver it, both judge it before either stores: the first
// unit switches, the second finds the certificate row under its locks and
// answers it as stored. One state and one event are written.
func TestTwoDeliveriesOfOneFinalSwitchOnce(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New

	var arrived sync.WaitGroup

	arrived.Add(2)

	barrier := func(ctx context.Context) {
		arrived.Done()

		done := make(chan struct{})
		go func() { arrived.Wait(); close(done) }()

		select {
		case <-done:
		case <-ctx.Done():
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	outcomes := make(chan transfer.Switched, 2)

	for range 2 {
		switches := made.watching(t, party, &switchCustody{sealed: barrier})

		go func() {
			switched, err := switches.Take(ctx, made.world.Account.ID, frameOf(made.final))
			if err != nil {
				switched = transfer.Switched{Outcome: "", Acceptance: nil, Refusal: nil}
			}

			outcomes <- switched
		}()
	}

	first, second := <-outcomes, <-outcomes
	answered := []transfer.SwitchOutcome{first.Outcome, second.Outcome}
	require.ElementsMatch(t, []transfer.SwitchOutcome{transfer.SwitchOutcomeSwitched, transfer.SwitchOutcomeStored},
		answered)
	require.Equal(t, made.ownIn(t, party), first.Acceptance)
	require.Equal(t, made.ownIn(t, party), second.Acceptance)

	made.requireOnTheFinal(t, party)
	require.Equal(t, 1, count(t, party, "SELECT count(*) FROM key_material WHERE key_epoch = 1"))
}

// A final certificate whose predecessor the node's history does not hold
// cannot be judged yet: not_yet, and nothing is stored.
func TestAFinalWithoutItsPredecessorIsNotYet(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	_, err := party.Database.Owner.Exec(t.Context(),
		"DELETE FROM account_history WHERE account_id = $1 AND certificate_hash = $2",
		made.world.Account.ID.UUID(), made.world.Account.Certificate.Hash())
	require.NoError(t, err)

	before := switchRows(t, party)

	requireSwitchSilent(t, made.take(t, party), transfer.SwitchOutcomeNotYet)
	require.Equal(t, before, switchRows(t, party))
}

// A node seated in the vault's current final version but not in the final
// certificate's version keeps the certificate as history and answers
// nothing.
func TestAFinalOfAVersionWithoutTheNodesSeatIsHistory(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	joiner := made.world.Replace(t, made.restoration.Kept[1])

	requireSwitchSilent(t, made.take(t, joiner), transfer.SwitchOutcomeHistory)

	_, found, err := postgres.NewHistoryRepo(joiner.Owner).ByHash(t.Context(), made.world.Account.ID, made.final.Hash())
	require.NoError(t, err)
	require.True(t, found, "the final certificate is not in the history")
	require.Zero(t, count(t, joiner, "SELECT count(*) FROM accounts"))
}

// A node seated in the final certificate's version that holds no account
// row and no attested share has nothing to carry into the state: it keeps
// the certificate as history and answers nothing.
func TestAFinalWithoutASourceIsHistory(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New

	_, err := party.Database.Owner.Exec(t.Context(), "DELETE FROM restored_shares")
	require.NoError(t, err)

	requireSwitchSilent(t, made.take(t, party), transfer.SwitchOutcomeHistory)

	_, found, err := postgres.NewHistoryRepo(party.Owner).ByHash(t.Context(), made.world.Account.ID, made.final.Hash())
	require.NoError(t, err)
	require.True(t, found, "the final certificate is not in the history")
	require.Zero(t, count(t, party, "SELECT count(*) FROM accounts"))
	require.Zero(t, switchedEvents(t, party))
}

// raiseMark sets party's acceptance row of the world's account to keyEpoch
// under another certificate, as an acceptance of a later draft stands.
func (s switching) raiseMark(t *testing.T, party *transfertest.Party, keyEpoch uint64) {
	t.Helper()

	_, err := party.Database.Owner.Exec(t.Context(),
		"UPDATE account_acceptances SET key_epoch = $2, certificate_hash = $3 WHERE account_id = $1",
		s.world.Account.ID.UUID(), int64(keyEpoch), "sha256:"+hexOf("c"))
	require.NoError(t, err)
}

// A draft the node accepted and then gave up for a later one, which
// completes after the node signed the later acceptance, still switches the
// node: the final carries the node's own valid acceptance and is above its
// state. The acceptance row stays at the later draft.
func TestAGivenUpDraftThatCompletesLateIsTakenAfterALaterAcceptance(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	made.raiseMark(t, party, made.final.KeyEpoch+1)
	mark := made.storedAcceptanceOf(t, party)

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)
	require.Equal(t, mark, made.storedAcceptanceOf(t, party), "the switch moved a later acceptance")
}

// The unit judges the acceptance row again under its lock. Changed by the
// owner between the first look and the unit: one at the final's key epoch
// that names another certificate is certificate_conflict and nothing is
// written; with none, the switch runs and the row is raised to the final's
// key epoch with the node's own acceptance. The count of acceptances is
// unchanged either way.
func TestTheSwitchJudgesTheAcceptanceRowAgain(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change string
		judge  func(t *testing.T, made switching, party *transfertest.Party, switched transfer.Switched,
			before map[string][]string)
	}{
		"another certificate at the key epoch": {
			change: "UPDATE account_acceptances SET certificate_hash = 'sha256:" + hexOf("d") + "' WHERE account_id = $1",
			judge: func(t *testing.T, _ switching, party *transfertest.Party, switched transfer.Switched,
				before map[string][]string,
			) {
				t.Helper()

				requireSwitchRefused(t, switched, transfer.ReasonCertificateConflict)
				requireRowsBut(t, before, switchRows(t, party), "account_acceptances")
			},
		},
		"no acceptance row": {
			change: "DELETE FROM account_acceptances WHERE account_id = $1",
			judge: func(t *testing.T, made switching, party *transfertest.Party, switched transfer.Switched,
				_ map[string][]string,
			) {
				t.Helper()

				requireSwitched(t, switched, made.ownIn(t, party))
				made.requireOnTheFinal(t, party)

				mark := made.storedAcceptanceOf(t, party)
				require.Equal(t, made.final.KeyEpoch, mark.KeyEpoch)
				require.Equal(t, made.final.Hash(), mark.CertificateHash)
				require.Equal(t, made.ownIn(t, party), mark.Bytes)
				require.Equal(t, made.world.VaultID(), mark.VaultID)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := newSwitching(t)
			party := made.kept
			counted, ends, held := made.acceptanceCount(t, party)
			require.True(t, held)

			before := switchRows(t, party)
			custody := &switchCustody{}
			custody.sealed = func(ctx context.Context) {
				_, err := party.Database.Owner.Exec(ctx, test.change, made.world.Account.ID.UUID())
				require.NoError(t, err)
			}

			switched := made.takeWith(t, made.watching(t, party, custody), made.final)
			test.judge(t, made, party, switched, before)

			after, afterEnds, held := made.acceptanceCount(t, party)
			require.True(t, held)
			require.Equal(t, counted, after, "the switch took from the count of acceptances")
			require.True(t, ends.Equal(afterEnds))
		})
	}
}

// foreignVault stores on party a vault of its own and others, accepted by
// its managers, and returns it.
func foreignVault(t *testing.T, party *transfertest.Party) ids.VaultID {
	t.Helper()

	parties := append([]backuptest.Party{party.Party}, backuptest.NewParties(t, 2)...)
	slices.SortFunc(parties, func(a, b backuptest.Party) int {
		left, right := a.ID.UUID(), b.ID.UUID()

		return slices.Compare(left[:], right[:])
	})

	version := backuptest.FirstVersionV2(t, parties, backuptest.AnyTwo(parties))
	backuptest.StoreAccepted(t, party.Database, party.Party, version)

	return ids.VaultID(version.VaultID)
}

// holdAs stores, as party's owner, an account row of the world's account at
// key epoch 0 in vaultID with its first epoch, provisioning, and moves the
// row to state.
func (s switching) holdAs(t *testing.T, party *transfertest.Party, vaultID ids.VaultID, state account.State) {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Millisecond)

	row, err := account.NewAccount(vaultID, s.world.Account.Manifest, now)
	require.NoError(t, err)

	require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, createErr := postgres.NewAccountRepo(party.Owner).Create(ctx, row, &account.Epoch{
			AccountID: row.AccountID, KeyEpoch: 0, State: account.EpochStatePreparing, CreatedAt: now, UpdatedAt: now,
		})

		return createErr
	}))

	if state == account.StateFailed {
		require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
			_, closeErr := postgres.NewEpochRepo(party.Owner).Close(ctx, row.AccountID, "account.closed", now)

			return closeErr
		}))

		_, err = party.Database.Owner.Exec(t.Context(),
			"UPDATE accounts SET state = 'failed', failure_code = 'account.closed' WHERE account_id = $1",
			row.AccountID.UUID())
		require.NoError(t, err)
	}
}

// The switch cannot move an account row to another vault, and every unit of
// the account locks one vault row: a failed account row of the account in
// another vault, and an acceptance row of another vault, are each
// certificate_conflict, and nothing is written.
func TestTheSwitchRefusesARowOfAnotherVault(t *testing.T) {
	t.Parallel()

	t.Run("an account row", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.restoration.New
		made.holdAs(t, party, foreignVault(t, party), account.StateFailed)

		before := switchRows(t, party)

		requireSwitchRefused(t, made.take(t, party), transfer.ReasonCertificateConflict)
		require.Equal(t, before, switchRows(t, party))
	})

	t.Run("an acceptance row", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.restoration.New

		_, err := party.Database.Owner.Exec(t.Context(),
			"UPDATE account_acceptances SET vault_id = $2 WHERE account_id = $1",
			made.world.Account.ID.UUID(), foreignVault(t, party).UUID())
		require.NoError(t, err)

		before := switchRows(t, party)

		requireSwitchRefused(t, made.take(t, party), transfer.ReasonCertificateConflict)
		require.Equal(t, before, switchRows(t, party))
	})
}

// A failed account row of a key generation the hub abandoned is rewritten in
// place by a transfer that makes the node a seat's new holder: active at the
// final's key epoch, its failure code gone, its rows of key epoch 0 kept.
func TestAFailedRowIsRevivedByTheSwitch(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New
	made.holdAs(t, party, made.world.VaultID(), account.StateFailed)

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)
	require.Equal(t, map[int64]account.EpochState{0: account.EpochStateFailed, 1: account.EpochStateActive},
		made.epochStates(t, party))
	require.Equal(t, 1, count(t, party, "SELECT count(*) FROM accounts"))
}

// provisioning stores on party a provisioning row of the world's account at
// key epoch 0 in the world's vault, with a pending share of a key
// generation that never finished, and a ceremony attempt of it; it returns
// the attempt.
func (s switching) provisioning(t *testing.T, party *transfertest.Party) ids.AttemptID {
	t.Helper()

	s.holdAs(t, party, s.world.VaultID(), account.StateProvisioning)

	now := time.Now().UTC().Truncate(time.Millisecond)
	sealed := []byte("a sealed share of an unfinished key generation")
	accountID := s.world.Account.ID

	_, err := postgres.NewMaterialRepo(party.Owner).Insert(t.Context(), &account.Material{
		AccountID: accountID, KeyEpoch: 0, State: account.MaterialStatePending, SealedBytes: sealed,
		SealedHash: artifact.Hash(sealed), PublicKey: s.world.Account.Certificate.PublicKey,
		Suite:          s.world.Account.Manifest.Protocol.Suite,
		BackendVersion: s.world.Account.Manifest.Protocol.BackendVersion, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)

	return s.ceremonyAttempt(t, party)
}

// ceremonyAttempt stores on party a pending key generation attempt of the
// world's account at key epoch 0 and returns it.
func (s switching) ceremonyAttempt(t *testing.T, party *transfertest.Party) ids.AttemptID {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Millisecond)
	attemptID := newAttemptID()
	request := []byte("a key generation request " + attemptID.String())

	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID: attemptID, AccountID: s.world.Account.ID, KeyEpoch: 0, Kind: account.AttemptKindDKG,
		RequestBytes: request, RequestHash: artifact.Hash(request), ExpiresAt: now.Add(time.Hour),
	}, now)
	require.NoError(t, err)

	inserted, err := postgres.NewCeremonyAttemptRepo(party.Owner).Insert(t.Context(), attempt)
	require.NoError(t, err)
	require.True(t, inserted)

	return attemptID
}

// ceremonies are party's ceremonies of its own key generations, over its
// database under the signer process's role.
func ceremonies(party *transfertest.Party) *accountservice.Ceremonies {
	handle := party.Worker

	return accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      postgres.NewManager(handle),
		Outermost:    postgres.NewManager(handle),
		Vaults:       postgres.NewVaultRepo(handle),
		Acceptances:  postgres.NewAcceptanceRepo(handle),
		Accounts:     postgres.NewAccountRepo(handle),
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     postgres.NewCeremonyAttemptRepo(handle),
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle),
		Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(handle), party.Custodian),
		Identity:     party.Custodian,
		SelfTests:    postgres.NewSelfTestRepo(handle),
		LeftBehind:   postgres.NewTransactionRepo(handle),
		Now:          func() time.Time { return time.Now().UTC() },
	})
}

// A provisioning row of the node's own key generation, with a pending share,
// is closed and replaced: the switch fails its epoch 0 with the closure's
// code and abandons the share, then rewrites the row onto the final. The
// abandoned generation's later activation changes nothing, and a late
// draft of it at key epoch 0 is refused below the mark.
func TestAProvisioningRowIsClosedAndReplaced(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New
	made.provisioning(t, party)

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)

	epoch, found, err := postgres.NewEpochRepo(party.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), made.world.Account.ID, 0)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.EpochStateFailed, epoch.State)
	require.Equal(t, null.From(transactiondomain.ReasonKeyEpochChanged), epoch.FailureCode)
	require.Equal(t, account.MaterialStateAbandoned, made.materialStates(t, party)[0])

	before := switchRows(t, party)
	generation := ceremonies(party)

	require.NoError(t, generation.Activate(t.Context(), accountservice.Activation{
		AccountID: made.world.Account.ID, KeyEpoch: 0, CertificateHash: made.world.Account.Certificate.Hash(),
		PublicKey: made.world.Account.Certificate.PublicKey, Address: made.world.Account.Certificate.Address,
	}))
	require.Equal(t, before, switchRows(t, party), "the abandoned key generation's activation changed a row")

	_, err = generation.Accept(t.Context(), accountservice.Certification{
		AccountID: made.world.Account.ID, KeyEpoch: 0, AccountManifestHash: made.world.Account.Manifest.Hash(),
		CertificateBytes: made.world.Account.Certificate.Canonical(),
		CertificateHash:  made.world.Account.Certificate.Hash(),
	})
	require.ErrorIs(t, err, errorz.AccountCertificateConflict, "a late draft below the mark was not refused")
	require.Equal(t, before, switchRows(t, party), "the late draft changed a row")
}

// After a provisioning row was switched, the abandoned key generation's
// attempt failing, then one expiring, and the hub's closure of the account
// each leave the account active on the final with its rows as they were.
func TestACreationsLateFailureLeavesTheSwitchedRowAlone(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New
	failing := made.provisioning(t, party)

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))

	held, _ := made.heldRow(t, party)
	generation := ceremonies(party)

	_, err := generation.Fail(t.Context(), failing, account.AttemptStateFailed, "KEY_GENERATION_FAILED")
	require.NoError(t, err)
	made.requireSameState(t, party, held)

	_, err = generation.Fail(t.Context(), made.ceremonyAttempt(t, party), account.AttemptStateExpired,
		account.ReasonAttemptExpired)
	require.NoError(t, err)
	made.requireSameState(t, party, held)

	lifecycle := accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:     postgres.NewManager(party.Worker),
		Accounts:    postgres.NewAccountRepo(party.Worker),
		Vaults:      postgres.NewVaultVersionRepo(party.Worker),
		Settings:    postgres.NewSettingsRepo(party.Worker),
		Auditor:     auditservice.NewChain(postgres.NewAuditEventRepo(party.Worker), party.Custodian),
		Materials:   postgres.NewMaterialRepo(party.Worker),
		Epochs:      postgres.NewEpochRepo(party.Worker),
		Descriptors: party.Backend,
		Now:         func() time.Time { return time.Now().UTC() },
	})

	closure, err := lifecycle.Close(t.Context(), made.world.Account.ID, made.world.Account.Manifest.Hash(),
		"account.closed")
	require.Error(t, err, "the closure of an active account was not refused: %+v", closure)
	made.requireSameState(t, party, held)
}

// requireSameState checks that party's account row is held and that its
// epoch and share at the final's key epoch are active.
func (s switching) requireSameState(t *testing.T, party *transfertest.Party, held *account.Account) {
	t.Helper()

	now, found := s.heldRow(t, party)
	require.True(t, found)
	require.Equal(t, held, now, "the account row moved")
	require.Equal(t, account.EpochStateActive, s.epochStates(t, party)[held.KeyEpoch])
	require.Equal(t, account.MaterialStateActive, s.materialStates(t, party)[held.KeyEpoch])
}

// The switch counts no account against the limit: a node at its limit
// switches as a seat's new holder.
func TestTheSwitchIsNeverRefusedForTheLimit(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.restoration.New

	counted, err := postgres.NewAccountRepo(party.Owner).CountNonterminal(t.Context())
	require.NoError(t, err)
	made.world.Settle(t, party, int(counted))

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)
}

// The switch signs nothing and takes nothing from the count of acceptances:
// with the count at its cap, the final whose acceptance the node signed
// before switches it, and the count stays as it was.
func TestTheSwitchTakesAFinalAtTheAcceptanceCap(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	ends := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	made.setAcceptanceCount(t, party, account.MaxAcceptancesPerCount, ends)

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)

	counted, afterEnds, held := made.acceptanceCount(t, party)
	require.True(t, held)
	require.Equal(t, account.MaxAcceptancesPerCount, counted)
	require.True(t, ends.Equal(afterEnds))
}

// A kept holder whose cached own public share is not the one the final
// certificate names for its seat switches nothing: share_mismatch, and
// nothing is written.
func TestAShareThatIsNotTheAttestedOneSwitchesNothing(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	require.Equal(t, 1, count(t, party, "SELECT count(*) FROM own_public_shares"),
		"the kept holder cached no own public share")

	_, err := party.Database.Owner.Exec(t.Context(), "UPDATE own_public_shares SET own_public_share = $1",
		made.seatShare(t, made.restoration.New))
	require.NoError(t, err)

	before := switchRows(t, party)

	requireSwitchRefused(t, made.take(t, party), transfer.ReasonShareMismatch)
	require.Equal(t, before, switchRows(t, party))
}

// transactions composes party's transaction ingress and signing attempts
// over its database under the signer process's role.
func transactions(party *transfertest.Party) *transactionservice.Announcements {
	return transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  postgres.NewManager(party.Worker),
		Repo:     postgres.NewTransactionRepo(party.Worker),
		Attempts: postgres.NewCeremonyAttemptRepo(party.Worker),
		Accounts: postgres.NewAccountRepo(party.Worker),
		Chains:   transfertest.Chains(),
		Identity: party.Custodian,
		Auditor:  auditservice.NewChain(postgres.NewAuditEventRepo(party.Worker), party.Custodian),
		Now:      func() time.Time { return time.Now().UTC() },
	})
}

// intentOf is a fresh intent of the world's account at key epoch 0, as the
// hub announces it.
func (s switching) intentOf(t *testing.T) *transactiondomain.Transaction {
	t.Helper()

	intent := faketransaction.Intent()
	intent.AccountID = s.world.Account.ID.UUID()
	intent.AccountManifestHash = s.world.Account.Manifest.Hash()
	intent.KeyEpoch = 0
	require.NoError(t, intent.Validate())

	now := time.Now().UTC()

	return &transactiondomain.Transaction{
		IntentID: ids.IntentID(intent.IntentID), AccountID: s.world.Account.ID, KeyEpoch: 0, Kind: intent.Kind,
		ChainGID: intent.ChainGID, State: transactiondomain.StatePendingDecision,
		IntentBytes: intent.Canonical(), IntentHash: intent.Hash(),
		View:     transactiondomain.StoredView{Kind: intent.Kind, Form: "", Digests: nil, Body: nil},
		Decision: nil, SigningAttemptID: ids.AttemptID{}, Result: nil,
		FailureCode: null.Null[string]{}, FailureDetail: null.Null[string]{},
		ReceivedAt: now, ExpiresAt: time.UnixMilli(intent.ExpiresAtUnixMs).UTC(), CreatedAt: now, UpdatedAt: now,
	}
}

// transactionIn stores on party a transaction of the world's account at key
// epoch 0 through its ingress and moves it to state: approved by its
// managers, and past approved signing under an attempt the node adopted and
// began, which then ends in attemptState when it is terminal.
func (s switching) transactionIn(
	t *testing.T, party *transfertest.Party, state transactiondomain.State, attemptState account.AttemptState,
) *transactiondomain.Transaction {
	t.Helper()

	candidate := s.intentOf(t)
	service := transactions(party)

	stored, err := service.Announce(t.Context(), candidate)
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StatePendingDecision, stored.State)

	if state == transactiondomain.StatePendingDecision {
		return stored
	}

	s.approve(t, party, stored)

	if state == transactiondomain.StateApproved {
		return s.transactionOf(t, party, stored.IntentID)
	}

	attemptID := s.adopt(t, party, stored.IntentID)
	require.NoError(t, service.BeginSigning(t.Context(), attemptID))

	switch {
	case state == transactiondomain.StateParticipationCompleted:
		require.NoError(t, service.CompleteParticipation(t.Context(), stored.IntentID, attemptID))
	case attemptState.Terminal():
		recorded, failErr := service.FailSigning(t.Context(), attemptID, attemptState, "SIGNING_FAILED")
		require.NoError(t, failErr)
		require.True(t, recorded)
	default:
		// A signing transaction under a running attempt stays as it is.
	}

	value := s.transactionOf(t, party, stored.IntentID)
	require.Equal(t, state, value.State)

	return value
}

// approve stores, as party's owner, its managers' approval of stored,
// signed with party's API custodian.
func (s switching) approve(t *testing.T, party *transfertest.Party, stored *transactiondomain.Transaction) {
	t.Helper()

	decided := time.Now().UTC().Truncate(time.Millisecond)
	approval := artifacts.TransactionApproval{
		Version: artifacts.ApprovalVersion, SignerID: party.ID.UUID(), AccountID: stored.AccountID.UUID(),
		IntentID: stored.IntentID.UUID(), IntentHash: stored.IntentHash,
		AccountManifestHash: s.world.Account.Manifest.Hash(), KeyEpoch: uint64(stored.KeyEpoch),
		Decision: artifacts.DecisionAccepted, DecidedAtUnixMs: decided.UnixMilli(), IdentitySignature: nil,
	}
	require.NoError(t, approval.Validate())

	canonical := approval.Canonical()
	signature, err := party.SignTransactionApproval(t.Context(), canonical)
	require.NoError(t, err)

	encoded := artifact.Signed{Canonical: canonical, IdentitySignature: signature}.Encode()

	approved := stored.Clone()
	approved.State = transactiondomain.StateApproved
	approved.Decision = &transactiondomain.StoredDecision{
		Decision: transactiondomain.DecisionApproved, Source: transactiondomain.DecisionSourceManager,
		ArtifactBytes: encoded, ArtifactHash: artifact.Hash(encoded), DecidedAt: decided,
	}
	approved.UpdatedAt = decided

	require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
		affected, err := postgres.NewTransactionRepo(party.Owner).UpdateDecision(ctx, approved)
		if err == nil && affected != 1 {
			err = errUnexpectedOutcome
		}

		return err
	}))
}

// adopt has party adopt a fresh signing attempt of the approved transaction
// with intentID and returns it.
func (s switching) adopt(t *testing.T, party *transfertest.Party, intentID ids.IntentID) ids.AttemptID {
	t.Helper()

	attemptID := newAttemptID()
	request := []byte("a signing request " + attemptID.String())

	_, err := transactions(party).AdoptSigning(t.Context(), s.adoption(intentID, attemptID, request))
	require.NoError(t, err)

	return attemptID
}

// adoption is the hub's attempt to sign the transaction with intentID.
func (switching) adoption(
	intentID ids.IntentID, attemptID ids.AttemptID, request []byte,
) transactionservice.AdoptionDTO {
	return transactionservice.AdoptionDTO{
		IntentID: intentID, AttemptID: attemptID, RequestBytes: request, RequestHash: artifact.Hash(request),
		ExpiresAt: time.Now().UTC().Add(time.Hour), LiveDeadline: nil,
	}
}

// transactionOf reads party's transaction with intentID.
func (switching) transactionOf(
	t *testing.T, party *transfertest.Party, intentID ids.IntentID,
) *transactiondomain.Transaction {
	t.Helper()

	stored, found, err := postgres.NewTransactionRepo(party.Owner).GetByIntentID(t.Context(), intentID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

// The switch closes the node's own transactions of the previous state that
// can no longer sign: undecided and approved ones, and signing ones whose
// attempt ended without success, fail with account.key_epoch_changed. A
// signing one whose attempt is live, and a completed participation, stay.
// The intent of a transaction it closed undecided, announced again, is
// answered from its row and not as an ingress refusal.
func TestTheSwitchClosesTheNodesOpenTransactionsOfThePreviousState(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	undecided := made.transactionIn(t, party, transactiondomain.StatePendingDecision, "")
	approved := made.transactionIn(t, party, transactiondomain.StateApproved, "")
	ended := made.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateFailed)
	live := made.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateRunning)
	participated := made.transactionIn(t, party, transactiondomain.StateParticipationCompleted, "")

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))

	for name, value := range map[string]*transactiondomain.Transaction{
		"undecided": undecided, "approved": approved, "signing under an ended attempt": ended,
	} {
		stored := made.transactionOf(t, party, value.IntentID)
		require.Equal(t, transactiondomain.StateFailed, stored.State, "%s", name)
		require.Equal(t, null.From(transactiondomain.ReasonKeyEpochChanged), stored.FailureCode, "%s", name)
		require.Equal(t, value.Decision, stored.Decision, "%s: the closure changed the decision", name)
		require.Equal(t, value.SigningAttemptID, stored.SigningAttemptID, "%s: the closure changed the attempt", name)
	}

	require.Equal(t, transactiondomain.StateSigning, made.transactionOf(t, party, live.IntentID).State)
	require.Equal(t, transactiondomain.StateParticipationCompleted,
		made.transactionOf(t, party, participated.IntentID).State)

	again, err := transactions(party).Announce(t.Context(), made.intentAgain(t, party, undecided.IntentID))
	require.NoError(t, err, "a transaction the switch closed was answered as refused at ingress")
	require.Equal(t, transactiondomain.StateFailed, again.State)
	require.False(t, again.RefusedAtIngress())
}

// intentAgain is the intent of party's transaction with intentID as the hub
// announces it again.
func (s switching) intentAgain(
	t *testing.T, party *transfertest.Party, intentID ids.IntentID,
) *transactiondomain.Transaction {
	t.Helper()

	stored := s.transactionOf(t, party, intentID)
	candidate := stored.Clone()
	candidate.State = transactiondomain.StatePendingDecision
	candidate.Decision, candidate.FailureCode, candidate.FailureDetail = nil, null.Null[string]{}, null.Null[string]{}

	return candidate
}

// lyingLibrary is the MPC library with an own public share that is never
// the share's.
type lyingLibrary struct {
	transferservice.Library

	share []byte
}

func (l lyingLibrary) OwnPublicShare(context.Context, mpc.Material) ([]byte, error) {
	return l.share, nil
}

// Every share the switch opens is zeroed, whatever the outcome: after a
// switch, after a refusal on the share the library reads once the share is
// opened, and after a reseal the unit drops.
func TestThePlaintextIsZeroedOnEveryPath(t *testing.T) {
	t.Parallel()

	t.Run("switched", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.restoration.New
		custody := &switchCustody{}

		requireSwitched(t, made.takeWith(t, made.watching(t, party, custody), made.final),
			made.ownIn(t, party))
		custody.requireZeroed(t)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.kept

		_, err := party.Database.Owner.Exec(t.Context(), "DELETE FROM own_public_shares")
		require.NoError(t, err)

		custody := &switchCustody{}
		params := made.world.SwitchesParams(t, party)
		custody.Custody = params.Custody
		params.Custody = custody
		params.Library = lyingLibrary{Library: params.Library, share: made.seatShare(t, made.restoration.New)}

		requireSwitchRefused(t, made.takeWith(t, transfertest.ComposeSwitches(t, params), made.final),
			transfer.ReasonShareMismatch)
		custody.requireZeroed(t)
	})

	t.Run("not yet", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.restoration.New
		custody := &switchCustody{}
		custody.sealed = func(ctx context.Context) { made.resealShare(ctx, t, party) }

		requireSwitchSilent(t, made.takeWith(t, made.watching(t, party, custody), made.final),
			transfer.SwitchOutcomeNotYet)
		custody.requireZeroed(t)
	})
}

// A restart has nothing of a switch to repair: the reconciliation of native
// state and the quarantine of pending shares leave the switched account, its
// epoch and its share at the final's key epoch as they were.
func TestRestartLeavesASwitchedAccountAlone(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	requireSwitched(t, made.take(t, party), made.ownIn(t, party))

	before := switchRows(t, party)
	restart := restartCeremonies(party.Worker, party.Custodian)

	require.NoError(t, restart.ReconcileNativeState(t.Context()))
	require.NoError(t, restart.QuarantinePendingMaterial(t.Context()))
	require.Equal(t, before, switchRows(t, party))
	made.requireOnTheFinal(t, party)
}

// countingLibrary counts the own public shares the library reads.
type countingLibrary struct {
	transferservice.Library

	mu    sync.Mutex
	reads int
}

func (l *countingLibrary) OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error) {
	l.mu.Lock()
	l.reads++
	l.mu.Unlock()

	return l.Library.OwnPublicShare(ctx, material)
}

// A kept holder with no cached own public share reads it from the share it
// opens, finds it to be the one the final certificate names for its seat,
// and switches: the share sealed again under the final's key epoch is the
// one it compared.
func TestAKeptHolderWithNoCachedShareReadsItFromTheShare(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	_, err := party.Database.Owner.Exec(t.Context(), "DELETE FROM own_public_shares")
	require.NoError(t, err)

	params := made.world.SwitchesParams(t, party)
	library := &countingLibrary{Library: params.Library, mu: sync.Mutex{}, reads: 0}
	params.Library = library

	requireSwitched(t, made.takeWith(t, transfertest.ComposeSwitches(t, params), made.final), made.ownIn(t, party))
	made.requireOnTheFinal(t, party)
	require.Equal(t, 1, library.reads, "the share's own public share was not read once")

	material, found, err := postgres.NewMaterialRepo(party.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), made.world.Account.ID, int64(made.final.KeyEpoch))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, made.seatShare(t, party), openedOwnShare(t, party, material),
		"the share sealed under the final's key epoch is not the one compared")
}

// A kept holder whose active share answers another key than the final
// certificate's has no share of the certificate's state: certificate_invalid,
// and nothing is written.
func TestAShareOfAnotherKeySwitchesNothing(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	other := bytes.Clone(made.final.PublicKey)
	other[len(other)-1] ^= 0x01

	_, err := party.Database.Owner.Exec(t.Context(),
		"UPDATE key_material SET public_key = $2 WHERE account_id = $1 AND key_epoch = 0",
		made.world.Account.ID.UUID(), other)
	require.NoError(t, err)

	before := switchRows(t, party)

	requireSwitchRefused(t, made.take(t, party), transfer.ReasonCertificateInvalid)
	require.Equal(t, before, switchRows(t, party))
}

// The unit judges the acceptance row it reads under its lock, not the one
// the first look read: a mark above the final's key epoch at the first look,
// moved by the owner to the final's key epoch under another certificate
// before the unit, is certificate_conflict, and nothing is written.
func TestTheUnitJudgesAMarkThatMovedFromAboveTheKeyEpoch(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	made.raiseMark(t, party, made.final.KeyEpoch+1)

	before := switchRows(t, party)
	custody := &switchCustody{}
	custody.sealed = func(ctx context.Context) {
		_, err := party.Database.Owner.Exec(ctx,
			"UPDATE account_acceptances SET key_epoch = $2, certificate_hash = $3 WHERE account_id = $1",
			made.world.Account.ID.UUID(), int64(made.final.KeyEpoch), "sha256:"+hexOf("e"))
		require.NoError(t, err)
	}

	requireSwitchRefused(t, made.takeWith(t, made.watching(t, party, custody), made.final),
		transfer.ReasonCertificateConflict)
	requireRowsBut(t, before, switchRows(t, party), "account_acceptances")
}
