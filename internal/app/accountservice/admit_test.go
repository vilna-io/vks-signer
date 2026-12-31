package accountservice_test

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The admission ladder, in the order the brief states it: the vault hash must
// resolve to a vault this signer ACCEPTED, the suite must be one this build
// runs ceremonies for, and the ceiling must have room. Each test pins one
// rung, so a gate that silently stops firing fails its own test by name.

// admitHarness is the admission path over fakes: the ladder's decisions do
// not depend on storage, only on what each port answers.
type admitHarness struct {
	service  *accountservice.Lifecycle
	vaults   *admitVaults
	settings *admitSettings
	accounts *admitAccounts
	auditor  *admitAuditor
}

func newAdmitHarness(vaultState vault.State, ceiling int64, descriptors ...mpc.Descriptor) *admitHarness {
	harness := &admitHarness{
		vaults:   &admitVaults{},
		settings: &admitSettings{settings: &domainsettings.Settings{MaxAccounts: int(ceiling)}},
		accounts: &admitAccounts{stored: map[ids.AccountID]*account.Account{}},
		auditor:  &admitAuditor{},
	}

	roster := descriptors
	if roster == nil {
		roster = []mpc.Descriptor{{
			Suite:   protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:  protocol.SchemeECDSAMPC,
			Curve:   protocol.CurveSecp256k1,
			Backend: "cb-mpc-go",
			Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		}}
	}

	harness.vaults.vault = admittedVault(statelessVaultHash(vaultState), vaultState)

	harness.service = accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:     admitTestManager{},
		Accounts:    harness.accounts,
		Vaults:      harness.vaults,
		Settings:    harness.settings,
		Auditor:     harness.auditor,
		Descriptors: admitDescriptors(roster),
		Now:         liveNow,
	})

	return harness
}

// statelessVaultHash is a hash shape nothing resolves: the harness sets the
// real one per test, and this keeps the constructor's vault harmless until
// then.
func statelessVaultHash(state vault.State) string {
	return "sha256:" + repeatedDigit(state[0])
}

// admitVault answers the two reads the gate makes: the vault version behind
// the manifest's hash, here always the first version of the one vault row,
// and the vault's current final version, the first one unless current names
// a later one.
type admitVaults struct {
	vault   *vault.Vault
	current *vault.Version
	removed []vault.RemovedParticipant
}

func (v *admitVaults) VersionByHash(context.Context, string) (vault.Version, bool, error) {
	zero, _ := vault.VersionZero(v.vault)

	return zero, v.vault != nil, nil
}

// CurrentFinal reads the current final version as the repository does: the
// first version of an accepted vault whose chain reaches no further, the
// later version current names when it is final at the row's depth.
func (v *admitVaults) CurrentFinal(context.Context, ids.VaultID) (vault.Version, bool, error) {
	var none vault.Version

	zero, onChain := vault.VersionZero(v.vault)

	switch {
	case !onChain:
		return none, false, nil
	case v.vault.FinalSequence == 0:
		return zero, v.vault.State == vault.StateAccepted, nil
	case v.current != nil && v.current.Sequence == v.vault.FinalSequence && v.current.OnChain():
		return *v.current, true, nil
	default:
		return none, false, nil
	}
}

func (v *admitVaults) Membership(context.Context, ids.VaultID) (vault.Membership, bool, error) {
	if v.vault == nil {
		return "", false, nil
	}

	return v.vault.Membership, true, nil
}

func (v *admitVaults) RemovedParticipants(context.Context, ids.VaultID) ([]vault.RemovedParticipant, error) {
	return v.removed, nil
}

type admitSettings struct{ settings *domainsettings.Settings }

func (s *admitSettings) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return s.settings, s.settings != nil, nil
}

// GetLockBySingleton answers what Get does: the lock is a storage property, and the
// serialization it buys is proved against a real database in
// admit_live_test.go rather than pretended at here.
func (s *admitSettings) GetLockBySingleton(context.Context) (*domainsettings.Settings, bool, error) {
	return s.settings, s.settings != nil, nil
}

type admitAccounts struct {
	count  int64
	stored map[ids.AccountID]*account.Account
	epochs int
	// certified are the accounts the node stores a certificate of.
	certified map[ids.AccountID]bool
}

//nolint:revive // Two booleans of different meaning; the port names them (created, vaultHeld).
func (a *admitAccounts) Create(
	_ context.Context,
	value *account.Account,
	_ *account.Epoch,
) (bool, bool, error) {
	if _, exists := a.stored[value.AccountID]; exists {
		return false, false, nil
	}

	a.stored[value.AccountID] = value.Clone()
	a.epochs++

	return true, false, nil
}

func (a *admitAccounts) GetByAccountID(
	_ context.Context,
	accountID ids.AccountID,
) (*account.Account, bool, error) {
	return a.stored[accountID], a.stored[accountID] != nil, nil
}

func (a *admitAccounts) GetLockByAccountID(
	_ context.Context,
	accountID ids.AccountID,
) (*account.Account, bool, error) {
	return a.stored[accountID], a.stored[accountID] != nil, nil
}

func (a *admitAccounts) UpdateProjection(_ context.Context, value *account.Account) (int64, error) {
	a.stored[value.AccountID] = value.Clone()

	return 1, nil
}

func (*admitAccounts) SelectAll(context.Context, paging.PagerSQL) ([]*account.Account, error) {
	panic("admission lists nothing")
}

func (a *admitAccounts) Count(context.Context) (int64, error) { return a.count, nil }

func (a *admitAccounts) CountNonterminal(context.Context) (int64, error) { return a.count, nil }

func (a *admitAccounts) HasCertificate(_ context.Context, accountID ids.AccountID) (bool, error) {
	return a.certified[accountID], nil
}

// CountUnfinishedByVault counts what the index indexes: the vault's accounts
// still in PROVISIONING at key epoch zero.
func (a *admitAccounts) CountUnfinishedByVault(_ context.Context, vaultID ids.VaultID) (int64, error) {
	var unfinished int64

	for _, stored := range a.stored {
		if stored.VaultID == vaultID && stored.State == account.StateProvisioning && stored.KeyEpoch == 0 {
			unfinished++
		}
	}

	return unfinished, nil
}

type admitAuditRecord struct {
	subject     audit.Subject
	eventType   audit.EventType
	payloadHash string
}

type admitAuditor struct {
	events []admitAuditRecord
}

func (a *admitAuditor) Append(
	_ context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	_ time.Time,
) (*audit.Event, error) {
	a.events = append(a.events, admitAuditRecord{
		subject: subject, eventType: eventType, payloadHash: payloadHash,
	})

	return &audit.Event{}, nil
}

func (a *admitAuditor) AppendIfLatestDiffers(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return a.Append(ctx, subject, eventType, payloadHash, occurredAt)
}

type admitDescriptors []mpc.Descriptor

func (d admitDescriptors) Descriptors() []mpc.Descriptor { return d }

type admitTestManager struct{}

func (admitTestManager) Do(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (admitTestManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

// admittedVault is one vault row behind the manifest's own hash, its first
// version.
func admittedVault(manifestVaultHash string, state vault.State) *vault.Vault {
	return &vault.Vault{
		VaultID:   ids.VaultID(uuid.Must(uuid.NewV7())),
		State:     state,
		VaultHash: manifestVaultHash,
		Manifest: artifacts.VaultManifest{
			Version:      artifacts.VaultManifestVersion,
			Change:       artifacts.ChangeCreated,
			Participants: []artifacts.Participant{{SignerID: uuid.Must(uuid.NewV7())}},
		},
		Membership: vault.MembershipMember,
	}
}

// A manifest whose VaultHash resolves to nothing this signer holds is
// somebody else's account: the door names the vault, not the manifest.
func TestAdmitRefusesForeignVaultHash(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	harness.vaults.vault = nil
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.VaultNotFound)
	require.NotErrorIs(t, err, errorz.VaultStateInvalid, "the state gate fired before the vault was even found")

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")
	require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
}

// A vault the manager has not accepted — invited, rejected or expired — is
// not a foundation for an account: the consent is the whole point of the door.
func TestAdmitRefusesUnacceptedVault(t *testing.T) {
	t.Parallel()

	for _, state := range []vault.State{vault.StateInvited, vault.StateRejected, vault.StateExpired} {
		harness := newAdmitHarness(state, 1000)
		manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
		harness.vaults.vault = admittedVault(manifest.VaultHash, state)

		_, err := harness.service.Admit(t.Context(), manifest)
		require.ErrorIs(t, err, errorz.VaultStateInvalid, "state %s was admitted", state)
		require.ErrorContains(t, err, "is "+string(state)+", not accepted",
			"the refusal does not name the vault's own state")

		require.Empty(t, harness.accounts.stored, "a refused admission created an account")
		require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
	}
}

// A vault this signer joined through a later version is on its chain from
// its first version on, but this signer never took part in that first
// version: its current final version is the one it joined with, so an account
// naming the first version is refused as one naming any earlier version is.
func TestKeyGenerationUnderTheFirstVersionOfAJoinedVaultIsRefused(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateJoined, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateJoined)
	harness.vaults.vault.FinalSequence = 1
	harness.vaults.current = &vault.Version{
		VaultID: harness.vaults.vault.VaultID, VaultHash: "sha256:" + repeatedDigit('7'), Sequence: 1,
		Manifest: artifacts.VaultManifest{Version: artifacts.VaultManifestVersion}, Status: vault.VersionStatusFinal,
	}

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.ErrorContains(t, err, "not this signer's current one")

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")
	require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
}

// A vault this signer no longer holds a seat in takes no new account from it,
// even while its first version is still the current final one: the answer is
// the one an account naming a version that is not current gets.
func TestKeyGenerationInAVaultThisSignerWasReplacedInIsRefused(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)
	harness.vaults.vault.Membership = vault.MembershipReplaced

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.ErrorContains(t, err, "not this signer's current one")

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")
	require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
}

// An account whose version names a participant this signer knows was removed
// from the vault is refused before it takes the vault's key-generation slot,
// with the same answer.
func TestKeyGenerationNamingARemovedParticipantIsRefused(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)
	harness.vaults.removed = []vault.RemovedParticipant{{
		SignerID: ids.SignerID(harness.vaults.vault.Manifest.Participants[0].SignerID),
	}}

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.ErrorContains(t, err, "not this signer's current one")

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")
	require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
}

// The suite gate names this build, not the manifest: a suite this signer has
// no adapter for is refused even though the vault behind it is accepted.
func TestAdmitRefusesUnknownSuite(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000,
		mpc.Descriptor{
			Suite:   protocol.SuiteCBMPCSchnorrMPACv1,
			Scheme:  "schnorr_mpc",
			Curve:   protocol.CurveSecp256k1,
			Backend: "cb-mpc-go",
			Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		})
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.AccountSuiteUnsupported)

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")
	require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
}

// The ceiling counts accounts, not attempts: the third account under a
// ceiling of two is refused, the refusal is itself recorded, and nothing is
// created.
func TestAdmitRefusesBeyondMaxAccounts(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 2)
	harness.accounts.count = 2
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.SignerMaxAccountsReached)

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")

	require.Len(t, harness.auditor.events, 1, "the refusal left no evidence")
	require.Equal(t, audit.EventTypeAccountRefusedMaxAccounts, harness.auditor.events[0].eventType)
	require.Equal(t, manifest.Hash(), harness.auditor.events[0].payloadHash,
		"the refusal's payload is not the manifest it refused")
}

// The admitted account starts PROVISIONING beside its first PREPARING epoch,
// and the chain records the admission.
func TestAdmitWritesAccountCreatedAudit(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)

	admitted, err := harness.service.Admit(t.Context(), manifest)
	require.NoError(t, err)

	require.Equal(t, account.StateProvisioning, admitted.State)
	require.Equal(t, manifest.Suite, admitted.Suite)
	require.Equal(t, harness.vaults.vault.VaultID, admitted.VaultID)
	require.Equal(t, 1, harness.accounts.epochs, "admission wrote no first epoch")

	require.Len(t, harness.auditor.events, 1)
	require.Equal(t, audit.EventTypeAccountCreated, harness.auditor.events[0].eventType)
	require.Equal(t, manifest.Hash(), harness.auditor.events[0].payloadHash)
}

// A repeated announcement of the SAME manifest converges on the stored
// account instead of running the gates again — under a full ceiling the
// second call must still answer with the account, not a refusal.
func TestAdmitConvergesOnTheAccountItAlreadyHolds(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)

	first, err := harness.service.Admit(t.Context(), manifest)
	require.NoError(t, err)

	harness.accounts.count = 1

	second, err := harness.service.Admit(t.Context(), manifest)
	require.NoError(t, err, "a re-announced account was refused under a ceiling it already occupies")
	require.Equal(t, first.AccountID, second.AccountID)

	require.Len(t, harness.auditor.events, 1, "a converged admission grew the audit chain")
	require.Equal(t, 1, harness.accounts.epochs, "a converged admission wrote a second epoch")
}

// The same AccountID announcing DIFFERENT immutable input is a conflict, not
// an update: the row is the record of what was admitted.
func TestAdmitRefusesAManifestThatContradictsTheStoredAccount(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)

	_, err := harness.service.Admit(t.Context(), manifest)
	require.NoError(t, err)

	drifted := manifest
	drifted.ExpiresAtUnixMs = manifest.ExpiresAtUnixMs + 60_000

	_, err = harness.service.Admit(t.Context(), drifted)
	require.ErrorIs(t, err, errorz.AccountImmutableMismatch)

	require.Len(t, harness.auditor.events, 1, "a conflicting admission grew the audit chain")
}

// A malformed manifest never reaches the vaults: the structure is refused on
// its own, so a hostile hub cannot probe stored vault hashes through it.
func TestAdmitRefusesAMalformedManifest(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	manifest.ExpiresAtUnixMs = manifest.CreatedAtUnixMs // the window inverts

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.AccountManifestInvalid)
}

// A key epoch above zero names a later key of an existing account, which this
// signer never generates. The door refuses it with the manifest's own code
// before the stored account is read, for an account this signer does not
// hold and for one it does alike, also past MaxInt64 where the epoch could
// not be stored either: nothing is created and nothing is recorded, and a
// manifest that differs from the stored one only in its epoch is not
// answered as a conflict.
func TestAdmitRefusesAKeyEpochAboveZero(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	held := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(held.VaultHash, vault.StateAccepted)

	_, err := harness.service.Admit(t.Context(), held)
	require.NoError(t, err)

	for _, epoch := range []uint64{1, math.MaxInt64 + 1} {
		for name, manifest := range map[string]artifacts.AccountManifest{
			"an unknown account": liveManifest(ids.AccountID(uuid.Must(uuid.NewV7()))),
			"a held account":     held,
		} {
			manifest.VaultHash = held.VaultHash
			manifest.KeyEpoch = epoch
			require.NoError(t, manifest.Validate(), "the refusal is this door's own, not vks-core's")

			_, err := harness.service.Admit(t.Context(), manifest)
			require.ErrorIs(t, err, errorz.AccountManifestInvalid, "%s at key epoch %d", name, epoch)
			require.NotErrorIs(t, err, errorz.AccountImmutableMismatch, "%s at key epoch %d", name, epoch)
		}
	}

	require.Len(t, harness.accounts.stored, 1, "a manifest refused at the door created an account")
	require.Equal(t, 1, harness.accounts.epochs, "a manifest refused at the door created an epoch")
	require.Len(t, harness.auditor.events, 1, "a manifest refused at the door was recorded")
}

// A vault runs one key generation at a time. A second
// manifest for a vault whose first account is still PROVISIONING is refused
// with the typed conflict and recorded, and nothing is created — the hostile
// value being the SECOND manifest, which is well formed in every other respect
// and differs only in naming a vault that is already busy.
func TestAdmitRefusesASecondAccountWhileTheVaultIsStillProvisioning(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	first := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(first.VaultHash, vault.StateAccepted)

	admitted, err := harness.service.Admit(t.Context(), first)
	require.NoError(t, err)
	require.Equal(t, account.StateProvisioning, admitted.State)

	second := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	second.VaultHash = first.VaultHash

	_, err = harness.service.Admit(t.Context(), second)
	require.ErrorIs(t, err, errorz.VaultAccountInProgress)

	require.Len(t, harness.accounts.stored, 1, "a refused admission created a second account")
	require.Len(t, harness.auditor.events, 2, "the refusal left no evidence")
	require.Equal(t, audit.EventTypeAccountRefusedInProgress, harness.auditor.events[1].eventType)
	require.Equal(t, second.Hash(), harness.auditor.events[1].payloadHash,
		"the refusal's payload is not the manifest it refused")
}

// An account that FINISHED does not hold its vault: the rule is one
// UNFINISHED account per vault, not one account. Without this the SPA's
// "create N accounts" loop would stop after the first.
func TestAdmitAdmitsTheNextAccountOnceTheVaultIsFree(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	first := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(first.VaultHash, vault.StateAccepted)

	admitted, err := harness.service.Admit(t.Context(), first)
	require.NoError(t, err)

	// The ceremony finished: the account left PROVISIONING.
	harness.accounts.stored[admitted.AccountID].State = account.StateActive

	second := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	second.VaultHash = first.VaultHash

	_, err = harness.service.Admit(t.Context(), second)
	require.NoError(t, err, "a finished account still held its vault")
	require.Len(t, harness.accounts.stored, 2)
}

// A MALFORMED manifest reusing an account id this signer already holds is
// refused as the malformed input it is, not reported as an internal failure.
//
// The convergence branch builds a candidate from the announced manifest, and
// an address format no chain family claims makes that construction fail — with
// nothing typed to say, before the structural gate was moved ahead of it. The
// hostile value is exactly that: a stored account id carried by a manifest
// whose address format is not one this vocabulary knows.
func TestAdmitRefusesAMalformedManifestReusingAStoredAccountID(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)

	stored, err := harness.service.Admit(t.Context(), manifest)
	require.NoError(t, err)

	hostile := manifest
	hostile.AddressFormat = protocol.AddressFormat("not-an-address-format")

	_, err = harness.service.Admit(t.Context(), hostile)
	require.ErrorIs(t, err, errorz.AccountManifestInvalid,
		"a malformed manifest reusing a stored account id was not refused as malformed")
	require.NotErrorIs(t, err, errorz.BackendFailure)
	require.NotErrorIs(t, err, errorz.StorageFailure)

	// The good input still converges: the structural gate refuses the hostile
	// manifest and lets the one that was admitted through unchanged.
	again, err := harness.service.Admit(t.Context(), manifest)
	require.NoError(t, err)
	require.Equal(t, stored.AccountID, again.AccountID)
}

// An account id the node holds a certificate of is not a key generation,
// whatever else would admit it: the manifest is refused as one that cannot
// be admitted, before the ceiling and the vault are asked, and nothing is
// written or recorded.
func TestAnAccountTheNodeHoldsACertificateOfIsNotAdmitted(t *testing.T) {
	t.Parallel()

	harness := newAdmitHarness(vault.StateAccepted, 1000)
	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	harness.vaults.vault = admittedVault(manifest.VaultHash, vault.StateAccepted)
	harness.accounts.certified = map[ids.AccountID]bool{ids.AccountID(manifest.AccountID): true}

	_, err := harness.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.AccountManifestInvalid)

	require.Empty(t, harness.accounts.stored, "a refused admission created an account")
	require.Empty(t, harness.auditor.events, "a refused admission wrote evidence")
}
