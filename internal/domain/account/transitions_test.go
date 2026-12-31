package account_test

import (
	"math"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Exercise command acceptance across every aggregate state.

func transitionInstant() time.Time {
	return time.Date(2026, time.September, 10, 9, 0, 0, 0, time.UTC)
}

func accountIn(state account.State) *account.Account {
	return &account.Account{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())),
		State:     state,
	}
}

func TestAccountCommandsWalkTheWholeTable(t *testing.T) {
	t.Parallel()

	moves := []struct {
		name   string
		target account.State
		apply  func(*account.Account) error
	}{
		{"Activate", account.StateActive, func(a *account.Account) error {
			return a.Activate(2, "cert-hash", "0xaddr", []byte{0x04}, transitionInstant())
		}},
		{"Close", account.StateFailed, func(a *account.Account) error {
			return a.Close("the hub closed this account", transitionInstant())
		}},
	}

	for _, from := range account.StateValues() {
		for _, move := range moves {
			t.Run(string(from)+"->"+move.name, func(t *testing.T) {
				t.Parallel()

				live := from == account.StateProvisioning
				value := accountIn(from)

				err := move.apply(value)

				if live {
					require.NoError(t, err)
					require.Equal(t, move.target, value.State)
				} else {
					require.ErrorIs(t, err, transition.ErrForbidden)
					require.Equal(t, from, value.State, "a refused move left the row as it was")
				}
			})
		}
	}
}

// Terminal accounts cannot be revived. Every persistence command must reject
// moves out of the failed state.
func TestAFailedAccountAnnouncesNothing(t *testing.T) {
	t.Parallel()

	failed := accountIn(account.StateFailed)

	require.True(t, failed.Terminated(), "failed is the terminal state")

	err := failed.Activate(2, "cert-hash", "0x0", []byte{0x04}, transitionInstant())
	require.ErrorIs(t, err, transition.ErrForbidden)

	err = failed.Close("a second closure", transitionInstant())
	require.ErrorIs(t, err, transition.ErrForbidden)

	require.Equal(t, account.StateFailed, failed.State, "the terminal account never moved")
}

func TestActivatePublishesTheCertificateProjection(t *testing.T) {
	t.Parallel()

	value := accountIn(account.StateProvisioning)
	stale := "stale"
	value.FailureCode = null.From(stale)
	publicKey := []byte{0x04, 0x01, 0x02}

	err := value.Activate(3, "cert-hash", "0xaddr", publicKey, transitionInstant())
	require.NoError(t, err)

	require.Equal(t, account.StateActive, value.State)
	require.Equal(t, int64(3), value.KeyEpoch)
	require.Equal(t, "cert-hash", value.ActiveCertificateHash.Val)
	require.Equal(t, publicKey, value.PublicKey)
	require.Equal(t, "0xaddr", value.Address.Val)
	require.False(t, value.FailureCode.Valid, "activation clears a stale failure code")
	require.Equal(t, transitionInstant(), value.UpdatedAt)
}

func TestCloseRecordsTheClosureReason(t *testing.T) {
	t.Parallel()

	value := accountIn(account.StateProvisioning)

	err := value.Close("the hub closed this account", transitionInstant())
	require.NoError(t, err)

	require.Equal(t, account.StateFailed, value.State)
	require.True(t, value.FailureCode.Valid)
	require.Equal(t, "the hub closed this account", value.FailureCode.Val)
	require.Equal(t, transitionInstant(), value.UpdatedAt)
}

func attemptIn(state account.AttemptState) *account.Attempt {
	return &account.Attempt{State: state}
}

func TestAttemptCommandsWalkTheWholeTable(t *testing.T) {
	t.Parallel()

	moves := []struct {
		name   string
		target account.AttemptState
		apply  func(*account.Attempt) error
	}{
		{"Run", account.AttemptStateRunning, func(a *account.Attempt) error {
			return a.Run(transitionInstant())
		}},
		{"Succeed with a response", account.AttemptStateSucceeded, func(a *account.Attempt) error {
			return a.Succeed([]byte("the response"), "resp-hash", transitionInstant())
		}},
		{"Succeed without a response", account.AttemptStateSucceeded, func(a *account.Attempt) error {
			return a.Succeed(nil, "", transitionInstant())
		}},
		{"Fail", account.AttemptStateFailed, func(a *account.Attempt) error {
			return a.Fail(account.AttemptFailureLibraryFailed, transitionInstant())
		}},
		{"Expire", account.AttemptStateExpired, func(a *account.Attempt) error {
			return a.Expire(transitionInstant())
		}},
		{"LoseNativeState", account.AttemptStateNativeStateLost, func(a *account.Attempt) error {
			return a.LoseNativeState(transitionInstant())
		}},
	}

	for _, from := range account.AttemptStateValues() {
		for _, move := range moves {
			t.Run(string(from)+"->"+move.name, func(t *testing.T) {
				t.Parallel()

				live := from == account.AttemptStatePending || from == account.AttemptStateRunning
				value := attemptIn(from)

				err := move.apply(value)

				if live {
					require.NoError(t, err)
					require.Equal(t, move.target, value.State)
				} else {
					require.ErrorIs(t, err, transition.ErrForbidden)
					require.Equal(t, from, value.State, "a refused move left the row as it was")
				}
			})
		}
	}
}

// Terminal attempts replay their recorded outcome and cannot be rewritten or
// restarted under the same identifier. Replacement requires a fresh identifier
// and a reason accepted by Attempt.Remintable.
func TestNoCommandRestartsATerminalAttempt(t *testing.T) {
	t.Parallel()

	terminal := []account.AttemptState{
		account.AttemptStateSucceeded,
		account.AttemptStateFailed,
		account.AttemptStateExpired,
		account.AttemptStateNativeStateLost,
	}

	for _, state := range terminal {
		value := attemptIn(state)

		require.True(t, value.State.Terminal())
		require.ErrorIs(t, value.Run(transitionInstant()), transition.ErrForbidden)
		require.ErrorIs(t, value.Succeed([]byte("late"), "hash", transitionInstant()), transition.ErrForbidden)
		require.ErrorIs(
			t,
			value.Fail(account.AttemptFailureLibraryFailed, transitionInstant()),
			transition.ErrForbidden,
		)
		require.ErrorIs(t, value.Expire(transitionInstant()), transition.ErrForbidden)
		require.ErrorIs(t, value.LoseNativeState(transitionInstant()), transition.ErrForbidden)

		require.Equal(t, state, value.State, "the terminal row never moved")
	}
}

// Attempt expiry is evaluated when control arrives, not by a domain timer.
// Expire records attempt_expired so replacement eligibility remains explicit.
func TestExpiredIsRecordedOnlyByExpireUnderItsOwnReason(t *testing.T) {
	t.Parallel()

	for _, from := range []account.AttemptState{account.AttemptStatePending, account.AttemptStateRunning} {
		value := attemptIn(from)
		require.NoError(t, value.Expire(transitionInstant()))

		require.Equal(t, account.AttemptStateExpired, value.State)
		require.True(t, value.ErrorCode.Valid)
		require.Equal(t, account.AttemptFailureDeadlinePassed.String(), value.ErrorCode.Val,
			"expired is recorded under the one reason the remint rule reads")
		require.False(t, value.StartedAt.Valid,
			"an attempt that expired before it ever started has no start instant to invent")
		require.True(t, value.EndedAt.Valid)

		require.ErrorIs(t, value.Run(transitionInstant()), transition.ErrForbidden,
			"an expired attempt is terminal and is answered from what it recorded")
	}
}

func TestRunRestampsARunningAttempt(t *testing.T) {
	t.Parallel()

	// The one self-edge in the table: the Hub re-announces an attempt that is
	// already running, and the signing path answers by restamping the start
	// instant rather than refusing the reconciliation.
	started := transitionInstant().Add(-time.Minute)
	value := attemptIn(account.AttemptStateRunning)
	value.StartedAt = null.From(started)

	require.NoError(t, value.Run(transitionInstant()))
	require.Equal(t, account.AttemptStateRunning, value.State)
	require.Equal(t, transitionInstant(), value.StartedAt.Val)
	require.Equal(t, transitionInstant(), value.UpdatedAt)
}

func TestRunStampsAStartingAttempt(t *testing.T) {
	t.Parallel()

	value := attemptIn(account.AttemptStatePending)

	require.NoError(t, value.Run(transitionInstant()))
	require.Equal(t, account.AttemptStateRunning, value.State)
	require.True(t, value.StartedAt.Valid)
	require.Equal(t, transitionInstant(), value.StartedAt.Val)
}

func TestSucceedStoresTheResponseOnlyWhenItHasOne(t *testing.T) {
	t.Parallel()

	withResponse := attemptIn(account.AttemptStateRunning)
	require.NoError(t, withResponse.Succeed([]byte("the response"), "resp-hash", transitionInstant()))
	require.Equal(t, []byte("the response"), withResponse.ResponseBytes)
	require.True(t, withResponse.ResponseHash.Valid)
	require.Equal(t, "resp-hash", withResponse.ResponseHash.Val)

	participation := attemptIn(account.AttemptStatePending)
	require.NoError(t, participation.Succeed(nil, "", transitionInstant()))
	require.Nil(t, participation.ResponseBytes, "a participation stores no response")
	require.False(t, participation.ResponseHash.Valid)
}

func TestAttemptTerminalShapesCarryTheirReasonsAndInstants(t *testing.T) {
	t.Parallel()

	started := transitionInstant().Add(-time.Hour)

	t.Run("Fail backfills the start instant", func(t *testing.T) {
		t.Parallel()

		value := attemptIn(account.AttemptStatePending)
		require.NoError(t, value.Fail(account.AttemptFailureLibraryFailed, transitionInstant()))
		require.Equal(t, transitionInstant(), value.StartedAt.Val)
	})

	t.Run("Fail keeps an existing start instant", func(t *testing.T) {
		t.Parallel()

		value := attemptIn(account.AttemptStateRunning)
		value.StartedAt = null.From(started)
		require.NoError(t, value.Fail(account.AttemptFailureLibraryFailed, transitionInstant()))
		require.Equal(t, started, value.StartedAt.Val)
	})

	t.Run("Fail records the given code", func(t *testing.T) {
		t.Parallel()

		value := attemptIn(account.AttemptStatePending)
		require.NoError(t, value.Fail(account.AttemptFailureLibraryFailed, transitionInstant()))
		require.Equal(t, account.AttemptFailureLibraryFailed.String(), value.ErrorCode.Val)
	})

	t.Run("LoseNativeState records its own reason", func(t *testing.T) {
		t.Parallel()

		value := attemptIn(account.AttemptStatePending)
		require.NoError(t, value.LoseNativeState(transitionInstant()))
		require.Equal(t, account.AttemptFailureNativeStateLost.String(), value.ErrorCode.Val)
		require.Equal(t, transitionInstant(), value.StartedAt.Val)
	})

	t.Run("Expire never invents a start instant", func(t *testing.T) {
		t.Parallel()

		value := attemptIn(account.AttemptStateRunning)
		value.StartedAt = null.From(started)
		require.NoError(t, value.Expire(transitionInstant()))
		require.Equal(t, started, value.StartedAt.Val)
	})

	for _, code := range []string{"Fail", "Expire", "LoseNativeState"} {
		t.Run(code+" ends the attempt", func(t *testing.T) {
			t.Parallel()

			value := attemptIn(account.AttemptStatePending)
			switch code {
			case "Fail":
				require.NoError(t, value.Fail(account.AttemptFailureLibraryFailed, transitionInstant()))
			case "Expire":
				require.NoError(t, value.Expire(transitionInstant()))
			default:
				require.NoError(t, value.LoseNativeState(transitionInstant()))
			}

			require.True(t, value.EndedAt.Valid)
			require.Equal(t, transitionInstant(), value.EndedAt.Val)
			require.Equal(t, transitionInstant(), value.UpdatedAt)
		})
	}
}

// Terminate is the mapping both recording paths share -- the ceremony
// attempt's and the signing attempt's -- so the state a worker classified
// reaches the command that owns its reason. Expire records deadline_passed
// and invents no start instant, LoseNativeState records its own reason, and
// every other state records the code it was given.
func TestTerminateDispatchesToTheCommandThatOwnsEachShape(t *testing.T) {
	t.Parallel()

	cases := []struct {
		state  account.AttemptState
		reason account.AttemptFailure
		starts bool
	}{
		{account.AttemptStateExpired, account.AttemptFailureDeadlinePassed, false},
		{account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost, true},
		{account.AttemptStateFailed, account.AttemptFailureLibraryFailed, true},
	}

	for _, want := range cases {
		t.Run(string(want.state), func(t *testing.T) {
			t.Parallel()

			value := attemptIn(account.AttemptStatePending)

			require.NoError(t, value.Terminate(want.state, want.reason, transitionInstant()))
			require.Equal(t, want.state, value.State)
			require.Equal(t, want.reason.String(), value.ErrorCode.Val)

			if want.starts {
				require.Equal(t, transitionInstant(), value.StartedAt.Val)
			} else {
				require.False(t, value.StartedAt.Valid)
			}
		})
	}
}

// The two pinned shapes REFUSE a reason that is not their own rather than
// dropping it silently. Remintable matches those exact spellings, so a state
// asked for under another word is a row this command cannot write -- and
// writing the row the caller did NOT ask for is how one vocabulary ends up
// telling the Hub two stories. FailSigning is an exported method whose
// signature invites the mismatched pair; this is where it is refused.
func TestTerminateRefusesAReasonThatIsNotTheStatesOwn(t *testing.T) {
	t.Parallel()

	cases := []struct {
		state  account.AttemptState
		pinned account.AttemptFailure
	}{
		{account.AttemptStateExpired, account.AttemptFailureDeadlinePassed},
		{account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost},
	}

	for _, want := range cases {
		t.Run(string(want.state), func(t *testing.T) {
			t.Parallel()

			value := attemptIn(account.AttemptStatePending)

			err := value.Terminate(want.state, account.AttemptFailureLibraryFailed, transitionInstant())

			require.ErrorIs(t, err, account.ErrReasonMismatch)
			require.Contains(t, err.Error(), want.pinned.String(),
				"the refusal does not name the reason this state does record")
			require.Equal(t, account.AttemptStatePending, value.State,
				"a refused terminal reason moved the row anyway")
			require.False(t, value.ErrorCode.Valid)
		})
	}
}

// A failure the node does not declare is refused before anything moves: the
// row's error code is spelled only by account.AttemptFailure.
func TestFailRefusesAnUndeclaredFailure(t *testing.T) {
	t.Parallel()

	value := attemptIn(account.AttemptStateRunning)

	require.ErrorIs(t, value.Fail(account.AttemptFailure("INVALID_ENVELOPE"), transitionInstant()),
		account.ErrReasonMismatch)
	require.Equal(t, account.AttemptStateRunning, value.State)
	require.False(t, value.ErrorCode.Valid)
}

// A terminal row refuses Terminate the way it refuses every command behind
// it: the dispatch adds no edge the table does not carry.
func TestTerminateRefusesATerminalAttempt(t *testing.T) {
	t.Parallel()

	value := attemptIn(account.AttemptStateSucceeded)

	require.ErrorIs(t,
		value.Terminate(account.AttemptStateFailed, account.AttemptFailureLibraryFailed, transitionInstant()),
		transition.ErrForbidden)
	require.Equal(t, account.AttemptStateSucceeded, value.State)
}

func TestEpochAdvanceWalksTheWholeTable(t *testing.T) {
	t.Parallel()

	// The rank the ceremony walk orders states by; the three ends carry -1 on
	// purpose, matching the table's nil rows.
	rank := map[account.EpochState]int{
		account.EpochStatePreparing:       0,
		account.EpochStateMaterialPending: 1,
		account.EpochStateAttested:        2,
		account.EpochStateSelfTested:      3,
		account.EpochStateActive:          4,
		account.EpochStateRetired:         -1,
		account.EpochStateFailed:          -1,
		account.EpochStateQuarantined:     -1,
	}

	for _, from := range account.EpochStateValues() {
		for _, to := range account.EpochStateValues() {
			t.Run(string(from)+"->"+string(to), func(t *testing.T) {
				t.Parallel()

				forward := rank[from] >= 0 && rank[to] > rank[from]

				value := &account.Epoch{State: from}

				moved, err := value.Advance(to, transitionInstant())

				switch {
				case from == to:
					// Already there: an epoch is never rewritten to its own
					// state, whatever the state is, and the caller is told
					// nothing moved so it can skip the write.
					require.NoError(t, err)
					require.False(t, moved)
					require.Equal(t, from, value.State)
				case forward:
					require.NoError(t, err)
					require.True(t, moved)
					require.Equal(t, to, value.State)
					require.Equal(t, transitionInstant(), value.UpdatedAt)
				default:
					require.False(t, moved)
					require.ErrorIs(t, err, transition.ErrForbidden)
					require.Equal(t, from, value.State, "a refused move left the row as it was")
				}
			})
		}
	}
}

func TestEpochAdvanceRefusesTheTerminalStates(t *testing.T) {
	t.Parallel()

	// retired, failed and quarantined carry no rank on purpose: they are ends
	// rather than steps, written by the paths that own them, and nothing may
	// walk into or out of one through the ceremony table.
	for _, from := range []account.EpochState{
		account.EpochStateRetired,
		account.EpochStateFailed,
		account.EpochStateQuarantined,
	} {
		for _, to := range account.EpochStateValues() {
			if from == to {
				continue
			}

			value := &account.Epoch{State: from}
			moved, err := value.Advance(to, transitionInstant())
			require.False(t, moved)
			require.ErrorIs(t, err, transition.ErrForbidden)
			require.Equal(t, from, value.State)
		}
	}
}

func TestMaterialActivatesOnlyFromPending(t *testing.T) {
	t.Parallel()

	for _, from := range account.MaterialStateValues() {
		t.Run(string(from), func(t *testing.T) {
			t.Parallel()

			value := &account.Material{State: from}

			err := value.Activate(transitionInstant())

			if from == account.MaterialStatePending {
				require.NoError(t, err)
				require.Equal(t, account.MaterialStateActive, value.State)
				require.Equal(t, transitionInstant(), value.UpdatedAt)
			} else {
				require.ErrorIs(t, err, transition.ErrForbidden)
				require.Equal(t, from, value.State, "a refused move left the row as it was")
			}
		})
	}
}

// Material that no epoch can activate is abandoned, not deleted or left
// pending. Account closure writes this transition through the repository;
// entity commands cannot revive abandoned, quarantined or retired material.
func TestAnAbandonedShareIsTerminalAndNeverDeleted(t *testing.T) {
	t.Parallel()

	terminal := []account.MaterialState{
		account.MaterialStateAbandoned,
		account.MaterialStateQuarantined,
		account.MaterialStateRetired,
		account.MaterialStateActive,
	}

	for _, state := range terminal {
		value := &account.Material{State: state}

		require.ErrorIs(t, value.Activate(transitionInstant()), transition.ErrForbidden)
		require.Equal(t, state, value.State, "the share never moved")
	}
}

func TestStatePredicates(t *testing.T) {
	t.Parallel()

	require.True(t, account.StateActive.Active())
	for _, state := range account.StateValues() {
		if state == account.StateActive {
			continue
		}
		require.False(t, state.Active())
	}

	require.True(t, account.AttemptStateRunning.Running())
	require.True(t, account.AttemptStateSucceeded.Succeeded())
	for _, state := range account.AttemptStateValues() {
		if state != account.AttemptStateRunning {
			require.False(t, state.Running())
		}
		if state != account.AttemptStateSucceeded {
			require.False(t, state.Succeeded())
		}
	}

	require.True(t, account.MaterialStateActive.Active())
	require.True(t, account.MaterialStatePending.Activatable(),
		"pending is the one state a certificate may activate")
	for _, state := range account.MaterialStateValues() {
		if state != account.MaterialStateActive {
			require.False(t, state.Active())
		}
		if state != account.MaterialStatePending {
			require.False(t, state.Activatable())
		}
	}
}

func TestMaterialUsableForWalksEveryKind(t *testing.T) {
	t.Parallel()

	all := map[account.AttemptKind]bool{
		account.AttemptKindDKG:        true,
		account.AttemptKindActivation: true,
		account.AttemptKindSigning:    true,
	}
	none := map[account.AttemptKind]bool{
		account.AttemptKindDKG:        false,
		account.AttemptKindActivation: false,
		account.AttemptKindSigning:    false,
	}

	// The truth table the check carries: the three unusable states refuse
	// every kind, signing demands active, and both native-run kinds admit the
	// pending share they are about to prove or generate.
	expected := map[account.MaterialState]map[account.AttemptKind]bool{
		account.MaterialStatePending: {
			account.AttemptKindDKG:        true,
			account.AttemptKindActivation: true,
			account.AttemptKindSigning:    false,
		},
		account.MaterialStateActive:      all,
		account.MaterialStateRetired:     none,
		account.MaterialStateQuarantined: none,
		account.MaterialStateAbandoned:   none,
	}

	for _, state := range account.MaterialStateValues() {
		for _, kind := range account.AttemptKindValues() {
			t.Run(string(state)+"/"+string(kind), func(t *testing.T) {
				t.Parallel()

				require.Equal(t, expected[state][kind], state.UsableFor(kind))
			})
		}
	}
}

// A state no table declares allows nothing, so a row holding a value the code
// does not know fails closed instead of walking out of it.
func TestAnUndeclaredStateAllowsNoCommand(t *testing.T) {
	t.Parallel()

	now := transitionInstant()

	err := accountIn("bogus").Activate(1, "sha256:c", "addr", []byte{1}, now)
	require.ErrorIs(t, err, transition.ErrForbidden)
	require.ErrorIs(t, accountIn("bogus").Close("r", now), transition.ErrForbidden)

	require.ErrorIs(t, attemptIn("bogus").Run(now), transition.ErrForbidden)
	require.ErrorIs(t, attemptIn("bogus").Fail(account.AttemptFailureLibraryFailed, now), transition.ErrForbidden)

	moved, err := (&account.Epoch{State: "bogus"}).Advance(account.EpochStateActive, now)
	require.ErrorIs(t, err, transition.ErrForbidden)
	require.False(t, moved)

	require.ErrorIs(t, (&account.Material{State: "bogus"}).Activate(now), transition.ErrForbidden)
}

// The refusal names the two states and a caller can read them back.
func TestARefusedMoveCarriesBothStates(t *testing.T) {
	t.Parallel()

	err := accountIn(account.StateFailed).Close("again", transitionInstant())

	var refused *transition.Error[account.State]

	require.ErrorAs(t, err, &refused)
	require.Equal(t, account.StateFailed, refused.From)
	require.Equal(t, account.StateFailed, refused.To)
}

// switchedAccount is an account of the vault in the state at the key epoch,
// active under a certificate when it is active.
func switchedAccount(
	vaultID ids.VaultID,
	manifest artifacts.AccountManifest,
	state account.State,
	keyEpoch int64,
) *account.Account {
	value := &account.Account{
		AccountID: ids.AccountID(manifest.AccountID), VaultID: vaultID,
		AddressFormat: manifest.AddressFormat, Family: protocol.FamilyEVM, Suite: manifest.Suite,
		KeyEpoch: keyEpoch, State: state, Manifest: manifest, AccountManifestHash: account.ManifestHash(manifest),
	}

	if state == account.StateActive {
		value.PublicKey = []byte{0x04, 0x01}
		value.Address = null.From("0xprevious")
		value.ActiveCertificateHash = null.From("sha256:" + hex64(0x01))
	}

	if state == account.StateFailed {
		value.FailureCode = null.From("account.closed")
	}

	return value
}

// projectionAt is the state of the account's certificate at the key epoch.
func projectionAt(vaultID ids.VaultID, manifest artifacts.AccountManifest, keyEpoch uint64) account.Projection {
	manifest.KeyEpoch = keyEpoch

	return account.Projection{
		VaultID: vaultID, Manifest: manifest, PublicKey: []byte{0x04, 0x02},
		Address: "0xnext", CertificateHash: "sha256:" + hex64(0x02),
	}
}

// The switch moves an account to a later certificate of its own vault, address
// format and suite: an active row only to a greater key epoch, a failed or
// provisioning row to any. Activate stays the command of a provisioning row.
func TestTheSwitchMovesAnAccountForwardOnly(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	manifest := validManifest()
	otherFormat := manifest
	otherFormat.AddressFormat = protocol.AddressFormatTron
	otherAccount := manifest
	otherAccount.AccountID = uuid.Must(uuid.NewV7())
	otherSuite := manifest
	otherSuite.Suite = protocol.SuiteCBMPCEddsaMPACv1

	cases := []struct {
		name     string
		state    account.State
		keyEpoch int64
		to       account.Projection
		refusal  error
	}{
		{"active 0 to 3", account.StateActive, 0, projectionAt(vaultID, manifest, 3), nil},
		{"active 3 to 3", account.StateActive, 3, projectionAt(vaultID, manifest, 3), account.ErrSwitchRefused},
		{"active 5 to 3", account.StateActive, 5, projectionAt(vaultID, manifest, 3), account.ErrSwitchRefused},
		{"failed to active", account.StateFailed, 0, projectionAt(vaultID, manifest, 3), nil},
		{"provisioning to active", account.StateProvisioning, 0, projectionAt(vaultID, manifest, 1), nil},
		{
			"another vault", account.StateActive, 0,
			projectionAt(ids.VaultID(uuid.Must(uuid.NewV7())), manifest, 3), account.ErrSwitchRefused,
		},
		{
			"another address format",
			account.StateActive,
			0,
			projectionAt(vaultID, otherFormat, 3),
			account.ErrSwitchRefused,
		},
		{"another account", account.StateActive, 0, projectionAt(vaultID, otherAccount, 3), account.ErrSwitchRefused},
		{"another suite", account.StateActive, 0, projectionAt(vaultID, otherSuite, 3), account.ErrSwitchRefused},
		{"failed to key epoch 0", account.StateFailed, 0, projectionAt(vaultID, manifest, 0), account.ErrSwitchRefused},
		{
			"provisioning to key epoch 0", account.StateProvisioning, 0, projectionAt(vaultID, manifest, 0),
			account.ErrSwitchRefused,
		},
		{
			"failed past the int64 range", account.StateFailed, 0, projectionAt(vaultID, manifest, math.MaxInt64+1),
			account.ErrSwitchRefused,
		},
		{
			"active past the int64 range", account.StateActive, 0, projectionAt(vaultID, manifest, math.MaxInt64+1),
			account.ErrSwitchRefused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			value := switchedAccount(vaultID, manifest, tc.state, tc.keyEpoch)
			before := value.Clone()

			err := value.Switch(tc.to, transitionInstant())

			if tc.refusal != nil {
				require.ErrorIs(t, err, tc.refusal)
				require.Equal(t, before, value, "a refused switch changed the row")

				return
			}

			require.NoError(t, err)
			require.Equal(t, account.StateActive, value.State)
			require.Equal(t, int64(tc.to.Manifest.KeyEpoch), value.KeyEpoch)
			require.Equal(t, tc.to.Manifest, value.Manifest)
			require.Equal(t, account.ManifestHash(tc.to.Manifest), value.AccountManifestHash)
			require.Equal(t, tc.to.PublicKey, value.PublicKey)
			require.Equal(t, null.From(tc.to.Address), value.Address)
			require.Equal(t, null.From(tc.to.CertificateHash), value.ActiveCertificateHash)
			require.False(t, value.FailureCode.Valid, "the switch kept a failure code")
			require.Equal(t, transitionInstant(), value.UpdatedAt)
			require.Equal(t, vaultID, value.VaultID)
		})
	}

	failed := switchedAccount(vaultID, manifest, account.StateFailed, 0)
	err := failed.Activate(1, "sha256:"+hex64(0x03), "0xaddr", []byte{0x04}, transitionInstant())
	require.ErrorIs(t, err, transition.ErrForbidden, "Activate took a failed row")
	require.Equal(t, account.StateFailed, failed.State)
}

// Retire writes the one end the switch gives an epoch and its material: only
// an active one retires, and the ceremony walk never reaches retired.
func TestEpochAndMaterialRetireOnlyFromActive(t *testing.T) {
	t.Parallel()

	for _, from := range account.EpochStateValues() {
		value := &account.Epoch{State: from}

		err := value.Retire(transitionInstant())

		if from == account.EpochStateActive {
			require.NoError(t, err)
			require.Equal(t, account.EpochStateRetired, value.State)
			require.Equal(t, transitionInstant(), value.UpdatedAt)
		} else {
			require.ErrorIs(t, err, transition.ErrForbidden, "epoch %s", from)
			require.Equal(t, from, value.State)
		}
	}

	moved, err := (&account.Epoch{State: account.EpochStateActive}).Advance(
		account.EpochStateRetired,
		transitionInstant(),
	)
	require.ErrorIs(t, err, transition.ErrForbidden, "the ceremony walk retired an epoch")
	require.False(t, moved)

	for _, from := range account.MaterialStateValues() {
		value := &account.Material{State: from}

		err := value.Retire(transitionInstant())

		if from == account.MaterialStateActive {
			require.NoError(t, err)
			require.Equal(t, account.MaterialStateRetired, value.State)
			require.Equal(t, transitionInstant(), value.UpdatedAt)
		} else {
			require.ErrorIs(t, err, transition.ErrForbidden, "material %s", from)
			require.Equal(t, from, value.State)
		}
	}
}
