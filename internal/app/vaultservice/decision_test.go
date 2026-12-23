package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// newDecisionService wires the fakes into the service under test.
func newDecisionService(
	t *testing.T,
	repo *testRepository,
	manager *testManager,
	identity *testIdentity,
	auditor *testAuditor,
) *managementFixture {
	t.Helper()

	return testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})
}

// newDecisionServiceOn is newDecisionService over a clock the test can move.
func newDecisionServiceOn(
	t *testing.T,
	repo *testRepository,
	manager *testManager,
	identity *testIdentity,
	auditor *testAuditor,
	clock *testClock,
) *managementFixture {
	t.Helper()

	return testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          clock.Now,
	})
}

// The whole of the committed decision, in one test, because the point is that
// these facts are one transaction rather than several: the signature is
// produced OUTSIDE it (the identity double panics if asked inside), and the
// decision, its time, its exact bytes, the new state, the MANAGER source and
// the audit event all land together.
func TestDecideCommitsBytesStateSourceAndAuditInOneTransaction(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	result, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	committed := repo.updated
	require.Equal(t, vault.StateAccepted, committed.State)
	require.Equal(t, vault.DecisionSourceManager, committed.Acceptance.Source)
	require.Equal(t, testNow(), committed.Acceptance.DecidedAt)
	require.True(t, committed.DecidedAt.Valid)
	require.Equal(t, testNow(), committed.DecidedAt.Val, "the row's own decision time moved")
	requireHashShape(t, committed.Acceptance.ArtifactHash)
	require.Equal(t, artifact.Hash(committed.Acceptance.ArtifactBytes), committed.Acceptance.ArtifactHash)

	// The answer a manager receives is the row that was committed, projected:
	// the acceptance bytes and the artifact hash are storage and stay there.
	require.Equal(t, string(vault.StateAccepted), result.Item.State)
	require.Equal(t, null.From(testNow()), result.Item.DecidedAt)

	require.Equal(t, 2, manager.doCalls, "authorization and the atomic decision each use one transaction")
	require.Equal(t, 1, identity.signCalls)
	require.Equal(t, 1, repo.updateCalls)
	require.Len(t, auditor.appends, 1)
	require.Equal(t, audit.EventTypeVaultAccepted, auditor.appends[0].eventType)
	require.Equal(t, committed.Acceptance.ArtifactHash, auditor.appends[0].payloadHash,
		"the audit event names the artifact it records by hash")
	require.Equal(t, testNow(), auditor.appends[0].occurredAt)
}

// commit's own contract is to leave the service holding a vault whenever the
// transaction it ran inside reports success; Decide does not just trust that.
// A manager that breaks ITS contract -- answering nil without ever running
// the closure that would have set it -- is what proves the check: the
// transport boundary after Decide (view.ToVaultView has no nil guard, unlike
// its HubPairing sibling) would dereference a nil vault, so this pins that
// Decide answers backend.failure before that boundary is ever reached.
func TestDecideAnswersBackendFailureWhenTheTransactionProducesNoVault(t *testing.T) {
	t.Parallel()

	manager := &testManager{skipCallback: true}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)

	require.ErrorIs(t, err, errorz.BackendFailure)
}

// The stored bytes are the pair the wire carries, and the signature in them
// stands over the canonical VaultAcceptance body of core v0.3.0 — checked by
// rebuilding that body field for field and by vks-core's own Verify, not by
// comparing against what the service happened to produce.
//
// Both verdicts, because the artifact's Decision field is the one thing a
// wrong mapping would flip while every other field still matched: an accept
// stored as a rejection verifies perfectly against its own canonical bytes and
// is only wrong against the manager's intent.
func TestDecideSignsAcceptanceOverVaultHash(t *testing.T) {
	t.Parallel()

	for verdict, want := range map[vault.Decision]artifacts.Decision{
		vault.DecisionAccepted: artifacts.DecisionAccepted,
		vault.DecisionRejected: artifacts.DecisionRejected,
	} {
		t.Run(string(verdict), func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: invitedVault(t)}
			identity := newTestIdentity(t, manager)
			service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

			result, err := service.Decide(
				t.Context(),
				vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(verdict)},
			)
			require.NoError(t, err)

			stored, err := artifact.Decode(repo.updated.Acceptance.ArtifactBytes)
			require.NoError(t, err)

			expected := &artifacts.VaultAcceptance{
				Version:           artifacts.VaultAcceptanceVersion,
				VaultHash:         repo.item.VaultHash,
				SignerID:          identity.signerID.UUID(),
				Decision:          want,
				DecidedAtUnixMs:   testNow().UnixMilli(),
				IdentitySignature: nil,
			}
			require.Equal(t, expected.Canonical(), stored.Canonical,
				"the stored canonical half is not the VaultAcceptance body of this decision")

			expected.IdentitySignature = stored.IdentitySignature
			require.NoError(t, expected.Verify(identity.public),
				"the stored signature does not verify over the canonical body it is stored with")

			// Decoded rather than assumed: the artifact must name the axes the
			// row actually carries, and a fixture whose axes were all zero
			// would let a hard-coded zero survive.
			decoded, err := artifacts.DecodeVaultAcceptance(stored.Canonical)
			require.NoError(t, err)
			require.Equal(t, repo.item.VaultHash, decoded.VaultHash)
			require.Equal(t, identity.signerID.UUID(), decoded.SignerID)
			require.Equal(t, want, decoded.Decision)
			require.Equal(t, repo.updated.Acceptance.DecidedAt.UnixMilli(), decoded.DecidedAtUnixMs,
				"the signed decision time is not the one the row stores")
			require.Equal(t, null.From(repo.updated.Acceptance.DecidedAt), result.Item.DecidedAt,
				"the answer is not the decision the row committed")
		})
	}
}

// Repeating the SAME decision returns what is stored. Nothing is signed a
// second time, nothing is written, and no second link is added to the chain —
// the artifact a resend will put on the wire must stay the first one.
func TestDecideRepeatedWithTheSameVerdictReturnsTheStoredDecision(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	first, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	second, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	require.Equal(t, first, second, "a repeat answered with something other than the stored decision")
	require.Equal(t, 1, identity.signCalls, "a repeat signed a second artifact")
	require.Equal(t, 1, repo.updateCalls, "a repeat wrote a second decision")
	require.Len(t, auditor.appends, 1, "a repeat appended a second audit event")
}

// A decision that has been committed stays readable as itself after its
// window closes. The idempotent answer is ordered ahead of the expiry check
// on purpose: a committed decision is a fact, and turning it into a refusal
// hours later would make a resend impossible.
func TestDecideRepeatedAfterTheWindowClosedStillReturnsTheStoredDecision(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	first, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	repo.item.ExpiresAt = testNow().Add(-time.Second)

	second, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)
	// The decision half only: the row's window moved between the two calls on
	// purpose, so the projections differ in exactly that field and in nothing
	// the decision owns.
	require.Equal(t, first.Item.State, second.Item.State)
	require.Equal(t, first.Item.DecidedAt, second.Item.DecidedAt)
	require.Equal(t, 1, identity.signCalls)
}

// The opposite verdict on a decided vault is a stable conflict: the same
// error every time, no second signature, and the stored artifact untouched.
func TestDecideWithTheOppositeVerdictIsAStableConflict(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	accepted := repo.updated.Acceptance.ArtifactHash

	for range 2 {
		_, conflictErr := service.Decide(
			t.Context(),
			vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionRejected)},
		)
		require.ErrorIs(t, conflictErr, errorz.VaultDecisionConflict)
	}

	require.Equal(t, 1, identity.signCalls, "a conflicting decision was signed")
	require.Equal(t, 1, repo.updateCalls)
	require.Len(t, auditor.appends, 1)
	require.Equal(t, accepted, repo.item.Acceptance.ArtifactHash)
	require.Equal(t, vault.StateAccepted, repo.item.State)
}

// An audit append that fails rolls the whole decision back.
// Nothing about the vault may survive the failure.
func TestDecideRollsBackWhenTheAuditAppendFails(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager, err: errTestDouble}
	service := newDecisionService(t, repo, manager, identity, auditor)

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errTestDouble)

	require.Nil(t, repo.updated, "the decision survived a failed audit append")
	require.Equal(t, vault.StateInvited, repo.item.State)
	require.Nil(t, repo.item.Acceptance)
	require.Empty(t, auditor.appends)
}

// The row moved between the read that produced the signature and the lock
// that would commit it, and the row it moved to already carries the same
// verdict. The unused signature is discarded: what comes back is the FIRST
// artifact, and nothing is written.
func TestDecideDiscardsTheUnusedSignatureWhenTheRowWasDecidedFirst(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	winner := repo.item.Clone()
	winnerAt := testNow().Add(-time.Minute)
	winner.State = vault.StateAccepted
	winner.DecidedAt = null.From(winnerAt)
	winner.Acceptance = &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: []byte("THE-FIRST-COMMITTED-ARTIFACT"),
		ArtifactHash:  artifact.Hash([]byte("THE-FIRST-COMMITTED-ARTIFACT")),
		DecidedAt:     winnerAt,
	}
	identity.onSign = func() { repo.locked = winner }

	result, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	require.Equal(t, null.From(winner.Acceptance.DecidedAt), result.Item.DecidedAt,
		"the answer is not the decision the winning row committed")
	require.Equal(t, string(vault.StateAccepted), result.Item.State)
	require.Equal(t, 1, identity.signCalls, "the signature was produced, and then discarded")
	require.Zero(t, repo.updateCalls)
	require.Empty(t, auditor.appends)
}

// The same race, resolved the other way: the row that won carries the OTHER
// verdict. The refusal is the same stable conflict, and the unused signature
// is still discarded.
func TestDecideDiscardsTheUnusedSignatureWhenTheRowWasDecidedTheOtherWay(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	winner := repo.item.Clone()
	winnerAt := testNow().Add(-time.Minute)
	winner.State = vault.StateRejected
	winner.DecidedAt = null.From(winnerAt)
	winner.Acceptance = &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: []byte("THE-FIRST-COMMITTED-ARTIFACT"),
		ArtifactHash:  artifact.Hash([]byte("THE-FIRST-COMMITTED-ARTIFACT")),
		DecidedAt:     winnerAt,
	}
	identity.onSign = func() { repo.locked = winner }

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errorz.VaultDecisionConflict)
	require.Zero(t, repo.updateCalls)
	require.Empty(t, auditor.appends)
}

// One byte of an axis the signature stands over differs between the row that
// was signed over and the row under the lock. Nothing is written: the
// signature stands over values this row no longer has.
func TestDecideRefusesALockedRowWhoseAxesMovedByOneByte(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*vault.Vault){
		"the vault hash": func(value *vault.Vault) {
			// A different but well-formed manifest's hash: revised windows
			// make revised vaults, and a new hash is a new vault.
			other := testManifest()
			other.ExpiresAtUnixMs += 60_000
			value.VaultHash = other.Hash()
		},
		"the vault id": func(value *vault.Vault) {
			value.VaultID = ids.VaultID(uuid.MustParse("01993c3c-0000-7000-8000-000000000999"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: invitedVault(t)}
			identity := newTestIdentity(t, manager)
			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			moved := repo.item.Clone()
			mutate(moved)
			identity.onSign = func() { repo.locked = moved }

			_, err := service.Decide(
				t.Context(),
				vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
			)
			require.ErrorIs(t, err, errorz.VaultImmutableMismatch)

			require.Zero(t, repo.updateCalls)
			require.Empty(t, auditor.appends)
		})
	}
}

// A vault whose window has closed is refused before anything is signed. Both
// spellings of "closed" are checked: the swept state, and the wall clock on a
// row nothing has swept yet.
func TestDecideRefusesAnExpiredVaultWithoutSigning(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*vault.Vault){
		"the window has passed": func(value *vault.Vault) {
			value.ExpiresAt = testNow().Add(-time.Second)
		},
		"the window closes exactly now": func(value *vault.Vault) {
			value.ExpiresAt = testNow()
		},
		"the row was swept": func(value *vault.Vault) {
			value.State = vault.StateExpired
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: invitedVault(t)}
			mutate(repo.item)

			identity := newTestIdentity(t, manager)
			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			_, err := service.Decide(
				t.Context(),
				vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
			)
			require.ErrorIs(t, err, errorz.VaultExpired)

			require.Zero(t, identity.signCalls, "an expired vault was signed for")
			require.Equal(t, 1, manager.doCalls, "an expired vault opened a transaction")
		})
	}
}

// Defence in depth against a row shape the schema cannot currently produce.

// vaults_lifecycle_shape_check makes a decided state with no stored acceptance
// impossible to store, so nothing reachable today takes this branch. It exists
// because the alternative to refusing is answering "already decided" with no
// artifact to show, or falling through into a SECOND decision on a vault
// somebody already answered.
func TestDecideRefusesADecidedStateThatCarriesNoAcceptance(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	repo.item.State = vault.StateAccepted

	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errorz.VaultNotInvited)

	require.Zero(t, identity.signCalls)
}

// The chain records the decision that was signed, at the instant its artifact
// says it was made — not at the instant the transaction happened to open.
//
// The two differ by however long signing took. Timing the link by the commit
// would leave the audit chain saying a decision was made at a moment no
// artifact anywhere claims, which is the one thing an evidence log must not do.
func TestTheAuditEventIsTimedByTheArtifactNotByTheCommit(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}

	identity := newTestIdentity(t, manager)
	identity.onSign = func() { clock.advance(5 * time.Second) }

	auditor := &testAuditor{manager: manager}
	service := newDecisionServiceOn(t, repo, manager, identity, auditor, clock)

	result, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	require.Equal(t, null.From(testNow()), result.Item.DecidedAt)
	require.Len(t, auditor.appends, 1)
	require.Equal(t, result.Item.DecidedAt.Val, auditor.appends[0].occurredAt,
		"the audit link is timed by the commit rather than by the artifact it records")
	require.NotEqual(t, clock.instant, auditor.appends[0].occurredAt,
		"the clock did not move during signing — the test proves nothing")
}

// The window closed while the signature was being produced.
//
// Signing takes unbounded wall time, so the clock reading that let the
// decision start is not evidence that the decision may still commit. The
// refusal comes from the lock's own reading; the signature is produced and
// then discarded, and nothing is written.
func TestDecideRefusesAVaultThatExpiredWhileItWasBeingSigned(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	repo.item.ExpiresAt = clock.instant.Add(time.Second)

	identity := newTestIdentity(t, manager)
	identity.onSign = func() { clock.advance(2 * time.Second) }

	auditor := &testAuditor{manager: manager}
	service := newDecisionServiceOn(t, repo, manager, identity, auditor, clock)

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errorz.VaultExpired)

	require.Equal(t, 1, identity.signCalls, "the signature was produced, and then discarded")
	require.Zero(t, repo.updateCalls, "a decision committed past its own deadline")
	require.Empty(t, auditor.appends)
	require.Equal(t, vault.StateInvited, repo.item.State)
	require.Nil(t, repo.item.Acceptance)
}

// A vault id this signer has no vault for is a stable not-found, decided
// before any identity call.
func TestDecideRefusesAnUnknownVault(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	_, err := service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: invitedVault(t).VaultID.UUID(), Decision: string(vault.DecisionAccepted),
	})
	require.ErrorIs(t, err, errorz.VaultNotFound)
	require.Zero(t, identity.signCalls)
	require.Equal(t, 1, manager.doCalls)
}

// A verdict that is neither of the two the domain has is refused before the
// vault is even read: an unknown verdict must never be compared against a
// stored one, or "not equal" would silently become a conflict.
func TestDecideRefusesAVerdictThatIsNeitherAcceptedNorRejected(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	_, err := service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: repo.item.VaultID.UUID(), Decision: "MAYBE",
	})
	require.Error(t, err)

	require.ErrorIs(t, err, errorz.VaultDecisionInvalid)
	require.Zero(t, identity.signCalls)
	require.Zero(t, manager.doCalls)
}

// A rejection records its own audit event type. Without this the accept path's
// event would be the only one anybody ever looked at.
func TestDecideRecordsTheAuditEventTypeOfItsOwnVerdict(t *testing.T) {
	t.Parallel()

	for verdict, want := range map[vault.Decision]audit.EventType{
		vault.DecisionAccepted: audit.EventTypeVaultAccepted,
		vault.DecisionRejected: audit.EventTypeVaultRejected,
	} {
		t.Run(string(verdict), func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: invitedVault(t)}
			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, newTestIdentity(t, manager), auditor)

			_, err := service.Decide(
				t.Context(),
				vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(verdict)},
			)
			require.NoError(t, err)

			require.Len(t, auditor.appends, 1)
			require.Equal(t, want, auditor.appends[0].eventType)
		})
	}
}

// A signer that cannot produce a signature commits nothing, and an empty
// signature is a failure rather than an artifact: the schema would accept the
// container's non-zero length, and the reader would refuse it much later.
func TestDecideCommitsNothingWhenTheIdentityCannotSign(t *testing.T) {
	t.Parallel()

	for name, arrange := range map[string]func(*testIdentity){
		"the identity is unavailable":  func(i *testIdentity) { i.metadataOn = errTestDouble },
		"signing fails":                func(i *testIdentity) { i.signErr = errTestDouble },
		"signing returns no signature": func(i *testIdentity) { i.emptySignature = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: invitedVault(t)}
			identity := newTestIdentity(t, manager)
			arrange(identity)

			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			_, err := service.Decide(
				t.Context(),
				vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
			)
			require.Error(t, err)
			require.Equal(t, 1, manager.doCalls, "a decision that could not be signed opened a transaction")
			require.Nil(t, repo.updated)
			require.Empty(t, auditor.appends)
		})
	}
}

// A write that matched no row is a storage failure rather than a silent
// success: UpdateDecision's own affected-row count is the only evidence the
// row this transaction locked is the row it wrote.
func TestDecideRefusesAWriteThatMatchedNoRow(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t), updateAffects: -1}
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, newTestIdentity(t, manager), auditor)

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.Error(t, err)

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Empty(t, auditor.appends)
}

// The invitation a decision answers with is read in the transaction that
// commits the decision: when that read fails, the decision is not kept.
func TestADecisionWhoseAnswerCannotBeReadIsNotKept(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		invitations:  unreadableInvitations{repoInvitations{repo: repo}},
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})

	_, err := service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errTestDouble)
	require.Equal(t, vault.StateInvited, repo.item.State, "the decision was kept beside an answer that failed")
	require.Nil(t, repo.item.Acceptance)
}

// unreadableInvitations is an invitation list that cannot be read.
type unreadableInvitations struct {
	repoInvitations
}

func (unreadableInvitations) SelectInvitations(
	context.Context, paging.PagerSQL, vault.InvitationQuery,
) ([]vault.InvitationRow, error) {
	return nil, errTestDouble
}
