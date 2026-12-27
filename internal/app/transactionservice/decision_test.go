package transactionservice_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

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
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          testNow,
	})
}

// decideDTO is the request every test in this file makes: the fixture row's
// own identifier and the verdict, both raw, exactly as a route hands them
// over.
func decideDTO(repo *testRepository, decision transactiondomain.Decision) transactionservice.DecideDTO {
	return transactionservice.DecideDTO{
		TransactionID: repo.item.IntentID.UUID(),
		Decision:      string(decision),
	}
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
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          clock.Now,
	})
}

// The whole of the committed decision, in one test, because the point is that
// these facts are one transaction rather than several.
func TestDecideCommitsBytesStateSourceAndAuditInOneTransaction(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	result, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	require.Equal(t, string(transactiondomain.StateApproved), result.Item.State)
	require.Equal(t, string(transactiondomain.DecisionApproved), result.Item.Decision)
	require.Equal(t, string(transactiondomain.DecisionSourceManager), result.Item.DecisionSource)
	require.Equal(t, testNow(), result.Item.DecidedAt)
	requireHashShape(t, result.Item.DecisionArtifactHash)
	require.Equal(t, artifact.Hash(repo.item.Decision.ArtifactBytes), result.Item.DecisionArtifactHash,
		"the answered hash does not cover the artifact the row stores")

	require.Equal(t, 2, manager.doCalls, "authorization and the atomic decision each use one transaction")
	require.Equal(t, 1, identity.signCalls)
	require.Equal(t, 1, repo.updateCalls)
	require.Len(t, auditor.appends, 1)
	require.Equal(t, audit.EventTypeTransactionDecided, auditor.appends[0].eventType)
	require.Equal(t, result.Item.DecisionArtifactHash, auditor.appends[0].payloadHash)
	require.Equal(t, testNow(), auditor.appends[0].occurredAt)

	// An approval commits a decision and nothing else: no attempt is adopted
	// and no result exists yet. API success is not a claim that anything was
	// signed with the account key.
	require.False(t, result.Item.SigningAttemptID.Valid)
	require.Empty(t, result.Item.TransactionHash)
	require.Empty(t, result.Item.ResultPayloadHash)
}

// The stored bytes are the pair the relay frame carries, and the signature in
// them stands over the canonical TransactionApproval body of core v0.3.0 —
// version 1, with the account identifier and manifest hash inside it.
//
// Both verdicts, and the axes decoded back out rather than assumed: the
// fixture's key epoch and account manifest hash are deliberately not the zero
// forms, so an adapter that hard-coded either would be caught here rather than
// agreeing with a fixture that seeded the same zero on both sides.
func TestDecideStoresTheSignedTransactionApprovalOfCoreV3(t *testing.T) {
	t.Parallel()

	for verdict, want := range map[transactiondomain.Decision]artifacts.Decision{
		transactiondomain.DecisionApproved: artifacts.DecisionAccepted,
		transactiondomain.DecisionRejected: artifacts.DecisionRejected,
	} {
		t.Run(string(verdict), func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: pendingTransaction(t)}
			identity := newTestIdentity(t, manager)
			service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

			require.NotZero(t, repo.item.KeyEpoch, "a zero-epoch fixture cannot catch a hard-coded epoch")

			result, err := service.Decide(t.Context(), decideDTO(repo, verdict))
			require.NoError(t, err)

			stored, err := artifact.Decode(repo.item.Decision.ArtifactBytes)
			require.NoError(t, err)

			expected := &artifacts.TransactionApproval{
				Version:             artifacts.ApprovalVersion,
				SignerID:            identity.signerID.UUID(),
				AccountID:           repo.item.AccountID.UUID(),
				IntentID:            repo.item.IntentID.UUID(),
				IntentHash:          repo.item.IntentHash,
				AccountManifestHash: testAccountManifestHash,
				KeyEpoch:            uint64(repo.item.KeyEpoch),
				Decision:            want,
				DecidedAtUnixMs:     testNow().UnixMilli(),
				IdentitySignature:   nil,
			}
			require.Equal(t, expected.Canonical(), stored.Canonical,
				"the stored canonical half is not the TransactionApproval body of this decision")

			expected.IdentitySignature = stored.IdentitySignature
			require.NoError(t, expected.Verify(identity.public),
				"the stored signature does not verify over the canonical body it is stored with")
			require.NoError(t, expected.Validate())

			decoded, err := artifacts.DecodeTransactionApproval(stored.Canonical)
			require.NoError(t, err)
			require.Equal(t, repo.item.AccountID.UUID(), decoded.AccountID)
			require.Equal(t, repo.item.IntentID.UUID(), decoded.IntentID)
			require.Equal(t, repo.item.IntentHash, decoded.IntentHash)
			require.Equal(t, testAccountManifestHash, decoded.AccountManifestHash,
				"the signed manifest hash is not the one the intent bytes carry")
			require.Equal(t, uint64(repo.item.KeyEpoch), decoded.KeyEpoch,
				"the signed key epoch is not the one the row carries")
			require.Equal(t, want, decoded.Decision)
			require.Equal(t, result.Item.DecidedAt.UnixMilli(), decoded.DecidedAtUnixMs,
				"the signed decision time is not the one the row stores")
		})
	}
}

// Repeating the SAME decision returns what is stored, signs nothing and adds
// no second link.
func TestDecideRepeatedWithTheSameVerdictReturnsTheStoredDecision(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	first, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	second, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	require.Equal(t, first.Item.DecisionArtifactHash, second.Item.DecisionArtifactHash)
	require.Equal(t, first.Item.DecidedAt, second.Item.DecidedAt)
	require.Equal(t, 1, identity.signCalls, "a repeat signed a second artifact")
	require.Equal(t, 1, repo.updateCalls)
	require.Len(t, auditor.appends, 1)
}

// An approval that has moved on to SIGNING, SIGNED or FAILED is still the
// manager's decision. Reading it back returns the same bytes rather than a
// refusal that the row is no longer pending — that is what makes the worker's
// resend possible at all.
func TestDecideReturnsTheStoredDecisionAfterTheTransactionMovedOn(t *testing.T) {
	t.Parallel()

	for _, state := range []transactiondomain.State{
		transactiondomain.StateSigning,
		transactiondomain.StateSigned,
		transactiondomain.StateFailed,
	} {
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: pendingTransaction(t)}
			identity := newTestIdentity(t, manager)
			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			first, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
			require.NoError(t, err)

			repo.item.State = state

			again, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
			require.NoError(t, err)
			require.Equal(t, first.Item.DecisionArtifactHash, again.Item.DecisionArtifactHash)
			require.Equal(t, 1, identity.signCalls)
			require.Len(t, auditor.appends, 1)
		})
	}
}

// A committed decision stays readable as itself after the signing window
// closes.
func TestDecideRepeatedAfterTheWindowClosedStillReturnsTheStoredDecision(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	first, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	repo.item.ExpiresAt = testNow().Add(-time.Second)

	second, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)
	require.Equal(t, first.Item.DecisionArtifactHash, second.Item.DecisionArtifactHash)
	require.Equal(t, 1, identity.signCalls)
}

// The opposite verdict on a decided transaction is a stable conflict.
func TestDecideWithTheOppositeVerdictIsAStableConflict(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	approved, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	for range 2 {
		_, conflictErr := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionRejected))
		require.ErrorIs(t, conflictErr, transactiondomain.ErrDecisionConflict)

		require.ErrorIs(t, conflictErr, errorz.TransactionDecisionConflict)
	}

	require.Equal(t, 1, identity.signCalls, "a conflicting decision was signed")
	require.Equal(t, 1, repo.updateCalls)
	require.Len(t, auditor.appends, 1)
	require.Equal(t, approved.Item.DecisionArtifactHash, repo.item.Decision.ArtifactHash)
	require.Equal(t, transactiondomain.StateApproved, repo.item.State)
}

// An audit append that fails rolls the whole decision back.
func TestDecideRollsBackWhenTheAuditAppendFails(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	auditor := &testAuditor{manager: manager, err: errTestDouble}
	service := newDecisionService(t, repo, manager, newTestIdentity(t, manager), auditor)

	_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.ErrorIs(t, err, errTestDouble)

	require.Nil(t, repo.updated, "the decision survived a failed audit append")
	require.Equal(t, transactiondomain.StatePendingDecision, repo.item.State)
	require.Nil(t, repo.item.Decision)
	require.Empty(t, auditor.appends)
}

// The row was decided between the read that produced the signature and the
// lock that would commit it. The unused signature is discarded: what comes
// back is the FIRST artifact.
func TestDecideDiscardsTheUnusedSignatureWhenTheRowWasDecidedFirst(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	winner := repo.item.Clone()
	winner.State = transactiondomain.StateApproved
	winner.Decision = &transactiondomain.StoredDecision{
		Decision:      transactiondomain.DecisionApproved,
		Source:        transactiondomain.DecisionSourceManager,
		ArtifactBytes: []byte("THE-FIRST-COMMITTED-ARTIFACT"),
		ArtifactHash:  artifact.Hash([]byte("THE-FIRST-COMMITTED-ARTIFACT")),
		DecidedAt:     testNow().Add(-time.Minute),
	}
	identity.onSign = func() { repo.locked = winner }

	result, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	require.Equal(t, winner.Decision.ArtifactHash, result.Item.DecisionArtifactHash,
		"the second signature was stored over the first")
	require.Equal(t, 1, identity.signCalls, "the signature was produced, and then discarded")
	require.Zero(t, repo.updateCalls)
	require.Empty(t, auditor.appends)
}

// One byte of a persisted axis differs between the row that was signed over
// and the row under the lock.
func TestDecideRefusesALockedRowWhoseImmutableAxesMovedByOneByte(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*transactiondomain.Transaction){
		"the intent hash": func(value *transactiondomain.Transaction) {
			value.IntentHash = testOtherIntentHash
		},
		"the account": func(value *transactiondomain.Transaction) {
			value.AccountID = ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-000000000299"))
		},
		"the key epoch": func(value *transactiondomain.Transaction) { value.KeyEpoch++ },
		"the intent identifier": func(value *transactiondomain.Transaction) {
			value.IntentID = ids.IntentID(uuid.MustParse("01993c3c-0000-7000-8000-000000000298"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: pendingTransaction(t)}
			auditor := &testAuditor{manager: manager}
			identity := newTestIdentity(t, manager)
			service := newDecisionService(t, repo, manager, identity, auditor)

			moved := repo.item.Clone()
			mutate(moved)
			identity.onSign = func() { repo.locked = moved }

			_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
			require.ErrorIs(t, err, transactiondomain.ErrImmutableMismatch)

			require.ErrorIs(t, err, errorz.TransactionImmutableMismatch)
			require.Zero(t, repo.updateCalls)
			require.Empty(t, auditor.appends)
		})
	}
}

// A transaction whose window has closed is refused before anything is signed.
func TestDecideRefusesAnExpiredTransactionWithoutSigning(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*testing.T, *transactiondomain.Transaction){
		"the window has passed": func(t *testing.T, value *transactiondomain.Transaction) {
			t.Helper()

			expireIntent(t, value, testNow().Add(-time.Second))
		},
		"the window closes exactly now": func(t *testing.T, value *transactiondomain.Transaction) {
			t.Helper()

			expireIntent(t, value, testNow())
		},
		"the row was swept": func(_ *testing.T, value *transactiondomain.Transaction) {
			value.State = transactiondomain.StateExpired
		},
		// The row claims a window the signed intent does not: the decision
		// path reads the intent's, so the manager cannot be shown an open
		// window over an intent that has already lapsed.
		"the row claims a window the intent does not": func(t *testing.T, value *transactiondomain.Transaction) {
			t.Helper()

			expireIntent(t, value, testNow().Add(-time.Second))
			value.ExpiresAt = testNow().Add(24 * time.Hour)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: pendingTransaction(t)}
			mutate(t, repo.item)

			identity := newTestIdentity(t, manager)
			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
			require.ErrorIs(t, err, transactiondomain.ErrExpired)

			require.ErrorIs(t, err, errorz.TransactionExpired)
			require.Zero(t, identity.signCalls, "an expired transaction was signed for")
			require.Equal(t, 1, manager.doCalls)
		})
	}
}

// A transaction its account's switch closed before any manager decided it
// is failed with no decision. A manager's approval of it afterwards is
// refused as not pending a decision: nothing is signed and nothing is
// appended, for a transaction no attempt can sign any more.
func TestAnApprovalOfAClosedTransactionIsRefused(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	require.NoError(t, repo.item.CloseForKeyEpoch(testNow()))

	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, identity, auditor)

	_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.ErrorIs(t, err, transactiondomain.ErrNotPending)
	require.ErrorIs(t, err, errorz.TransactionNotPending)
	require.ErrorContains(t, err, "this transaction is not pending a manager decision")
	require.Zero(t, identity.signCalls)
	require.Empty(t, auditor.appends)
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
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}

	identity := newTestIdentity(t, manager)
	identity.onSign = func() { clock.advance(5 * time.Second) }

	auditor := &testAuditor{manager: manager}
	service := newDecisionServiceOn(t, repo, manager, identity, auditor, clock)

	result, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.NoError(t, err)

	require.Equal(t, testNow(), result.Item.DecidedAt)
	require.Len(t, auditor.appends, 1)
	require.Equal(t, result.Item.DecidedAt, auditor.appends[0].occurredAt,
		"the audit link is timed by the commit rather than by the artifact it records")
	require.NotEqual(t, clock.instant, auditor.appends[0].occurredAt,
		"the clock did not move during signing — the test proves nothing")
}

// The signing window closed while the signature was being produced.
func TestDecideRefusesATransactionThatExpiredWhileItWasBeingSigned(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	expireIntent(t, repo.item, clock.instant.Add(time.Second))

	identity := newTestIdentity(t, manager)
	identity.onSign = func() { clock.advance(2 * time.Second) }

	auditor := &testAuditor{manager: manager}
	service := newDecisionServiceOn(t, repo, manager, identity, auditor, clock)

	_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.ErrorIs(t, err, transactiondomain.ErrExpired)

	require.ErrorIs(t, err, errorz.TransactionExpired)

	require.Equal(t, 1, identity.signCalls, "the signature was produced, and then discarded")
	require.Zero(t, repo.updateCalls, "a decision committed past its own deadline")
	require.Empty(t, auditor.appends)
	require.Equal(t, transactiondomain.StatePendingDecision, repo.item.State)
	require.Nil(t, repo.item.Decision)
}

// An intent identifier this signer never received is a stable not-found.
func TestDecideRefusesAnUnknownTransaction(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	_, err := service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pendingTransaction(t).IntentID.UUID(),
		Decision:      string(transactiondomain.DecisionApproved),
	})
	require.ErrorIs(t, err, transactiondomain.ErrNotFound)
	require.Zero(t, identity.signCalls)
	require.Equal(t, 1, manager.doCalls)
}

// A verdict that is neither of the two the domain has is refused before the
// aggregate is read — by the DomainMapper, which is where an unparsed word
// from the manager's surface becomes a domain value at all.
func TestDecideRefusesAVerdictThatIsNeitherApprovedNorRejected(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	service := newDecisionService(t, repo, manager, identity, &testAuditor{manager: manager})

	_, err := service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: repo.item.IntentID.UUID(), Decision: "MAYBE",
	})
	require.Error(t, err)

	require.ErrorIs(t, err, errorz.TransactionDecisionInvalid)
	require.Zero(t, identity.signCalls)
	require.Zero(t, manager.doCalls)
}

// A row that cannot yield a TransactionApproval — bytes that do not decode, a
// hash that does not cover the bytes, a negative epoch — is refused BEFORE the
// signature, not after: a signed artifact the Hub will reject is worse than a
// refusal, because the decision would already be committed against it.
func TestDecideRefusesAMalformedRowBeforeSigning(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*transactiondomain.Transaction){
		"an intent hash the stored bytes do not cover": func(value *transactiondomain.Transaction) {
			value.IntentHash = testOtherIntentHash
		},
		"intent bytes that do not decode": func(value *transactiondomain.Transaction) {
			value.IntentBytes = []byte("not-a-canonical-intent")
		},
		"a negative key epoch": func(value *transactiondomain.Transaction) { value.KeyEpoch = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: pendingTransaction(t)}
			mutate(repo.item)

			identity := newTestIdentity(t, manager)
			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
			require.Error(t, err)
			require.Zero(t, identity.signCalls, "a malformed approval was signed")
			require.Equal(t, 1, manager.doCalls)
			require.Empty(t, auditor.appends)
		})
	}
}

// A signer that cannot produce a signature commits nothing.
func TestDecideCommitsNothingWhenTheIdentityCannotSign(t *testing.T) {
	t.Parallel()

	for name, arrange := range map[string]func(*testIdentity){
		"the identity is unavailable": func(i *testIdentity) { i.metadataOn = errTestDouble },
		"signing fails":               func(i *testIdentity) { i.signErr = errTestDouble },
		"signing returns no signature": func(i *testIdentity) {
			i.emptySignature = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager, item: pendingTransaction(t)}
			identity := newTestIdentity(t, manager)
			arrange(identity)

			auditor := &testAuditor{manager: manager}
			service := newDecisionService(t, repo, manager, identity, auditor)

			_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
			require.Error(t, err)
			require.Equal(t, 1, manager.doCalls)
			require.Nil(t, repo.updated)
			require.Empty(t, auditor.appends)
		})
	}
}

// A write that matched no row is a storage failure rather than a silent
// success.
func TestDecideRefusesAWriteThatMatchedNoRow(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t), updateAffects: -1}
	auditor := &testAuditor{manager: manager}
	service := newDecisionService(t, repo, manager, newTestIdentity(t, manager), auditor)

	_, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
	require.Error(t, err)

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Empty(t, auditor.appends)
}

// expireIntent moves a fixture's window to expiresAt on BOTH sides of the row:
// the column and the signed intent bytes it stores.
//
// The decision path reads the intent's window rather than the column's, so a
// fixture that moved only the column would prove nothing about expiry -- and a
// fixture that moved only the intent would be a row the announcement gate
// refuses as contradicting itself.
func expireIntent(t *testing.T, value *transactiondomain.Transaction, expiresAt time.Time) {
	t.Helper()

	intent := pendingIntent(t)
	intent.ExpiresAtUnixMs = expiresAt.UnixMilli()

	value.IntentBytes = intent.Canonical()
	value.IntentHash = intent.Hash()
	value.ExpiresAt = expiresAt
}
