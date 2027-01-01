package announcementresponder_test

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/worldtest"
)

// The switch to a final certificate on the real library, worker, services
// and Postgres: a change of access run, self-tested, accepted and made final
// by every node of the world, as the hub assembles it, then delivered to the
// nodes, which switch the account to the share the final records and erase
// the shares below it.

// finalControl is the hub's final of draft: the draft with the acceptance
// every node of the world answered for it, delivered again to collect them
// and answered from storage, in the target version's order. The final is
// checked to continue the account's certificate at key epoch 0, as a hub
// checks it.
func (w *changeWorld) finalControl(t *testing.T, draft *artifacts.AccountCertificate) pairing.Control {
	t.Helper()

	control := pairing.Control{Class: pairing.ControlAccountCertificate, Canonical: draft.Canonical()}
	answers := announceAll(t, control, w.all()...)
	signed := make([]artifact.Signed, 0, len(answers))

	for _, frame := range answers {
		response := requireResponse(t, frame, pairing.ResponseCertificateAcceptance)
		control.Acceptances = append(control.Acceptances, response.Artifact)
		signed = append(signed, artifact.Signed{
			Canonical: response.Artifact.Canonical, IdentitySignature: response.Artifact.IdentitySignature,
		})
	}

	final, err := artifact.AssembleCertificate(control.Canonical, signed)
	require.NoError(t, err)

	verified := artifacts.VerifySuccessor(w.account.Certificate, final, testChains)
	failure, _ := verified.FirstFailure()
	require.Truef(t, verified.OK(), "the assembled final fails %q: %s", failure.Name, failure.Detail)

	return control
}

// requireStatedFinal holds when frame is node's statement that it stored the
// final of draft, under its identity key, and returns the statement.
func requireStatedFinal(
	t *testing.T, node *changeNode, frame *pairing.SignerFrame, draft *artifacts.AccountCertificate,
) *pairing.SignedArtifact {
	t.Helper()

	require.NotNil(t, frame, "node %s answered the final with silence", node.party.ID)
	require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
	require.NotNilf(t, frame.Answer.Stored, "node %s did not store the final: %+v", node.party.ID,
		frame.Answer.Verdict)

	stored, err := artifacts.DecodeCertificateStored(frame.Answer.Stored.Canonical)
	require.NoError(t, err)

	stored.IdentitySignature = frame.Answer.Stored.IdentitySignature
	require.NoError(t, stored.Verify(node.party.Identity.IdentityPublicKey))
	require.Equal(t, draft.Hash(), stored.CertificateHash)
	require.Equal(t, draft.KeyEpoch, stored.KeyEpoch)

	return frame.Answer.Stored
}

// requireSwitched holds when node holds the account on the final of draft:
// the share at its key epoch active and the only share below or at it, the
// epochs below retired, the epoch at it active, the account row active on
// the final, the final stored with its statement, and the switch recorded
// once.
func requireSwitched(
	t *testing.T, node *changeNode, world *changeWorld, draft *artifacts.AccountCertificate,
	stored *pairing.SignedArtifact,
) {
	t.Helper()

	accountID, keyEpoch := world.account.ID.UUID(), int64(draft.KeyEpoch)
	id := node.party.ID

	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = $2
		AND state = 'active'`, accountID, keyEpoch), "node %s's share of the final is not active", id)
	require.Zero(t, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch < $2`,
		accountID, keyEpoch), "node %s kept a share below the final", id)
	require.Zero(t, node.count(t, `SELECT count(*) FROM account_epochs WHERE account_id = $1 AND key_epoch < $2
		AND state <> 'retired'`, accountID, keyEpoch), "node %s kept an epoch below the final", id)
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_epochs WHERE account_id = $1 AND key_epoch = $2
		AND state = 'active'`, accountID, keyEpoch))
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM accounts WHERE account_id = $1 AND state = 'active'
		AND key_epoch = $2 AND active_certificate_hash = $3 AND account_manifest_hash = $4`,
		accountID, keyEpoch, draft.Hash(), strings.TrimPrefix(draft.AccountManifestHash, "sha256:")),
		"node %s's account is not on the final", id)
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
		AND key_epoch = $2 AND certificate_hash = $3 AND certificate_file IS NOT NULL AND stored_canonical = $4
		AND stored_signature = $5`, accountID, keyEpoch, draft.Hash(), stored.Canonical, stored.IdentitySignature))
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
		AND event_type = 'account_switched' AND event_payload_hash = $2`, accountID, draft.Hash()))
}

// A switch from an account active at key epoch 0 erases the active share
// before it activates the new one, in one unit that commits: every node,
// the holder new to the account included, answers the statement that it
// stored the final, holds the account on the final with the new share the
// only one, and answers the final delivered again with the same statement.
func TestTheSwitchDeletesBeforeItActivates(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	_, draft, _ := world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	final := world.finalControl(t, draft)
	nodes := world.all()

	answers := announceAll(t, final, nodes...)

	for index, node := range nodes {
		stored := requireStatedFinal(t, node, answers[index], draft)
		requireSwitched(t, node, world, draft, stored)
		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`,
			world.account.ID.UUID()))

		again := announceOne(t, node, final)
		require.Equal(t, stored, again.Answer.Stored, "node %s stated the final again", node.party.ID)
	}
}

// rowsHolding counts, through the owner connection, the rows of every table
// of the public schema with a column that holds mark: a bytea column as it
// is, any other as its text. The mark is compared inside the database and
// never leaves it.
func (n *changeNode) rowsHolding(t *testing.T, mark string) int {
	t.Helper()

	rows, err := n.fixtures.Query(t.Context(), `SELECT c.table_name, c.column_name, c.data_type
		FROM information_schema.columns AS c
		JOIN information_schema.tables AS s ON s.table_schema = c.table_schema AND s.table_name = c.table_name
		WHERE c.table_schema = 'public' AND s.table_type = 'BASE TABLE'
		ORDER BY c.table_name, c.ordinal_position`)
	require.NoError(t, err)

	type column struct{ table, name, kind string }

	columns, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (column, error) {
		var value column

		return value, row.Scan(&value.table, &value.name, &value.kind)
	})
	require.NoError(t, err)
	require.NotEmpty(t, columns)

	holding := 0

	for _, value := range columns {
		cast := pgx.Identifier{value.name}.Sanitize()
		if value.kind != "bytea" {
			cast = "convert_to(" + cast + "::text, 'UTF8')"
		}

		query := fmt.Sprintf(`SELECT count(*) FROM public.%s WHERE position(convert_to($1, 'UTF8') IN %s) > 0`,
			pgx.Identifier{value.table}.Sanitize(), cast)
		holding += n.count(t, query, mark)
	}

	return holding
}

// After a switch no row of any table holds a byte of a share below the
// final: each node's active share at key epoch 0 and its accepted share at
// key epoch 1, each marked with sealed bytes of its own the test made, are
// found by the scan once each before the switch to key epoch 2 and nowhere
// after it, and the node holds one share of the account, the one it
// switched to.
func TestAfterTheSwitchNoByteOfTheOldShareRemains(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	_, second, _ := world.acceptedChange(t, 2, parties[0].ID, parties[1].ID)
	final := world.finalControl(t, second)
	nodes := world.all()
	accountID := world.account.ID.UUID()

	marks := map[ids.SignerID][]string{}

	for _, node := range nodes {
		for _, keyEpoch := range []int64{0, 1} {
			mark := fmt.Sprintf("the sealed share at key epoch %d %s", keyEpoch, uuid.New())

			tag, err := node.fixtures.Exec(t.Context(), `UPDATE key_material SET sealed_bytes = convert_to($3, 'UTF8')
				WHERE account_id = $1 AND key_epoch = $2`, accountID, keyEpoch, mark)
			require.NoError(t, err)

			if tag.RowsAffected() == 1 {
				require.Equal(t, 1, node.rowsHolding(t, mark), "the scan does not find the marked share")
				marks[node.party.ID] = append(marks[node.party.ID], mark)
			}
		}
	}

	answers := announceAll(t, final, nodes...)

	for index, node := range nodes {
		requireSwitched(t, node, world, second, requireStatedFinal(t, node, answers[index], second))
		require.NotEmpty(t, marks[node.party.ID])

		for _, mark := range marks[node.party.ID] {
			require.Zero(t, node.rowsHolding(t, mark), "node %s holds a byte of a share below the final",
				node.party.ID)
		}

		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`, accountID))
	}
}

// At one node, the final at key epoch 2 switched to first and the final at
// key epoch 1 delivered after it, both continuing the state at key epoch 0:
// the later one is stored and answered stored, and changes nothing else:
// the node holds the account on the final at key epoch 2 with that share
// alone, and records no switch to the final at key epoch 1.
func TestAFinalArrivingAfterAHigherOneIsStoredNotApplied(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	_, first, _ := world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	_, second, _ := world.acceptedChange(t, 2, parties[0].ID, parties[1].ID)
	firstFinal, secondFinal := world.finalControl(t, first), world.finalControl(t, second)
	node := world.nodes[parties[0].ID]
	accountID := world.account.ID.UUID()

	switched := requireStatedFinal(t, node, announceOne(t, node, secondFinal), second)
	requireStatedFinal(t, node, announceOne(t, node, firstFinal), first)

	requireSwitched(t, node, world, second, switched)
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`, accountID))
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
		AND key_epoch = 1 AND certificate_hash = $2 AND certificate_file IS NOT NULL
		AND stored_canonical IS NOT NULL`, accountID, first.Hash()))
	require.Zero(t, node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
		AND event_type = 'account_switched' AND event_payload_hash = $2`, accountID, first.Hash()))
}

// A run of the account live at the switch ends with it: the holder new to
// the account, running a change at key epoch 2 whose envelopes it has not
// received, switches to the final at key epoch 1, which ends the run
// superseded and aborts it in the relay. The run's own envelopes, delivered
// after the switch, reach no library, and the run leaves no share: the node
// holds the account on the final with its share alone.
func TestARunFinishingAfterTheSwitchStoresNoShare(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	a, b, newcomer := parties[0], parties[1], parties[3]
	_, draft, _ := world.acceptedChange(t, 1, a.ID, b.ID)
	final := world.finalControl(t, draft)
	recipient := world.nodes[newcomer.ID]
	accountID := world.account.ID.UUID()

	later := ids.AttemptID(uuid.New())
	waiting := heldRun(t, world, world.changeControlAt(2, later, a.ID, b.ID), recipient)

	stored := requireStatedFinal(t, recipient, announceOne(t, recipient, final), draft)

	select {
	case <-waiting:
	case <-time.After(time.Minute):
		t.Fatal("the run live at the switch was not stopped")
	}

	require.False(t, recipient.relay.Registered(later), "the run live at the switch is still registered")
	require.Equal(t, 1, recipient.count(t, `SELECT count(*) FROM ceremony_attempts WHERE attempt_id = $1
		AND state = 'failed' AND error_code = 'superseded'`, later.UUID()))

	recipient.plane.setGate(nil)

	lateAnswers := func() []pairing.Answer {
		return slices.DeleteFunc(world.hub.Answered(), func(answer pairing.Answer) bool {
			return answer.Subject.AttemptID != later
		})
	}

	require.Eventually(t, func() bool { return len(lateAnswers()) > 0 }, time.Minute, 10*time.Millisecond,
		"the run's envelopes delivered after the switch were not answered")

	for _, answer := range lateAnswers() {
		require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), answer.Verdict)
	}

	require.Zero(t, recipient.received.of(later), "the library received a message of the run after the switch")

	requireSwitched(t, recipient, world, draft, stored)
	require.Zero(t, recipient.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = 2`,
		accountID), "the run left a share")
	require.Equal(t, 1, recipient.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`, accountID))
}

// requireUnswitched holds when node holds the account as before the final
// of draft: active at key epoch 0 with its share there unchanged, the share
// of the final's key epoch as shares, no final stored at that key epoch and
// no switch recorded.
func requireUnswitched(
	t *testing.T, node *changeNode, world *changeWorld, draft *artifacts.AccountCertificate, active []byte,
	shares int,
) {
	t.Helper()

	accountID := world.account.ID.UUID()

	require.Truef(t, bytes.Equal(active, node.activeSealed(t, world.account.ID)), "node %s's active share changed",
		node.party.ID)
	require.Equal(t, shares, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`, accountID))
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM accounts WHERE account_id = $1 AND state = 'active'
		AND key_epoch = 0`, accountID))
	require.Zero(t, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
		AND key_epoch = $2 AND certificate_file IS NOT NULL`, accountID, int64(draft.KeyEpoch)))
	require.Zero(t, node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
		AND event_type = 'account_switched'`, accountID))
}

// A share that does not open under its own binding switches nothing and
// erases nothing: a stayer whose accepted share at key epoch 1 holds the
// sealed bytes of its share at key epoch 0, sealed under another binding,
// answers the final no_share and keeps both shares and the account as they
// were.
func TestAShareThatDoesNotOpenIsNotSwitchedTo(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	_, draft, _ := world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	final := world.finalControl(t, draft)
	node := world.nodes[parties[0].ID]
	active := node.activeSealed(t, world.account.ID)

	tag, err := node.fixtures.Exec(t.Context(), `UPDATE key_material SET sealed_bytes = (SELECT sealed_bytes
		FROM key_material WHERE account_id = $1 AND key_epoch = 0) WHERE account_id = $1 AND key_epoch = 1`,
		world.account.ID.UUID())
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected())

	requireRefused(t, announceOne(t, node, final), pairing.RefusalReasonNoShare)
	requireUnswitched(t, node, world, draft, active, 2)
}

// A node raised from a snapshot taken before the change, which holds no
// share of the final and no row of its certificate, answers the final
// no_share and writes nothing.
func TestANodeFromAnOlderSnapshotAnswersNoShare(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	_, draft, _ := world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	final := world.finalControl(t, draft)
	node := world.nodes[parties[1].ID]
	active := node.activeSealed(t, world.account.ID)

	for _, statement := range []string{
		`DELETE FROM key_material WHERE account_id = $1 AND key_epoch = 1`,
		`DELETE FROM account_certificates WHERE account_id = $1 AND key_epoch = 1`,
	} {
		_, err := node.fixtures.Exec(t.Context(), statement, world.account.ID.UUID())
		require.NoError(t, err)
	}

	requireRefused(t, announceOne(t, node, final), pairing.RefusalReasonNoShare)
	requireUnswitched(t, node, world, draft, active, 1)
	require.Zero(t, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
		AND key_epoch = 1`, world.account.ID.UUID()))
}

// changeIntent is a transfer from the world's account at keyEpoch under its
// manifest of manifestHash, valid for an hour.
func (w *changeWorld) changeIntent(t *testing.T, keyEpoch uint64, manifestHash string) *artifacts.TransactionIntent {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: fixtureChainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 21000, MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
		To:    "0x000000000000000000000000000000000000dEaD",
		Value: "10000000000000000",
	})
	require.NoError(t, err)

	now := time.Now().UTC()
	intent := &artifacts.TransactionIntent{
		Version: artifacts.IntentVersion, IntentID: uuid.Must(uuid.NewV7()), AccountID: w.account.ID.UUID(),
		AccountManifestHash: manifestHash, KeyEpoch: keyEpoch, ChainGID: fixtureCAIP2,
		Kind: evm.ActionTransfer.Kind(), Payload: payload, CreatedAtUnixMs: now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, intent.Validate())

	return intent
}

// announceIntent hands node the hub's decision request for intent, which
// the node stores undecided and does not answer.
func announceIntent(t *testing.T, node *changeNode, intent *artifacts.TransactionIntent) {
	t.Helper()

	frame := announceOne(t, node, pairing.Control{
		Class: pairing.ControlTransactionDecision, Canonical: intent.Canonical(),
	})
	require.Nil(t, frame, "node %s answered an undecided transaction", node.party.ID)
}

// intentRow is the state and failure code of a node's transaction.
type intentRow struct{ state, code string }

// stateOfIntent is the state and failure code of node's transaction of
// intent.
func (n *changeNode) stateOfIntent(t *testing.T, intent *artifacts.TransactionIntent) intentRow {
	t.Helper()

	var row intentRow

	require.NoError(t, n.fixtures.QueryRow(t.Context(), `SELECT state, COALESCE(failure_code, '') FROM transactions
		WHERE intent_id = $1`, intent.IntentID).Scan(&row.state, &row.code))

	return row
}

// The switch closes the node's transactions of the key epoch the account
// leaves: an intent of key epoch 0 each node stored undecided before the
// switch is failed with the key epoch change after it.
func TestTheSwitchClosesTransactionsOfTheOldEpoch(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	_, draft, _ := world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	final := world.finalControl(t, draft)
	stayers := []*changeNode{world.nodes[parties[0].ID], world.nodes[parties[1].ID]}
	intent := world.changeIntent(t, 0, world.account.Manifest.Hash())

	for _, node := range stayers {
		announceIntent(t, node, intent)

		require.Equal(t, string(transactiondomain.StatePendingDecision), node.stateOfIntent(t, intent).state)
	}

	answers := announceAll(t, final, stayers...)

	for index, node := range stayers {
		requireStatedFinal(t, node, answers[index], draft)

		require.Equal(t, intentRow{state: string(transactiondomain.StateFailed),
			code: transactiondomain.ReasonKeyEpochChanged}, node.stateOfIntent(t, intent),
			"node %s kept the intent of key epoch 0", node.party.ID)
	}
}

// approvals is the party's API custodian as the decision service's
// identity: the node's identity, and its signature of its managers'
// approval of a transaction.
type approvals struct{ party worldtest.Party }

func (a approvals) Metadata(ctx context.Context) (domainsigner.Identity, error) {
	return a.party.Custodian.Metadata(ctx)
}

func (a approvals) SignTransactionDecisionCanonical(
	ctx context.Context, value domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	return a.party.SignTransactionApproval(ctx, value)
}

// managerDecisions is a node's decision service, as the API process runs it
// over the node's database, with the manager it decides as.
type managerDecisions struct {
	service   *transactionservice.Service
	principal auth.Principal
}

// approve has node's manager approve intent, through the API process's own
// decision service over the node's database.
func (n *changeNode) approve(t *testing.T, intent *artifacts.TransactionIntent) {
	t.Helper()

	if n.decisions == nil {
		now := func() time.Time { return time.Now().UTC() }
		handle := postgres.NewHandle(n.fixtures)
		manager := postgres.NewManager(handle)
		users, principal := authtest.SeedPostgres(t, handle, manager, now)

		service, err := transactionservice.New(transactionservice.Params{
			Authorizer:   authtest.NewAuthorizer(users, manager, now),
			Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(handle), n.party.Custodian),
			DomainMapper: transactionservice.NewDomainMapper(),
			Identity:     approvals{party: n.party},
			Manager:      manager,
			Repo:         postgres.NewTransactionRepo(handle),
			RespMapper:   transactionservice.NewRespMapper(),
			Now:          now,
		})
		require.NoError(t, err)

		n.decisions = &managerDecisions{service: service, principal: principal}
	}

	decided, err := n.decisions.service.DecideAuthenticated(t.Context(), n.decisions.principal,
		transactionservice.DecideDTO{
			TransactionID: intent.IntentID, Decision: string(transactiondomain.DecisionApproved),
		})
	require.NoError(t, err)
	require.Equal(t, string(transactiondomain.StateApproved), decided.Item.State)
}

// signingQuorum is the nodes of ids as a signing quorum: ascending by signer
// id, as the hub names it.
func signingQuorum(nodes ...*changeNode) ([]ids.SignerID, []*changeNode) {
	slices.SortFunc(nodes, func(x, y *changeNode) int { return x.party.ID.Compare(y.party.ID) })

	quorum := make([]ids.SignerID, len(nodes))
	for index, node := range nodes {
		quorum[index] = node.party.ID
	}

	return quorum, nodes
}

// signingControl is the hub's signing attempt of intent by quorum.
func signingControl(intent *artifacts.TransactionIntent, quorum []ids.SignerID) pairing.Control {
	now := time.Now().UTC()

	return pairing.Control{
		Class: pairing.ControlSigningAttempt, Canonical: intent.Canonical(), QuorumSignerIDs: quorum,
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), StartsAtUnixMs: now.UnixMilli(),
		DeadlineUnixMs: now.Add(10 * time.Minute).UnixMilli(),
	}
}

// requireSignedByTheAccount has members, a signing quorum, store, approve
// and sign intent, and holds when the transaction the first of them
// assembles names the intent's key epoch and manifest and recovers to the
// address of the account's key.
func (w *changeWorld) requireSignedByTheAccount(
	t *testing.T, intent *artifacts.TransactionIntent, members ...*changeNode,
) {
	t.Helper()

	quorum, ordered := signingQuorum(members...)

	for _, member := range ordered {
		announceIntent(t, member, intent)
		member.approve(t, intent)
	}

	answers := announceAll(t, signingControl(intent, quorum), ordered...)

	response := requireResponse(t, answers[0], pairing.ResponseTransactionResult)

	for _, answer := range answers[1:] {
		require.Nil(t, answer, "a participant answered a result it did not assemble")
	}

	result, err := artifacts.DecodeTransactionResult(response.Artifact.Canonical)
	require.NoError(t, err)
	require.Equal(t, intent.KeyEpoch, result.KeyEpoch)
	require.Equal(t, intent.AccountManifestHash, result.AccountManifestHash)

	var signed types.Transaction

	require.NoError(t, signed.UnmarshalBinary(result.RawTransaction))

	sender, err := types.Sender(types.LatestSignerForChainID(signed.ChainId()), &signed)
	require.NoError(t, err)

	chainAccount, err := chain.NewAccount(w.account.Manifest.AddressFormat, w.account.Certificate.PublicKey)
	require.NoError(t, err)

	address, err := evm.DeriveAddress(chainAccount)
	require.NoError(t, err)
	require.Equal(t, address, sender.Hex(), "the signature does not verify under the account's key")
}

// After the switch the account signs with the new shares: three signers
// run the change, self-test every minimal quorum, accept the draft and
// switch to the final; then a quorum of a stayer and the holder new to the
// account signs a transfer of the account at the new key epoch, and the
// signed transaction recovers to the account's address, the key the
// account had before the change.
func TestAfterTheSwitchTheAccountSignsWithTheNewShares(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	a, b, newcomer := parties[0], parties[1], parties[3]
	_, draft, _ := world.acceptedChange(t, 1, a.ID, b.ID)
	final := world.finalControl(t, draft)
	nodes := world.all()

	for index, frame := range announceAll(t, final, nodes...) {
		requireStatedFinal(t, nodes[index], frame, draft)
	}

	require.Equal(t, world.account.Certificate.PublicKey, draft.PublicKey)
	world.requireSignedByTheAccount(t, world.changeIntent(t, draft.KeyEpoch, draft.AccountManifestHash),
		world.nodes[a.ID], world.nodes[newcomer.ID])
}

// removedNode is the node of the party a later version of the world's vault
// removed: it holds the vault's first version and the account's final at
// key epoch 0 with its share, and has given up its seat for the later
// version, as a node shown that version records it.
func (w *changeWorld) removedNode(t *testing.T, party worldtest.Party) *changeNode {
	t.Helper()

	database := pgtest.Clone(t)
	worldtest.StoreNode(t, database, party, w.account.Certificate.VaultManifest, &w.account)
	worldtest.GiveUpSeat(t, database, party, w.lineage[len(w.lineage)-1])

	node := newChangeNode(t, w.hub, party, database)
	node.storeFinal(t, w.account.Certificate)

	return node
}

// A node a later version of the vault removed keeps signing for an account
// that stands on the earlier version: with that version final at every
// other node and the removed node's seat given up, the removed node and a
// holder that stays sign a transfer of the account at key epoch 0, and the
// transaction recovers to the account's address. Once the account is
// switched to the later version, a signing session that names the removed
// node is refused by the holder that stays, and nothing is signed.
func TestARemovedNodeKeepsSigningForAnAccountOnItsVersion(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	a, b, lost := parties[0], parties[1], parties[2]
	removed := world.removedNode(t, lost)
	stayer := world.nodes[a.ID]

	world.requireSignedByTheAccount(t, world.changeIntent(t, 0, world.account.Manifest.Hash()), stayer, removed)

	_, draft, _ := world.acceptedChange(t, 1, a.ID, b.ID)
	final := world.finalControl(t, draft)
	nodes := world.all()

	for index, frame := range announceAll(t, final, nodes...) {
		requireStatedFinal(t, nodes[index], frame, draft)
	}

	intent := world.changeIntent(t, draft.KeyEpoch, draft.AccountManifestHash)
	announceIntent(t, stayer, intent)
	stayer.approve(t, intent)

	quorum, _ := signingQuorum(stayer, removed)
	control := signingControl(intent, quorum)

	requireRefused(t, announceOne(t, stayer, control), pairing.RefusalReasonAttemptFailed)
	require.Equal(t, 1, stayer.count(t, `SELECT count(*) FROM ceremony_attempts WHERE attempt_id = $1
		AND state = 'failed' AND error_code = $2`, control.AttemptID.UUID(),
		string(account.AttemptFailureRosterUntrusted)), "the session naming the removed node was not refused")
	require.NotEqual(t, string(transactiondomain.StateSigned), stayer.stateOfIntent(t, intent).state)
}

// A switch whose unit fails at its last statement, after the shares below
// the final were erased, leaves the previous state whole: with the database
// refusing the switch's audit event, the stayer answers nothing, its share
// at key epoch 0 is active with the same sealed hash, its accepted share
// stays accepted, the account stands on its previous certificate and no
// final is stored. Once the database accepts the event, the final delivered
// again is switched to.
func TestASwitchThatFailsAtItsLastStatementLeavesThePreviousStateWhole(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	_, draft, _ := world.acceptedChange(t, 1, parties[0].ID, parties[1].ID)
	final := world.finalControl(t, draft)
	node := world.nodes[parties[0].ID]
	accountID := world.account.ID.UUID()

	active, found, err := postgres.NewKeyShareRepo(node.handle).Get(t.Context(), world.account.ID, 0)
	require.NoError(t, err)
	require.True(t, found)

	for _, statement := range []string{
		`CREATE FUNCTION refuse_the_switch() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'the switch is refused'; END $$`,
		`CREATE TRIGGER refuse_the_switch BEFORE INSERT ON audit_events FOR EACH ROW
		WHEN (NEW.event_type = 'account_switched') EXECUTE FUNCTION refuse_the_switch()`,
	} {
		_, err := node.fixtures.Exec(t.Context(), statement)
		require.NoError(t, err)
	}

	frame, err := node.worker.Announce(t.Context(), final, nil)
	require.ErrorContains(t, err, "the switch is refused", "the unit did not fail at the switch's audit event")
	require.Nil(t, frame)

	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = 0
		AND state = 'active' AND sealed_hash = $2`, accountID, active.SealedHash),
		"the active share did not stay as it was")
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = 1
		AND state = 'accepted'`, accountID))
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM accounts WHERE account_id = $1 AND state = 'active'
		AND key_epoch = 0 AND active_certificate_hash = $2`, accountID, world.account.Certificate.Hash()))
	require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_epochs WHERE account_id = $1 AND key_epoch = 0
		AND state = 'active'`, accountID))
	require.Zero(t, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
		AND key_epoch = 1 AND certificate_file IS NOT NULL`, accountID))

	_, err = node.fixtures.Exec(t.Context(), `DROP TRIGGER refuse_the_switch ON audit_events`)
	require.NoError(t, err)

	requireSwitched(t, node, world, draft, requireStatedFinal(t, node, announceOne(t, node, final), draft))
}
