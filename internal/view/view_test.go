package view_test

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakeaccount"
	"github.com/vilna-io/vks-signer/internal/view"
)

const (
	vaultHash       = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	artifactHash    = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	intentHash      = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	canonicalHash   = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	previousHash    = "sha256:6666666666666666666666666666666666666666666666666666666666666666"
	certificateHash = "sha256:7777777777777777777777777777777777777777777777777777777777777777"
	fingerprint     = "sha256:8888888888888888888888888888888888888888888888888888888888888888"
)

// The vault's public identifier is the manifest's VaultID, and the projection
// mirrors the roster and the access rule exactly as the manifest states them.
// A participant's required-ness is the join of the roster with the rule's
// required set, so that derivation is asserted on both participants rather
// than assumed.
func TestVaultMirrorsTheManifestRosterAndRule(t *testing.T) {
	t.Parallel()

	value := testVault(t)

	got := view.NewVault(value)

	require.Equal(t, value.VaultID.UUID(), got.VaultID)
	require.Equal(t, "accepted", got.State)
	require.Equal(t, value.VaultHash, got.VaultHash)
	require.Equal(t, value.Manifest.Hash(), got.VaultHash)

	require.Len(t, got.Participants, 2)
	require.Equal(t, value.Manifest.Participants[0].SignerID, got.Participants[0].SignerID)
	require.True(t, got.Participants[0].Required, "the rule's required signer is rendered as required")
	require.Equal(t, value.Manifest.Participants[1].SignerID, got.Participants[1].SignerID)
	require.False(t, got.Participants[1].Required, "an optional-only signer is not rendered as required")

	require.Equal(t, []uuid.UUID{value.Manifest.Participants[0].SignerID}, got.AccessRule.RequiredSignerIDs)
	require.Equal(t, []uuid.UUID{value.Manifest.Participants[1].SignerID}, got.AccessRule.AdditionalSignerIDs)
	require.Equal(t, 1, got.AccessRule.ThresholdK)
	require.False(t, got.DecidedAt.IsZero())
}

// The exact signed decision artifact is storage, not a projection: the
// contract exposes its hash and nothing else. This test walks the whole
// rendered value rather than naming fields, so a field added later cannot
// smuggle the bytes back in.
func TestVaultProjectionCarriesNoDecisionArtifactBytes(t *testing.T) {
	t.Parallel()

	value := testVault(t)
	value.Acceptance.ArtifactBytes = []byte("DECISION-ARTIFACT-BYTES-MUST-NOT-BE-PROJECTED")

	requireNoBytes(t, view.NewVault(value), value.Acceptance.ArtifactBytes)
}

// An invited vault has no decision time at all, rather than a zero a client
// would have to tell apart from a real one.
func TestVaultLeavesTheDecisionTimeEmptyWhileInvited(t *testing.T) {
	t.Parallel()

	value := testVault(t)
	value.State = vault.StateInvited
	value.DecidedAt = null.Null[time.Time]{}
	value.Acceptance = nil

	got := view.NewVault(value)

	require.Equal(t, "invited", got.State)
	require.True(t, got.DecidedAt.IsZero())
}

// An account's public identifier is its AccountID; the provisioning axes stay
// absent until provisioning fills them, and the converged public key is
// public by definition.
func TestAccountMapsTheProvisionedAxes(t *testing.T) {
	t.Parallel()

	value := testAccount(t)

	got := view.NewAccount(value)

	require.Equal(t, value.AccountID.UUID(), got.AccountID)
	require.Equal(t, value.VaultID.UUID(), got.VaultID)
	require.Equal(t, "evm", got.AddressFormat)
	require.Equal(t, "evm", got.ChainFamily)
	require.Equal(t, "active", got.State)
	require.Equal(t, int64(1), got.KeyEpoch)
	require.Equal(t, value.PublicKey, got.PublicKey)
	require.Equal(t, "0x1111111111111111111111111111111111111111", got.Address.Val)
	require.Equal(t, certificateHash, got.CertificateHash.Val)
}

func TestAccountLeavesUnprovisionedAxesAbsent(t *testing.T) {
	t.Parallel()

	// The factory's provisioning row is exactly the shape this case is
	// about: the domain's own constructor has filled the axes adoption
	// fills, and no axis DKG has not produced yet exists.
	value := fakeaccount.Account()

	got := view.NewAccount(value)

	require.Equal(t, "provisioning", got.State)
	require.False(t, got.Address.Valid)
	require.False(t, got.CertificateHash.Valid)
	require.False(t, got.FailureCode.Valid)
	require.Empty(t, got.PublicKey)
}

// The account manifest is storage: the projection exposes the public shadow
// the contract names, never the canonical artifact the key epoch belongs to.
func TestAccountProjectionCarriesNoManifestBytes(t *testing.T) {
	t.Parallel()

	value := testAccount(t)

	requireNoBytes(t, view.NewAccount(value), value.Manifest.Canonical())
}

// The transaction the manager reads is the description lines, the warnings
// and the intent hash; kind and chain gid ride along as plain columns.
func TestTransactionProjectsTheFamilyViewAndKind(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)
	value.State = transactiondomain.StateApproved
	value.Decision = &transactiondomain.StoredDecision{
		Decision:      transactiondomain.DecisionApproved,
		Source:        transactiondomain.DecisionSourceManager,
		ArtifactBytes: []byte{0x03, 0x04},
		ArtifactHash:  artifactHash,
		DecidedAt:     time.Unix(300, 0).UTC(),
	}

	got := view.NewTransaction(value)

	require.Equal(t, value.IntentID.UUID(), got.TransactionID)
	require.Equal(t, value.AccountID.UUID(), got.AccountID)
	require.Equal(t, "transfer", got.Kind)
	require.Equal(t, "eip155:11155111", got.ChainGID)
	require.JSONEq(t, testViewBody, string(got.View.Body),
		"the projection did not carry the family's own view body")
	require.Equal(t, "transaction", got.ResultForm)
	require.Equal(t, []string{"0xdead", "0xbeef"}, got.Digests,
		"the digests are not the contract's 0x-and-lowercase-hex form, in plan order")
	require.Equal(t, intentHash, got.IntentHash)
	require.Equal(t, "approved", got.Decision)
	require.Equal(t, "manager", got.DecisionSource)
	require.Equal(t, artifactHash, got.DecisionArtifactHash)
	require.False(t, got.DecidedAt.IsZero())
}

// Once a signature exists, the form on the projection is the form the family
// ACTUALLY assembled, not the one it announced it would.
//
// The two are the same for every intent the family builds normally, so the
// fixture makes them disagree on purpose: the announcement says
// "transaction", the stored result says "ingredient", and a projection
// reading the wrong one would tell a manager to broadcast bytes no network
// accepts. Which of the two is a fact is the whole point of storing both.
func TestTransactionProjectsTheResultsOwnFormOverTheAnnouncedOne(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)
	require.Equal(t, chain.FormTransaction, value.View.Form,
		"the fixture must announce the form the result then contradicts")

	value.State = transactiondomain.StateSigned
	value.Result = &transactiondomain.StoredResult{
		RawTransaction:  []byte{0x01, 0x02},
		TransactionHash: "0xabc",
		PayloadBytes:    []byte{0x03, 0x04},
		PayloadHash:     artifactHash,
		Form:            chain.FormIngredient,
	}

	got := view.NewTransaction(value)

	require.Equal(t, "ingredient", got.ResultForm)
	require.Equal(t, "0xabc", got.TransactionHash)
}

// And the other half of the same rule: with no result, the announcement is
// the only answer there is, so it is the one shown.
func TestTransactionProjectsTheAnnouncedFormUntilAResultExists(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)
	value.View.Form = chain.FormIngredient

	got := view.NewTransaction(value)

	require.Nil(t, value.Result, "this case is about a row with no result at all")
	require.Equal(t, "ingredient", got.ResultForm)
	require.Empty(t, got.TransactionHash)
}

// The canonical intent bytes are storage. The projection exposes the family's
// typed view, which is what a manager reviews, and never the framed artifact
// around it.
func TestTransactionProjectionCarriesNoCanonicalIntentBytes(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)

	requireNoBytes(t, view.NewTransaction(value), value.IntentBytes)
}

// Local participation is visible without inventing a result, hash or failure.
func TestTransactionOfAParticipantWithNoResultClaimsNothingItCannotShow(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)
	value.State = transactiondomain.StateParticipationCompleted
	value.SigningAttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))

	got := view.NewTransaction(value)

	require.Equal(t, string(transactiondomain.StateParticipationCompleted), got.State)
	require.True(t, got.SigningAttemptID.Valid, "the attempt the participation belongs to is not named")
	require.Equal(t, value.SigningAttemptID.UUID(), got.SigningAttemptID.Val)

	require.Empty(t, got.TransactionHash, "a participant claimed a hash it never assembled")
	require.Empty(t, got.ResultPayloadHash, "a participant claimed a result it never assembled")
	require.False(t, got.FailureCode.Valid, "a participation that succeeded was rendered as a failure")
	require.False(t, got.FailureDetail.Valid)
}

// An audit event's public identifier is its EventID; the optional vault and
// account axes are carried as pointers so "not about a vault" stays
// distinguishable, and the chain's own evidence — the canonical bytes and the
// identity signature over them — stays out of the projection.
func TestAuditEventProjectsHashesAndNotTheSignedBytes(t *testing.T) {
	t.Parallel()

	value := testAuditEvent(t)

	got := view.NewAuditEvent(value)

	require.Equal(t, value.EventID.UUID(), got.AuditEventID)
	require.Equal(t, value.SignerID.UUID(), got.SignerID)
	require.Equal(t, value.VaultID.Val.UUID(), got.VaultID.Val)
	require.Equal(t, value.AccountID.Val.UUID(), got.AccountID.Val)
	require.Equal(t, int64(7), got.Sequence)
	require.Equal(t, "hub_paired", got.EventType)
	require.Equal(t, canonicalHash, got.CanonicalHash)
	require.Equal(t, previousHash, got.PreviousEventHash)

	requireNoBytes(t, got, value.CanonicalBytes, value.IdentitySignature)
}

// The first link of the chain has no predecessor, and that emptiness is a
// value: it is what makes a chain's head identifiable.
func TestAuditEventLeavesTheChainHeadWithoutAPredecessor(t *testing.T) {
	t.Parallel()

	value := testAuditEvent(t)
	value.Sequence = 0
	value.PreviousEventHash = null.Null[string]{}

	got := view.NewAuditEvent(value)

	require.Empty(t, got.PreviousEventHash)
}

// The committed pairing is safe to show in full: a Hub identity public key is
// public, and the endpoint is where this signer's runtime dials.
func TestHubPairingProjectsTheCommittedSingleton(t *testing.T) {
	t.Parallel()

	value := &pairing.HubPairing{
		HubID:               ids.HubID(uuid.Must(uuid.NewV7())),
		IdentityPublicKey:   []byte{0x01, 0x02, 0x03},
		IdentityFingerprint: fingerprint,
		Endpoint:            "127.0.0.1:9443",
		SessionGeneration:   3,
		PairedAt:            time.Unix(100, 0).UTC(),
	}

	got := view.NewHubPairing(value)

	require.Equal(t, value.HubID.UUID(), got.HubID)
	require.Equal(t, []byte{0x01, 0x02, 0x03}, got.IdentityPublicKey)
	require.Equal(t, fingerprint, got.IdentityFingerprint)
	require.Equal(t, "127.0.0.1:9443", got.Endpoint)
	require.Equal(t, time.Unix(100, 0).UTC(), got.PairedAt)
}

// An absent pairing projects to the zero value rather than panicking. Both
// constructors take a pointer whose nil is a state this API reports, and a
// caller that reached them with one has a bug worth seeing as an empty
// projection rather than as a 500 with a stack behind it.
func TestTheHubPairingProjectionsTolerateAnAbsentValue(t *testing.T) {
	t.Parallel()

	require.NotPanics(t, func() {
		require.Equal(t, view.HubPairing{}, view.NewHubPairing(nil))
		require.Equal(t, view.PendingHubPairing{}, view.NewPendingHubPairing(nil))
	})
}

// The pager the API returns is the one the application resolved, not the one
// the client asked for: a clamped limit and a defaulted order are what the
// caller must be told.
func TestPagerReportsTheResolvedPageAndItsTotal(t *testing.T) {
	t.Parallel()

	pager, err := paging.Rules[vault.OrderBy]{
		MaxLimit: 100, DefaultLimit: 30, DefaultOrder: vault.OrderByReceivedAt,
		AllowedOrder: vault.OrderByValues(),
	}.MustValid().New(1000, 2, "expires_at", true)
	require.NoError(t, err)

	got := view.NewPager(pager.ToPagerParams(), 250)

	require.Equal(t, int64(100), got.Limit)
	require.Equal(t, int64(2), got.Page)
	require.Equal(t, "expires_at", got.OrderBy)
	require.True(t, got.Desc)
	require.Equal(t, int64(250), got.Total)
	require.Equal(t, int64(3), got.TotalPages)
}

// An empty collection is page 1 of 1, never page 1 of 0: the contract's
// total_pages has a minimum of 1 and a zero would fail its own validator.
func TestPagerReportsOnePageWhenNothingMatches(t *testing.T) {
	t.Parallel()

	pager, err := paging.Rules[vault.OrderBy]{
		MaxLimit: 100, DefaultLimit: 30, DefaultOrder: vault.OrderByReceivedAt,
		AllowedOrder: vault.OrderByValues(),
	}.MustValid().New(0, 0, "", false)
	require.NoError(t, err)

	got := view.NewPager(pager.ToPagerParams(), 0)

	require.Equal(t, int64(1), got.TotalPages)
	require.Equal(t, int64(0), got.Total)
}

// ── fixtures ──────────────────────────────────────────────────────────────

func testVault(t *testing.T) *vault.Vault {
	t.Helper()

	decidedAt := time.Unix(300, 0).UTC()
	vaultID := uuid.Must(uuid.NewV7())
	owner := uuid.Must(uuid.NewV7())
	optional := uuid.Must(uuid.NewV7())

	manifest := artifacts.VaultManifest{
		Version: 1,
		VaultID: vaultID,
		Participants: []artifacts.Participant{
			{
				SignerID:                 owner,
				IdentityKeyFingerprint:   protocolFingerprint(t, 1),
				EncryptionKeyFingerprint: protocolFingerprint(t, 2),
			},
			{
				SignerID:                 optional,
				IdentityKeyFingerprint:   protocolFingerprint(t, 3),
				EncryptionKeyFingerprint: protocolFingerprint(t, 4),
			},
		},
		AccessRule: accessrule.Rule{
			Required:  []accessrule.SignerID{owner},
			Optional:  []accessrule.SignerID{optional},
			Threshold: 1,
		},
		CreatedAtUnixMs: 1_700_000_100_000,
		ExpiresAtUnixMs: 1_700_000_400_000,
	}

	return &vault.Vault{
		VaultID:   ids.VaultID(manifest.VaultID),
		State:     vault.StateAccepted,
		VaultHash: manifest.Hash(),
		Manifest:  manifest,
		Acceptance: &vault.StoredAcceptance{
			Source:        vault.DecisionSourceManager,
			ArtifactBytes: []byte{0x03, 0x04},
			ArtifactHash:  artifactHash,
			DecidedAt:     decidedAt,
		},
		ReceivedAt: time.Unix(100, 0).UTC(),
		ExpiresAt:  time.Unix(400, 0).UTC(),
		DecidedAt:  null.From(decidedAt),
		CreatedAt:  time.Unix(100, 0).UTC(),
		UpdatedAt:  decidedAt,
	}
}

func testAccount(t *testing.T) *account.Account {
	t.Helper()

	address := "0x1111111111111111111111111111111111111111"
	certificate := certificateHash

	return &account.Account{
		AccountID:             ids.AccountID(uuid.Must(uuid.NewV7())),
		VaultID:               ids.VaultID(uuid.Must(uuid.NewV7())),
		AddressFormat:         protocol.AddressFormatEVM,
		Family:                protocol.FamilyEVM,
		Suite:                 protocol.SuiteCBMPCEcdsaMPACv1,
		KeyEpoch:              1,
		State:                 account.StateActive,
		PublicKey:             []byte{0x02, 0xaa, 0xbb},
		Address:               null.From(address),
		ActiveCertificateHash: null.From(certificate),
		CreatedAt:             time.Unix(1, 0).UTC(),
		UpdatedAt:             time.Unix(2, 0).UTC(),
	}
}

// testViewBody is the family JSON the transaction fixture carries: an EVM
// transfer in the shape the signer contract declares, so the projection is
// exercised over what the column really holds rather than an arbitrary blob.
const testViewBody = `{"family":"evm","action":{"kind":"transfer","chain_id":"11155111",` +
	`"payment":{"mode":"self","nonce":"1","gas_limit":"21000",` +
	`"max_fee_per_gas":"30000000000","max_priority_fee_per_gas":"1000000000"},` +
	`"event":{"to":"0x1111111111111111111111111111111111111111","value":"10000000000000000"},` +
	`"built":null}` + `}`

func testTransaction(t *testing.T) *transactiondomain.Transaction {
	t.Helper()

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(uuid.Must(uuid.NewV7())),
		AccountID:   ids.AccountID(uuid.Must(uuid.NewV7())),
		Kind:        evm.ActionTransfer.Kind(),
		ChainGID:    "eip155:11155111",
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: []byte("INTENT-BYTES-MUST-NOT-BE-PROJECTED"),
		IntentHash:  intentHash,
		View: transactiondomain.StoredView{
			Kind:    evm.ActionTransfer.Kind(),
			Form:    chain.FormTransaction,
			Digests: [][]byte{{0xde, 0xad}, {0xbe, 0xef}},
			Body:    []byte(testViewBody),
		},
		ReceivedAt: time.Unix(100, 0).UTC(),
		ExpiresAt:  time.Unix(400, 0).UTC(),
		CreatedAt:  time.Unix(100, 0).UTC(),
		UpdatedAt:  time.Unix(100, 0).UTC(),
	}
}

func testAuditEvent(t *testing.T) *audit.Event {
	t.Helper()

	previous := previousHash
	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	return &audit.Event{
		EventID:           ids.EventID(uuid.Must(uuid.NewV7())),
		SignerID:          ids.SignerID(uuid.Must(uuid.NewV7())),
		VaultID:           null.From(vaultID),
		AccountID:         null.From(accountID),
		Sequence:          7,
		PreviousEventHash: null.From(previous),
		EventType:         audit.EventTypeHubPaired,
		EventPayloadHash:  "",
		CanonicalBytes:    []byte("CANONICAL-AUDIT-BYTES-MUST-NOT-BE-PROJECTED"),
		CanonicalHash:     canonicalHash,
		IdentitySignature: []byte("AUDIT-SIGNATURE-MUST-NOT-BE-PROJECTED"),
		CreatedAt:         time.Unix(500, 0).UTC(),
	}
}

// protocolFingerprint builds a valid canonical fingerprint value for a
// manifest participant: the manifest's own validator rejects placeholders,
// and the projection must work on values a real manifest can carry.
func protocolFingerprint(t *testing.T, seed byte) identity.Fingerprint {
	t.Helper()

	digest := sha256.Sum256([]byte{seed})

	return identity.Fingerprint("sha256:" + hex.EncodeToString(digest[:]))
}

// requireNoBytes walks every field of a projection, at any depth, and fails if
// any of them contains one of the given byte sequences. Naming the fields
// instead would pass for a field added after this test was written, which is
// exactly the regression it exists to catch.
func requireNoBytes(t *testing.T, projection any, forbidden ...[]byte) {
	t.Helper()

	rendered := renderDeep(reflect.ValueOf(projection))

	for _, value := range forbidden {
		require.NotEmpty(t, value, "an empty forbidden value proves nothing")
		require.NotContains(t, rendered, string(value),
			"the projection carries bytes the contract does not expose")
	}
}

func renderDeep(value reflect.Value) string {
	var builder strings.Builder

	var walk func(reflect.Value)

	walk = func(v reflect.Value) {
		// reflect.Kind has twenty-seven members and this walk distinguishes
		// four of them; every other kind renders through the default.
		//nolint:exhaustive // reflect.Kind has 27 members; this walk only needs to distinguish 4, everything else renders through the default case
		switch v.Kind() {
		case reflect.Pointer, reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for _, field := range v.Fields() {
				walk(field)
			}
		case reflect.Slice, reflect.Array:
			walkSequence(v, &builder, walk)
		default:
			// Every other kind renders through reflect's own printer, which is
			// safe on unexported fields — a time.Time's internals reach here.
			_, _ = builder.WriteString(v.String())
		}
	}

	walk(value)

	return builder.String()
}

func walkSequence(v reflect.Value, builder *strings.Builder, walk func(reflect.Value)) {
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		_, _ = builder.Write(v.Bytes())

		return
	}

	for i := range v.Len() {
		walk(v.Index(i))
	}
}

func TestAuditActorProjectionIsLocalToAudit(t *testing.T) {
	t.Parallel()
	event := testAuditEvent(t)
	event.ActorKind = audit.ActorKindHistoricalUnknown
	require.Equal(t, view.AuditActor{Kind: "historical_unknown"}, view.NewAuditEvent(event).Actor)
	event.ActorKind = audit.ActorKindSystem
	require.Equal(t, view.AuditActor{Kind: "system"}, view.NewAuditEvent(event).Actor)
	event.ActorKind = audit.ActorKindHuman
	event.Actor = &audit.Actor{UserID: ids.UserID(uuid.New()), LoginSnapshot: "Owner"}
	projected := view.NewAuditEvent(event)
	require.Equal(t, "human", projected.Actor.Kind)
	require.Equal(t, event.Actor.UserID.UUID(), projected.Actor.UserID.Val)
	require.Equal(t, "Owner", projected.Actor.LoginSnapshot.Val)
	projected.Actor.LoginSnapshot.Val = "changed"
	require.Equal(t, "Owner", event.Actor.LoginSnapshot)
	for _, shared := range []reflect.Type{reflect.TypeFor[view.Vault](), reflect.TypeFor[view.Transaction]()} {
		for field := range shared.Fields() {
			name := field.Name
			require.NotContains(t, strings.ToLower(name), "actor")
			require.NotContains(t, strings.ToLower(name), "login")
			require.NotContains(t, strings.ToLower(name), "userid")
		}
	}
}
