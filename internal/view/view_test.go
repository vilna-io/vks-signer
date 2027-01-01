package view_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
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

	got := view.ToVaultView(standing(value))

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
}

// The exact signed decision artifact is storage, not a projection: the
// contract exposes its hash and nothing else. This test walks the whole
// rendered value rather than naming fields, so a field added later cannot
// smuggle the bytes back in.
func TestVaultProjectionCarriesNoDecisionArtifactBytes(t *testing.T) {
	t.Parallel()

	value := testVault(t)
	value.Acceptance.ArtifactBytes = []byte("DECISION-ARTIFACT-BYTES-MUST-NOT-BE-PROJECTED")

	requireNoBytes(t, view.ToVaultView(standing(value)), value.Acceptance.ArtifactBytes)
}

// An account's public identifier is its AccountID; the provisioning axes stay
// absent until provisioning fills them, and the converged public key is
// public by definition.
func TestAccountMapsTheProvisionedAxes(t *testing.T) {
	t.Parallel()

	value := testAccount(t)

	got := view.ToAccountView(value)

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

	got := view.ToAccountView(value)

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

	requireNoBytes(t, view.ToAccountView(value), value.Manifest.Canonical())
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

	got := view.ToTransactionView(value)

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

	got := view.ToTransactionView(value)

	require.Equal(t, "ingredient", got.ResultForm)
	require.Equal(t, "0xabc", got.TransactionHash)
}

// And the other half of the same rule: with no result, the announcement is
// the only answer there is, so it is the one shown.
func TestTransactionProjectsTheAnnouncedFormUntilAResultExists(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)
	value.View.Form = chain.FormIngredient

	got := view.ToTransactionView(value)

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

	requireNoBytes(t, view.ToTransactionView(value), value.IntentBytes)
}

// Local participation is visible without inventing a result, hash or failure.
func TestTransactionOfAParticipantWithNoResultClaimsNothingItCannotShow(t *testing.T) {
	t.Parallel()

	value := testTransaction(t)
	value.State = transactiondomain.StateParticipationCompleted
	value.SigningAttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))

	got := view.ToTransactionView(value)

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

	got := view.ToAuditEventView(value)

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

	got := view.ToAuditEventView(value)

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

	got := view.ToHubPairingView(value)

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
		require.Equal(t, view.HubPairingView{}, view.ToHubPairingView(nil))
		require.Equal(t, view.PendingHubPairingView{}, view.ToPendingHubPairingView(nil))
	})
}

// ── fixtures ──────────────────────────────────────────────────────────────

// standing is a vault the node holds on its first version alone, as the
// manager reads it.
func standing(value *vault.Vault) view.VaultStandingInput {
	zero, _ := vault.VersionZero(value)

	return view.VaultStandingInput{
		Memory: vault.Memory{Vault: value, Chain: []vault.Version{zero}},
		Self:   ids.SignerID(value.Manifest.Participants[0].SignerID), ReplacementOpen: false,
	}
}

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
	event.ActorKind = audit.ActorKindSystem
	require.Equal(t, view.AuditActorView{Kind: "system"}, view.ToAuditEventView(event).Actor)
	event.ActorKind = audit.ActorKindHuman
	event.Actor = &audit.Actor{UserID: ids.UserID(uuid.New()), LoginSnapshot: "Owner"}
	projected := view.ToAuditEventView(event)
	require.Equal(t, "human", projected.Actor.Kind)
	require.Equal(t, event.Actor.UserID.UUID(), projected.Actor.UserID.Val)
	require.Equal(t, "Owner", projected.Actor.LoginSnapshot.Val)
	projected.Actor.LoginSnapshot.Val = "changed"
	require.Equal(t, "Owner", event.Actor.LoginSnapshot)
	for _, shared := range []reflect.Type{reflect.TypeFor[view.VaultView](), reflect.TypeFor[view.TransactionView]()} {
		for field := range shared.Fields() {
			name := field.Name
			require.NotContains(t, strings.ToLower(name), "actor")
			require.NotContains(t, strings.ToLower(name), "login")
			require.NotContains(t, strings.ToLower(name), "userid")
		}
	}
}

// ── invitations and the vault's version fields ───────────────────────────

// versionCast is a vault whose first version A (required), B and D hold, A
// and one other signing, and a later version in which C takes B's seat.
type versionCast struct {
	a, b, c, d  artifacts.Participant
	first, next artifacts.VaultManifest
}

func newVersionCast(t *testing.T) versionCast {
	t.Helper()

	participant := func(seed byte) artifacts.Participant {
		id := uuid.Must(uuid.NewV7())

		return artifacts.Participant{
			SignerID:                 id,
			Seat:                     artifacts.NewSeat(id),
			IdentityKeyFingerprint:   protocolFingerprint(t, seed),
			EncryptionKeyFingerprint: protocolFingerprint(t, seed+1),
		}
	}

	sorted := func(participants ...artifacts.Participant) []artifacts.Participant {
		slices.SortFunc(participants, func(x, y artifacts.Participant) int {
			return bytes.Compare(x.SignerID[:], y.SignerID[:])
		})

		return participants
	}

	signerIDs := func(participants ...artifacts.Participant) []accessrule.SignerID {
		out := make([]accessrule.SignerID, 0, len(participants))
		for _, participant := range sorted(participants...) {
			out = append(out, participant.SignerID)
		}

		return out
	}

	cast := versionCast{a: participant(10), b: participant(20), c: participant(30), d: participant(40)}

	cast.first = artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion, VaultID: uuid.Must(uuid.NewV7()), Change: artifacts.ChangeCreated,
		Participants: sorted(cast.a, cast.b, cast.d),
		AccessRule: accessrule.Rule{
			Required: []accessrule.SignerID{cast.a.SignerID}, Optional: signerIDs(cast.b, cast.d), Threshold: 1,
		},
		CreatedAtUnixMs: 1_700_000_100_000, ExpiresAtUnixMs: 1_700_000_400_000,
	}
	require.NoError(t, cast.first.Validate())

	keptA, keptD, newC := cast.a, cast.d, cast.c
	keptA.Seat = artifacts.NewSeat(cast.a.SignerID)
	keptD.Seat = artifacts.NewSeat(cast.d.SignerID)
	newC.Seat = artifacts.NewSeat(cast.b.SignerID)

	cast.next = artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion, VaultID: cast.first.VaultID, Sequence: 1,
		PreviousVaultHash: cast.first.Hash(), Change: artifacts.ChangeReplacement,
		Participants: sorted(keptA, keptD, newC),
		AccessRule: accessrule.Rule{
			Required: []accessrule.SignerID{cast.a.SignerID}, Optional: signerIDs(cast.c, cast.d), Threshold: 1,
		},
		CreatedAtUnixMs: 1_700_000_500_000, ExpiresAtUnixMs: 1_700_000_900_000,
	}
	require.NoError(t, cast.next.Validate())
	require.NoError(t, artifacts.CheckSuccessor(cast.first, cast.next))

	return cast
}

func (c versionCast) laterDetail(shown vault.ShownState) vault.InvitationDetail {
	return vault.InvitationDetail{
		Row: vault.InvitationRow{
			InvitationID: ids.NewInvitationID(), Kind: vault.InvitationKindReplacement,
			VaultID: ids.VaultID(c.next.VaultID), VaultHash: c.next.Hash(), Sequence: 1, ShownState: shown,
			ReceivedAt: time.UnixMilli(c.next.CreatedAtUnixMs).UTC(),
			ExpiresAt:  time.UnixMilli(c.next.ExpiresAtUnixMs).UTC(),
		},
		Manifest: c.next, Previous: null.From(c.first),
	}
}

// A later version's invitation shows every seat with its holder, and the
// previous holder exactly where the seat changes hands; the participants it
// removes; and only what the node itself computed or recorded beside them:
// the at-risk list, with its hash.
func TestInvitationShowsSeatsTheirPreviousHoldersAndTheRemovedParticipants(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	atRisk := uuid.Must(uuid.NewV7())
	list := vault.AtRiskList([]ids.AccountID{ids.AccountID(atRisk)})

	got := view.ToInvitationView(cast.laterDetail(vault.ShownStatePending), view.InvitationFactsInput{
		AccountsAtRisk:       list,
		RemovedByAcceptances: nil,
	})

	require.Equal(t, "replacement", got.Kind)
	require.Equal(t, cast.next.VaultID, got.VaultID)
	require.Equal(t, uint64(1), got.Sequence)
	require.Equal(t, cast.next.Hash(), got.VaultHash)
	require.Equal(t, cast.first.Hash(), got.PreviousVaultHash)
	require.Equal(t, "pending", got.State)
	require.Equal(t, []uuid.UUID{cast.b.SignerID}, got.RemovedParticipants)
	require.Equal(t, []uuid.UUID{atRisk}, got.AccountsAtRisk)
	require.Equal(t, vault.AtRiskHash(list), got.AccountsAtRiskHash)
	require.Empty(t, got.Warnings)
	require.NotNil(t, got.Warnings)

	require.Len(t, got.Seats, 3)

	for _, seat := range got.Seats {
		switch seat.Holder.SignerID {
		case cast.d.SignerID:
			require.False(t, seat.Required)
			require.False(t, seat.PreviousHolder.Valid)
		case cast.a.SignerID:
			require.Equal(t, artifacts.NewSeat(cast.a.SignerID), seat.Seat)
			require.True(t, seat.Required)
			require.False(t, seat.PreviousHolder.Valid, "a seat that keeps its holder names no previous holder")
		case cast.c.SignerID:
			require.Equal(t, artifacts.NewSeat(cast.b.SignerID), seat.Seat, "the seat keeps its name")
			require.False(t, seat.Required)
			previous, ok := seat.PreviousHolder.Get()
			require.True(t, ok)
			require.Equal(t, cast.b.SignerID, previous.SignerID)
			require.Equal(t, string(cast.b.IdentityKeyFingerprint), previous.IdentityFingerprint)
		default:
			t.Fatalf("unexpected holder %s", seat.Holder.SignerID)
		}
	}

	require.False(t, got.RevocableFrom.Valid, "a pending invitation cannot be revoked")
	require.False(t, got.DecidedAt.Valid)
	require.Empty(t, got.Decision)
}

// A warning names a participant that a version these managers accepted
// removes and that this version still seats, and nobody else.
func TestWarningsNameKeptRemovedParticipants(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	elsewhere := uuid.Must(uuid.NewV7())

	got := view.ToInvitationView(cast.laterDetail(vault.ShownStatePending), view.InvitationFactsInput{
		AccountsAtRisk:       []vault.AtRisk{},
		RemovedByAcceptances: []ids.SignerID{ids.SignerID(cast.a.SignerID), ids.SignerID(elsewhere)},
	})

	require.Equal(t, []view.InvitationWarningView{
		{Kind: "keeps_removed_participant", SignerID: cast.a.SignerID},
	}, got.Warnings, "A is kept although an accepted version removed it; a participant not seated here is no warning")

	removedOnly := view.ToInvitationView(cast.laterDetail(vault.ShownStatePending), view.InvitationFactsInput{
		AccountsAtRisk:       []vault.AtRisk{},
		RemovedByAcceptances: []ids.SignerID{ids.SignerID(cast.b.SignerID)},
	})
	require.Empty(t, removedOnly.Warnings, "a participant this version removes too is not kept")
}

// The revocation window opens twenty minutes after the deadline, and only
// for an acceptance whose version is neither final nor withdrawn.
func TestRevocableFromIsShownOnlyForAnOpenAcceptance(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	facts := view.InvitationFactsInput{AccountsAtRisk: []vault.AtRisk{}, RemovedByAcceptances: nil}

	accepted := cast.laterDetail(vault.ShownStateAccepted)
	accepted.Decision = null.From(vault.DecisionAccepted)
	accepted.DecidedAt = null.From(time.Unix(1_700_000_600, 0).UTC())

	got := view.ToInvitationView(accepted, facts)
	require.Equal(t, null.From(accepted.Row.ExpiresAt.Add(vault.RevocationDelay)), got.RevocableFrom)
	require.Equal(t, "accepted", got.Decision)
	require.Equal(t, accepted.DecidedAt, got.DecidedAt)

	for _, shown := range []vault.ShownState{
		vault.ShownStateFinal, vault.ShownStateWithdrawn, vault.ShownStatePending, vault.ShownStateRejected,
		vault.ShownStateExpired,
	} {
		other := accepted
		other.Row.ShownState = shown
		require.False(t, view.ToInvitationView(other, facts).RevocableFrom.Valid, "shown %s", shown)
	}
}

// The expiry notice names only the participants whose acceptance the node
// verified on it; a notice with none names nobody.
func TestTheExpiryNoticeNamesOnlyVerifiedAcceptances(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	facts := view.InvitationFactsInput{AccountsAtRisk: []vault.AtRisk{}, RemovedByAcceptances: nil}
	received := time.Unix(1_700_001_000, 0).UTC()

	empty := cast.laterDetail(vault.ShownStateAccepted)
	empty.ExpiryNotice = &vault.ExpiryNotice{
		Entry: artifacts.LineageEntry{Manifest: cast.next, Acceptances: nil}, ReceivedAt: received,
	}

	notice, ok := view.ToInvitationView(empty, facts).ExpiryNotice.Get()
	require.True(t, ok)
	require.Equal(t, received, notice.ReceivedAt)
	require.NotNil(t, notice.AcceptedBy)
	require.Empty(t, notice.AcceptedBy)

	signed := cast.laterDetail(vault.ShownStateAccepted)
	signed.ExpiryNotice = &vault.ExpiryNotice{
		Entry: artifacts.LineageEntry{Manifest: cast.next, Acceptances: []artifacts.SignedVaultDecision{
			{Acceptance: &artifacts.VaultAcceptance{SignerID: cast.c.SignerID, Decision: artifacts.DecisionAccepted}},
			{Acceptance: &artifacts.VaultAcceptance{SignerID: cast.a.SignerID, Decision: artifacts.DecisionRejected}},
		}},
		ReceivedAt: received,
	}

	notice, ok = view.ToInvitationView(signed, facts).ExpiryNotice.Get()
	require.True(t, ok)
	require.Equal(t, []uuid.UUID{cast.c.SignerID}, notice.AcceptedBy, "only an acceptance names its signer")

	require.False(t, view.ToInvitationView(cast.laterDetail(vault.ShownStatePending), facts).ExpiryNotice.Valid)
}

// The invitation to a first version is the vault's own: its id is the vault
// id, it follows nothing, removes nobody and puts no account at risk, so its
// at-risk hash is the empty list's.
func TestTheFirstVersionInvitationIsTheVaultsOwn(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	decided := time.Unix(1_700_000_200, 0).UTC()

	got := view.ToInvitationView(vault.InvitationDetail{
		Row: vault.InvitationRow{
			InvitationID: ids.InvitationID(cast.first.VaultID), Kind: vault.InvitationKindVault,
			VaultID: ids.VaultID(cast.first.VaultID), VaultHash: cast.first.Hash(), Sequence: 0,
			ShownState: vault.ShownStateAccepted, ReceivedAt: time.Unix(1_700_000_100, 0).UTC(),
			ExpiresAt: time.Unix(1_700_000_400, 0).UTC(),
		},
		Manifest: cast.first, Decision: null.From(vault.DecisionAccepted), DecidedAt: null.From(decided),
	}, view.InvitationFactsInput{AccountsAtRisk: nil, RemovedByAcceptances: nil})

	require.Equal(t, "vault", got.Kind)
	require.Equal(t, cast.first.VaultID, got.InvitationID)
	require.Empty(t, got.PreviousVaultHash)
	require.NotNil(t, got.RemovedParticipants)
	require.Empty(t, got.RemovedParticipants)
	require.NotNil(t, got.AccountsAtRisk)
	require.Empty(t, got.AccountsAtRisk)
	require.Equal(t, "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b", got.AccountsAtRiskHash)
	require.False(t, got.RevocableFrom.Valid, "a first version is never revoked")
	require.Equal(t, "accepted", got.Decision)
	require.Len(t, got.Seats, 3)

	for _, seat := range got.Seats {
		require.Equal(t, artifacts.NewSeat(seat.Holder.SignerID), seat.Seat)
		require.False(t, seat.PreviousHolder.Valid)
	}
}

// laterChain is the vault of the cast at its later version: the row holds
// the first version and the chain both, in the membership given.
func (c versionCast) laterChain(state vault.State, membership vault.Membership) vault.Memory {
	row := &vault.Vault{
		VaultID: ids.VaultID(c.first.VaultID), State: state, VaultHash: c.first.Hash(),
		Manifest: c.first, ReceivedAt: time.Unix(100, 0).UTC(), ExpiresAt: time.Unix(400, 0).UTC(),
		FinalSequence: 1, Membership: membership,
	}
	zero, _ := vault.VersionZero(row)
	final := vault.Version{
		VaultID: row.VaultID, VaultHash: c.next.Hash(), Sequence: 1, PreviousVaultHash: c.first.Hash(),
		Manifest: c.next, Status: vault.VersionStatusFinal, Entry: &artifacts.LineageEntry{Manifest: c.next},
	}

	return vault.Memory{Vault: row, Chain: []vault.Version{zero, final}, Versions: []vault.Version{final}}
}

// requireShownAt checks that every member of the version shown -- hash,
// depth, roster, rule and this node's seat -- describes the one version.
func requireShownAt(
	t *testing.T, got view.VaultView, version artifacts.VaultManifest, sequence uint64, self artifacts.Participant,
) {
	t.Helper()

	require.Equal(t, version.Hash(), got.VaultHash)
	require.Equal(t, sequence, got.Sequence)

	roster := make([]uuid.UUID, 0, len(got.Participants))
	for _, participant := range got.Participants {
		roster = append(roster, participant.SignerID)
		seat, _ := version.SeatOf(participant.SignerID)
		require.Equal(t, seat, participant.Seat)
	}

	want := make([]uuid.UUID, 0, len(version.Participants))
	for _, participant := range version.Participants {
		want = append(want, participant.SignerID)
	}

	require.Equal(t, want, roster)
	require.Equal(t, uuidsOrNil(version.AccessRule.Required), got.AccessRule.RequiredSignerIDs)
	require.Equal(t, uuidsOrNil(version.AccessRule.Optional), got.AccessRule.AdditionalSignerIDs)
	require.Equal(t, version.AccessRule.Threshold, got.AccessRule.ThresholdK)

	seat, seated := version.SeatOf(self.SignerID)
	require.True(t, seated)
	require.Equal(t, seat, got.OwnSeat)
}

func uuidsOrNil(values []uuid.UUID) []uuid.UUID {
	if len(values) == 0 {
		return nil
	}

	return values
}

// A vault the node is a member of is shown at the version in force: its
// hash, depth, roster, rule and the node's seat there, not the first
// version's.
func TestAVaultIsShownAtTheVersionInForce(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	memory := cast.laterChain(vault.StateAccepted, vault.MembershipMember)

	got := view.ToVaultView(view.VaultStandingInput{
		Memory: memory, Self: ids.SignerID(cast.a.SignerID), ReplacementOpen: false,
	})

	requireShownAt(t, got, cast.next, 1, cast.a)
	require.Equal(t, "member", got.Membership)
}

// A vault that replaced the node is shown at the last version that seats it,
// with the marks the node keeps: its conflict and the removal record on the
// current version.
func TestAReplacedVaultIsShownAtItsLastSeatedVersion(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	memory := cast.laterChain(vault.StateJoined, vault.MembershipReplaced)
	memory.Conflicts = []vault.Conflict{{OwnVaultHash: cast.next.Hash(), ConflictingVaultHash: previousHash}}
	memory.Removals = []vault.RemovalRecord{{
		PreviousVaultHash: cast.first.Hash(), RemovingVaultHash: cast.next.Hash(),
		RecordedAt: time.Unix(500, 0).UTC(),
	}}

	got := view.ToVaultView(view.VaultStandingInput{
		Memory: memory, Self: ids.SignerID(cast.b.SignerID), ReplacementOpen: false,
	})

	requireShownAt(t, got, cast.first, 0, cast.b)
	require.Equal(t, "joined", got.State, "the encoder shows a joined vault as accepted")
	require.Equal(t, "replaced", got.Membership)
	require.True(t, got.VersionConflict)
	require.False(t, got.ReplacementInProgress)

	record, ok := got.RemovalRecord.Get()
	require.True(t, ok)
	require.Equal(t, cast.next.Hash(), record.VaultHash)
	require.Equal(t, time.Unix(500, 0).UTC(), record.RecordedAt)
	require.NotNil(t, got.RemovalOffers)
	require.Empty(t, got.RemovalOffers)
}

// A vault still at its first decision is shown at its first version, whatever
// later version the node stores.
func TestAnInvitedVaultIsShownAtItsFirstVersion(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)

	for _, state := range []vault.State{vault.StateInvited, vault.StateRejected, vault.StateExpired} {
		memory := cast.laterChain(state, vault.MembershipMember)
		memory.Vault.FinalSequence = 0

		got := view.ToVaultView(view.VaultStandingInput{
			Memory: memory, Self: ids.SignerID(cast.a.SignerID), ReplacementOpen: false,
		})

		requireShownAt(t, got, cast.first, 0, cast.a)
	}
}

// The node's own seat is its seat in the version shown: a newcomer that took
// another holder's seat shows that seat, and a vault whose version shown
// seats the node nowhere is shown at its first version with no seat.
func TestTheOwnSeatIsTheSeatOfTheVersionShown(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)

	joined := view.ToVaultView(view.VaultStandingInput{
		Memory: cast.laterChain(vault.StateJoined, vault.MembershipMember),
		Self:   ids.SignerID(cast.c.SignerID), ReplacementOpen: false,
	})

	requireShownAt(t, joined, cast.next, 1, cast.c)
	require.Equal(t, artifacts.NewSeat(cast.b.SignerID), joined.OwnSeat, "the newcomer holds the seat it took")

	invited := cast.laterChain(vault.StateInvited, vault.MembershipMember)
	invited.Vault.FinalSequence = 0

	unseated := view.ToVaultView(view.VaultStandingInput{
		Memory: invited, Self: ids.SignerID(cast.c.SignerID), ReplacementOpen: false,
	})

	require.Equal(t, cast.first.Hash(), unseated.VaultHash)
	require.Zero(t, unseated.Sequence)
	require.Empty(t, unseated.OwnSeat)
}

// The vault shows the removal offers that follow its current version, with
// the seats each one changes; an offer on a version the chain has left
// behind is not one the owner can confirm, and is not shown.
func TestTheVaultShowsItsRemovalOffers(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	row := &vault.Vault{
		VaultID: ids.VaultID(cast.first.VaultID), State: vault.StateAccepted, VaultHash: cast.first.Hash(),
		Manifest: cast.first, ReceivedAt: time.Unix(100, 0).UTC(), ExpiresAt: time.Unix(400, 0).UTC(),
		Membership: vault.MembershipMember,
	}
	zero, _ := vault.VersionZero(row)
	received := time.Unix(600, 0).UTC()
	offer := vault.Version{
		VaultID: row.VaultID, VaultHash: cast.next.Hash(), Sequence: 1, PreviousVaultHash: cast.first.Hash(),
		Manifest: cast.next, Status: vault.VersionStatusRemovalOffer, ReceivedAt: received,
	}
	stale := offer
	stale.VaultHash, stale.PreviousVaultHash, stale.Sequence = previousHash, vaultHash, 2

	got := view.ToVaultView(view.VaultStandingInput{
		Memory: vault.Memory{Vault: row, Chain: []vault.Version{zero}, Versions: []vault.Version{offer, stale}},
		Self:   ids.SignerID(cast.b.SignerID), ReplacementOpen: false,
	})

	require.Len(t, got.RemovalOffers, 1)
	shown := got.RemovalOffers[0]
	require.Equal(t, cast.next.Hash(), shown.VaultHash)
	require.Equal(t, cast.first.Hash(), shown.PreviousVaultHash)
	require.Equal(t, uint64(1), shown.Sequence)
	require.Equal(t, received, shown.ReceivedAt)
	require.Len(t, shown.Seats, 3)
	require.True(t, got.ReplacementInProgress, "an offer is a later version in progress")
	require.Equal(t, uint64(0), got.Sequence)
	require.False(t, got.RemovalRecord.Valid)
}

// Of several removal records, the vault shows the one on its current version,
// and the latest recorded one when none is on it.
func TestTheVaultShowsTheRemovalRecordOnItsCurrentVersion(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	row := &vault.Vault{
		VaultID: ids.VaultID(cast.first.VaultID), State: vault.StateAccepted, VaultHash: cast.first.Hash(),
		Manifest: cast.first, ReceivedAt: time.Unix(100, 0).UTC(), ExpiresAt: time.Unix(400, 0).UTC(),
		Membership: vault.MembershipMember,
	}
	zero, _ := vault.VersionZero(row)
	onCurrent := vault.RemovalRecord{
		PreviousVaultHash: cast.first.Hash(), RemovingVaultHash: cast.next.Hash(), RecordedAt: time.Unix(500, 0).UTC(),
	}
	elsewhere := vault.RemovalRecord{
		PreviousVaultHash: previousHash, RemovingVaultHash: vaultHash, RecordedAt: time.Unix(900, 0).UTC(),
	}
	older := vault.RemovalRecord{
		PreviousVaultHash: canonicalHash, RemovingVaultHash: intentHash, RecordedAt: time.Unix(300, 0).UTC(),
	}

	shown := func(records ...vault.RemovalRecord) view.RemovalRecordView {
		got := view.ToVaultView(view.VaultStandingInput{
			Memory: vault.Memory{Vault: row, Chain: []vault.Version{zero}, Removals: records},
			Self:   ids.SignerID(cast.a.SignerID), ReplacementOpen: false,
		})

		record, ok := got.RemovalRecord.Get()
		require.True(t, ok)

		return record
	}

	require.Equal(t, cast.next.Hash(), shown(elsewhere, onCurrent, older).VaultHash,
		"the record on the current version, although another was recorded later")
	require.Equal(t, vaultHash, shown(older, elsewhere).VaultHash, "the latest one when none is on it")
}

// A vault this node gave up its seat in shows no removal offer: there is no
// seat left to confirm leaving.
func TestAReplacedVaultShowsNoRemovalOffer(t *testing.T) {
	t.Parallel()

	cast := newVersionCast(t)
	row := &vault.Vault{
		VaultID: ids.VaultID(cast.first.VaultID), State: vault.StateAccepted, VaultHash: cast.first.Hash(),
		Manifest: cast.first, ReceivedAt: time.Unix(100, 0).UTC(), ExpiresAt: time.Unix(400, 0).UTC(),
		Membership: vault.MembershipReplaced,
	}
	zero, _ := vault.VersionZero(row)
	offer := vault.Version{
		VaultID: row.VaultID, VaultHash: cast.next.Hash(), Sequence: 1, PreviousVaultHash: cast.first.Hash(),
		Manifest: cast.next, Status: vault.VersionStatusRemovalOffer, ReceivedAt: time.Unix(600, 0).UTC(),
	}

	got := view.ToVaultView(view.VaultStandingInput{
		Memory: vault.Memory{Vault: row, Chain: []vault.Version{zero}, Versions: []vault.Version{offer}},
		Self:   ids.SignerID(cast.b.SignerID), ReplacementOpen: false,
	})

	require.Empty(t, got.RemovalOffers)
	require.False(t, got.ReplacementInProgress)
	require.Equal(t, "replaced", got.Membership)
}
