package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-openapi/signer/oas"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	transportapi "github.com/vilna-io/vks-signer/internal/transport/api"
	apihandlers "github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/view"
)

const (
	testSignerID              = "01993c3c-0000-7000-8000-0000000000a1"
	testIdentityFingerprint   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testEncryptionFingerprint = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// stubIdentity is the safe public identity projection the status endpoint
// reads. It never holds a private key, which is why a stub is enough here.
type stubIdentity struct {
	metadata domainsigner.Identity
	err      error
	// panicWith, when set, makes Metadata panic instead of answering — the
	// seam TestAPanickingHandlerIsRecoveredAsAProblem uses to reach the real
	// chain's panic barrier through a route this contract actually serves.
	panicWith any
	// blockOnContext, when set, makes Metadata wait for ctx to end instead of
	// answering — the seam TestARequestPastItsBudgetIsCancelled uses to
	// stand in for a handler blocked on a real dependency (Postgres, the
	// pairing exchange) with nothing of its own to bound it.
	blockOnContext bool
	// hold and entered, set together, make Metadata close entered and then
	// wait for hold to close before answering — the seam
	// TestASecondRequestPastTheInFlightCapIsRefused uses to hold the API's
	// one admitted slot open on a controllable schedule, rather than a
	// sleep, while a second, concurrent request is refused.
	hold    chan struct{}
	entered chan struct{}
}

// stubPairing answers every pairing question from fields a test sets, so the
// transport's own mapping is what each assertion is about.
type stubPairing struct {
	value      *pairing.HubPairing
	pending    *pairing.PendingEnrollment
	err        error
	beginErr   error
	confirmErr error
	begun      []string
	cancels    int
	// settings is the row pairing's precondition reads: the application refuses
	// to begin from a signer that was never named, before the token is read.
	settings *stubSettings
}

// stubSettings answers the settings surface from fields a test sets. Its zero
// value is the never-named state — the one every existing test starts from,
// which is why complete() defaults to it rather than to a named signer.
type stubSettings struct {
	value *domainsettings.Settings
	err   error
	// written records every raw name the transport handed down, and writeErr
	// is the refusal SetName raises.
	written  []string
	writeErr error
	// maxWritten records every max_accounts value the transport handed down,
	// and maxErr is the refusal SetMaxAccounts raises.
	maxWritten []int
	maxErr     error
}

// stubVaults supplies vault reads, filtered lists and manager decisions.
// Invitations are vaults in the invited state.
type stubVaults struct {
	item      *vault.Vault
	page      vaultservice.ListAndCountResp
	statePage vaultservice.ListAndCountResp
	err       error
	asked     []vaultservice.ListDTO
	vaultID   ids.VaultID
	decided   *vault.Vault
	decideErr error
	// invitations is the invitation page the invitation list answers, and
	// invitationsAsked every query it was asked with; invitationID is the id
	// the invitation read was asked for.
	invitations      vaultservice.ListInvitationsResp
	invitationsAsked []vaultservice.ListDTO
	invitationID     ids.InvitationID
	// invitation, when set, is what the invitation read answers instead of
	// the invitation to item's first version.
	invitation *view.InvitationView
	// accepted and rejected record every decision the transport asked for,
	// so a route that fixes the wrong verdict, or loses what the managers
	// confirmed, is a failure rather than a response that happens to look
	// right.
	accepted  []vaultservice.AcceptDTO
	rejected  []ids.InvitationID
	revoked   []vaultservice.RevokeDTO
	confirmed []vaultservice.ConfirmRemovalDTO
}

// stubAccounts answers the account reads. Accounts have no manager action on
// this surface — the contract's account routes are both reads.
type stubAccounts struct {
	item      *account.Account
	page      accountservice.ListAndCountResp
	err       error
	asked     []accountservice.ListDTO
	accountID ids.AccountID
}

// stubTransactions answers the signing-intent surface from fields a test
// sets: the read, the page and the one decision both action routes commit
// through.
type stubTransactions struct {
	item      *transactiondomain.Transaction
	page      transactionservice.ListAndCountResp
	err       error
	asked     []transactionservice.ListDTO
	intentID  ids.IntentID
	decided   *transactiondomain.Transaction
	decideErr error
	// decisions records every DTO the transport asked a decision with, so a
	// route that fixes the wrong verdict is a failure rather than a response
	// that happens to look right.
	decisions []transactionservice.DecideDTO
}

type stubAuditEvents struct {
	page  auditservice.ListAndCountResp
	err   error
	asked []auditservice.ListDTO
}

// deps carries the stubs a test wants to control; every field it leaves nil is
// filled with an empty stub, so a test names only what it is about.
type deps struct {
	identity     stubIdentity
	pairing      *stubPairing
	settings     *stubSettings
	vaults       *stubVaults
	accounts     *stubAccounts
	transactions *stubTransactions
	auditEvents  *stubAuditEvents
	draining     bool
	// auth, when set, stands in for the bearer-checking service the boundary
	// fixture provides; the sentinel table sets it to refuse operations.
	auth apihandlers.AuthService
	// tracer, when set, is the provider the generated server records its spans on.
	tracer trace.TracerProvider
	// requestTimeout and maxInFlight override the chain's own bounds.
	// Left zero, newTestServer applies the same generous
	// defaults production configuration does, so every test that does not
	// name them keeps testing ordinary behaviour rather than an edge of the
	// budget or the admission cap.
	requestTimeout time.Duration
	maxInFlight    int
}

// newTestServer builds the whole transport the process serves — generated
// router, mount prefix and CORS included — so every assertion below is made
// against what a browser actually reaches.
// testRequestTimeout and testMaxInFlight are the generous defaults every
// test gets unless it names its own — production's own defaults (30s, 256)
// would make a suite this size slow to fail when something really does hang,
// so a smaller but still generous budget stands in for it here.
const (
	testRequestTimeout = 5 * time.Second
	testMaxInFlight    = 256
)

type response struct {
	status int
	header http.Header
	body   string
}

// ── domain fixtures the read projections are built from ───────────────────

const (
	fixtureVaultHash       = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fixtureArtifactHash    = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	fixtureIntentHash      = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	fixtureCanonicalHash   = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	fixtureCertificateHash = "sha256:7777777777777777777777777777777777777777777777777777777777777777"
)

type boundaryAuth struct {
	apihandlers.AuthService

	t *testing.T
}

type boundarySecurity struct{}

func testIdentity(t *testing.T) domainsigner.Identity {
	t.Helper()

	signerID := ids.SignerID(uuid.MustParse(testSignerID))

	return domainsigner.Identity{
		SignerID:              signerID,
		PartyName:             artifacts.PartyName(signerID.UUID()),
		IdentityFingerprint:   coreidentity.Fingerprint(testIdentityFingerprint),
		EncryptionFingerprint: coreidentity.Fingerprint(testEncryptionFingerprint),
	}
}

func newTestServer(t *testing.T, dependencies *deps) *httptest.Server {
	t.Helper()

	requestTimeout := dependencies.requestTimeout
	if requestTimeout == 0 {
		requestTimeout = testRequestTimeout
	}

	maxInFlight := dependencies.maxInFlight
	if maxInFlight == 0 {
		maxInFlight = testMaxInFlight
	}

	// A no-op meter provider: this suite exercises the HTTP contract, not the
	// metrics bridge, which internal/bootstrap's own tests cover. The tracer is a
	// no-op unless a test hands in a recording one.
	var tracer trace.TracerProvider = tracenoop.NewTracerProvider()
	if dependencies.tracer != nil {
		tracer = dependencies.tracer
	}

	handler, err := transportapi.NewHandler(
		apihandlers.New(dependencies.complete(t)),
		apimiddleware.RequestTimeout(
			requestTimeout,
		),
		apimiddleware.MaxInFlight(maxInFlight),
		tracer,
		metricnoop.NewMeterProvider(),
		apimiddleware.AllowedOrigins{"https://signer.example"},
	)
	require.NoError(t, err)

	return serve(t, handler)
}

// serve runs handler on a test server closed with the test.
func serve(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return server
}

// newTestClient builds the contract's OWN generated client against the running
// server, mounted where the process mounts it. Reading a response through the
// client rather than through hand-written JSON is what makes these tests
// contract tests: a field the server writes in a shape the contract does not
// describe fails to decode here.
func newTestClient(t *testing.T, server *httptest.Server) *oas.Client {
	t.Helper()

	client, err := oas.NewClient(server.URL+"/v1", boundarySecurity{}, oas.WithClient(server.Client()))
	require.NoError(t, err)

	return client
}

func newServerAndClient(t *testing.T, dependencies *deps) (*httptest.Server, *oas.Client) {
	t.Helper()

	server := newTestServer(t, dependencies)

	return server, newTestClient(t, server)
}

func do(t *testing.T, server *httptest.Server, method, path, contentType, body string) response {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}

	request, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, reader)
	require.NoError(t, err)

	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}

	request.Header.Set("Authorization", "Bearer boundary-fixture")
	request.Header.Set("Origin", "https://signer.example")
	result, err := server.Client().Do(request)
	require.NoError(t, err)

	defer func() { require.NoError(t, result.Body.Close()) }()

	payload, err := io.ReadAll(result.Body)
	require.NoError(t, err)

	return response{status: result.StatusCode, header: result.Header, body: string(payload)}
}

func testPairing(t *testing.T) *pairing.HubPairing {
	t.Helper()

	return &pairing.HubPairing{
		HubID:               ids.HubID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000b2")),
		IdentityPublicKey:   []byte{0x01, 0x02, 0x03},
		IdentityFingerprint: testIdentityFingerprint,
		Endpoint:            "127.0.0.1:9443",
		PairedAt:            time.Unix(1_700_000_000, 0).UTC(),
	}
}

func testPendingPairing(t *testing.T) *pairing.PendingEnrollment {
	t.Helper()

	return &pairing.PendingEnrollment{
		HubID:               ids.HubID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000b3")),
		IdentityPublicKey:   []byte{0x04, 0x05, 0x06},
		IdentityFingerprint: testEncryptionFingerprint,
		Challenge:           []byte("hub-minted-challenge"),
		Endpoint:            "127.0.0.1:9443",
		ExpiresAt:           time.Unix(1_700_000_900, 0).UTC(),
	}
}

// testNamedSettings is the state every pairing exchange now requires: a signer
// the manager has already named.
func testNamedSettings() *stubSettings {
	return &stubSettings{value: &domainsettings.Settings{Name: "signer-01"}}
}

// fixtureVault is an INVITED vault — the state in which the invitation to its
// first version waits on a decision. Its manifest carries a two-signer roster with a one-required
// one-optional rule, which is the shape every projection axis below exercises.
func fixtureVault(t *testing.T, vaultID uuid.UUID) *vault.Vault {
	t.Helper()

	owner := uuid.MustParse("01993c3c-0000-7000-8000-0000000000c1")
	optional := uuid.MustParse("01993c3c-0000-7000-8000-0000000000c2")

	manifest := artifacts.VaultManifest{
		Version: 1,
		VaultID: vaultID,
		Participants: []artifacts.Participant{
			{
				SignerID:                 owner,
				Seat:                     artifacts.NewSeat(owner),
				IdentityKeyFingerprint:   fixtureFingerprint(t, 1),
				EncryptionKeyFingerprint: fixtureFingerprint(t, 2),
			},
			{
				SignerID:                 optional,
				Seat:                     artifacts.NewSeat(optional),
				IdentityKeyFingerprint:   fixtureFingerprint(t, 3),
				EncryptionKeyFingerprint: fixtureFingerprint(t, 4),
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
		VaultID:    ids.VaultID(vaultID),
		State:      vault.StateInvited,
		VaultHash:  manifest.Hash(),
		Manifest:   manifest,
		ReceivedAt: time.Unix(1_700_000_100, 0).UTC(),
		ExpiresAt:  time.Unix(1_700_000_400, 0).UTC(),
		CreatedAt:  time.Unix(1_700_000_100, 0).UTC(),
		UpdatedAt:  time.Unix(1_700_000_100, 0).UTC(),
	}
}

func fixtureAccount(t *testing.T, accountID uuid.UUID) *account.Account {
	t.Helper()

	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000c3")
	address := "0x1111111111111111111111111111111111111111"
	certificate := fixtureCertificateHash

	return &account.Account{
		AccountID:             ids.AccountID(accountID),
		VaultID:               ids.VaultID(vaultID),
		AddressFormat:         protocol.AddressFormatEVM,
		Family:                protocol.FamilyEVM,
		Suite:                 protocol.SuiteCBMPCEcdsaMPACv1,
		KeyEpoch:              1,
		State:                 account.StateActive,
		PublicKey:             []byte{0x02, 0xaa, 0xbb},
		Address:               null.From(address),
		ActiveCertificateHash: null.From(certificate),
		CreatedAt:             time.Unix(1_700_000_100, 0).UTC(),
		UpdatedAt:             time.Unix(1_700_000_200, 0).UTC(),
	}
}

func fixtureAuditEvent(t *testing.T, eventID uuid.UUID) *audit.Event {
	t.Helper()

	signerID := ids.SignerID(uuid.MustParse(testSignerID))

	return &audit.Event{
		ActorKind:         audit.ActorKindSystem,
		EventID:           ids.EventID(eventID),
		SignerID:          signerID,
		Sequence:          0,
		PreviousEventHash: null.Null[string]{},
		EventType:         audit.EventTypeHubPaired,
		EventPayloadHash:  "",
		CanonicalBytes:    []byte("CANONICAL-AUDIT-BYTES-MUST-NOT-REACH-A-RESPONSE"),
		CanonicalHash:     fixtureCanonicalHash,
		IdentitySignature: []byte("AUDIT-SIGNATURE-MUST-NOT-REACH-A-RESPONSE"),
		CreatedAt:         time.Unix(1_700_000_500, 0).UTC(),
	}
}

// fixtureFingerprint builds a canonical fingerprint value the manifest's own
// validator accepts — placeholders would make the fixture unusable for tests
// that also exercise the vault service's admission gates.
func fixtureFingerprint(t *testing.T, seed byte) coreidentity.Fingerprint {
	t.Helper()

	digest := sha256.Sum256([]byte{seed})

	return coreidentity.Fingerprint("sha256:" + hex.EncodeToString(digest[:]))
}

// emptyPager resolves the collection's own default page, which is what an
// application service returns for a collection with nothing in it.
func emptyPager[T ~string](t *testing.T, defaultSort string) paging.PagerParams {
	t.Helper()

	field := paging.SortField(defaultSort)

	pager, err := paging.Rules[T]{
		MaxLimit: 100, DefaultLimit: 30, DefaultOrder: T(field.Field()),
		AllowedOrder: []T{T(field.Field())},
	}.MustValid().New(0, 0, field.Field(), field.Desc())
	require.NoError(t, err)

	return pager.ToPagerParams()
}

func (s stubIdentity) Metadata(ctx context.Context) (domainsigner.Identity, error) {
	if s.panicWith != nil {
		panic(s.panicWith)
	}

	if s.hold != nil {
		close(s.entered)
		<-s.hold

		return s.metadata, s.err
	}

	if s.blockOnContext {
		<-ctx.Done()

		return domainsigner.Identity{}, ctx.Err()
	}

	return s.metadata, s.err
}

// Get mirrors the service's own invariant -- StatePaired exactly when a
// committed row exists -- so every transport assertion keeps the meaning it
// had when the state was read off the row. The one test that violates that
// invariant on purpose (hub_pairing_test.go) constructs a
// pairingservice.GetResp directly rather than through this stub, because
// doing it here would let every other test accidentally reach it too.
func (s *stubPairing) Status(_ context.Context, _ auth.Principal) (pairingservice.StatusResp, error) {
	return pairingservice.StatusResp{State: s.state(), Pending: s.pending != nil}, s.err
}

func (s *stubPairing) Hub(_ context.Context, _ auth.Principal) (pairingservice.HubResp, error) {
	mapper := pairingservice.NewRespMapper()
	found := mapper.ToGetResp(s.state(), s.value)
	pending := mapper.ToPendingResp(s.pending)

	return pairingservice.HubResp{State: found.State, Committed: found.Committed, Pending: pending.Item}, s.err
}

func (s *stubPairing) BeginAuthenticated(
	_ context.Context,
	_ auth.Principal,
	token string,
) (pairingservice.BeginResp, error) {
	if s.settings != nil && s.settings.value == nil {
		return pairingservice.BeginResp{}, werr.Wrapf(errorz.SignerNameRequired, "the signer has not been named")
	}

	s.begun = append(s.begun, token)

	if s.beginErr != nil {
		return pairingservice.BeginResp{}, s.beginErr
	}

	return pairingservice.NewRespMapper().ToBeginResp(s.pending), nil
}

func (s *stubPairing) ConfirmAuthenticated(_ context.Context, _ auth.Principal) (pairingservice.ConfirmResp, error) {
	if s.confirmErr != nil {
		return pairingservice.ConfirmResp{}, s.confirmErr
	}

	return pairingservice.NewRespMapper().ToConfirmResp(s.value), nil
}

func (s *stubPairing) CancelAuthenticated(_ context.Context, _ auth.Principal) error {
	s.cancels++

	return nil
}

func (s *stubSettings) Status(ctx context.Context, p auth.Principal) (settingsservice.StatusResp, error) {
	found, err := s.Get(ctx, p)
	if found.Item == nil {
		return settingsservice.StatusResp{Name: "", HubName: "", HubNameStatus: "unknown"}, err
	}

	return settingsservice.StatusResp{
		Name: found.Item.Name, HubName: found.Item.HubName, HubNameStatus: found.Item.HubNameStatus,
	}, err
}

func (s *stubSettings) Get(_ context.Context, _ auth.Principal) (settingsservice.GetResp, error) {
	if s.value == nil || s.err != nil {
		return settingsservice.GetResp{}, s.err
	}

	projected := view.ToSettingsView(s.value)

	return settingsservice.GetResp{Item: &projected}, s.err
}

// Update records what the transport handed down in the order the contract's
// fields are written, name first, and refuses with the error a test set for
// the field being written.
func (s *stubSettings) Update(
	_ context.Context,
	_ auth.Principal,
	dto settingsservice.UpdateDTO,
) (settingsservice.UpdateResp, error) {
	if dto.Name.Valid {
		s.written = append(s.written, dto.Name.Val)

		if s.writeErr != nil {
			return settingsservice.UpdateResp{}, s.writeErr
		}
	}

	if dto.MaxAccounts.Valid {
		s.maxWritten = append(s.maxWritten, dto.MaxAccounts.Val)

		if s.maxErr != nil {
			return settingsservice.UpdateResp{}, s.maxErr
		}
	}

	return s.storedRow(), nil
}

func (s *stubVaults) Find(_ context.Context, _ auth.Principal, vaultID ids.VaultID) (vaultservice.FindResp, error) {
	s.vaultID = vaultID

	if s.err != nil {
		return vaultservice.FindResp{}, s.err
	}

	if s.item == nil {
		return vaultservice.FindResp{}, errorz.VaultNotFound
	}

	return vaultservice.FindResp{Item: vaultViewOf(s.item)}, nil
}

// ListAndCount records the whole DTO, filter included: what keeps the
// invitation surface from quietly reverting to a page of the whole collection
// filtered afterwards is that the state crossed this boundary at all.
func (s *stubVaults) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.ListDTO,
) (vaultservice.ListAndCountResp, error) {
	s.asked = append(s.asked, dto)

	if len(dto.Filter.States) > 0 {
		return s.statePage, s.err
	}

	return s.page, s.err
}

func (s *stubVaults) AcceptInvitation(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.AcceptDTO,
) (vaultservice.InvitationResp, error) {
	s.accepted = append(s.accepted, dto)

	if s.decideErr != nil {
		return vaultservice.InvitationResp{}, s.decideErr
	}

	return vaultservice.InvitationResp{Item: invitationViewOf(s.decided)}, nil
}

func (s *stubVaults) RejectInvitation(
	_ context.Context,
	_ auth.Principal,
	id ids.InvitationID,
) (vaultservice.InvitationResp, error) {
	s.rejected = append(s.rejected, id)

	if s.decideErr != nil {
		return vaultservice.InvitationResp{}, s.decideErr
	}

	return vaultservice.InvitationResp{Item: invitationViewOf(s.decided)}, nil
}

func (s *stubVaults) RevokeInvitation(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.RevokeDTO,
) (vaultservice.InvitationResp, error) {
	s.revoked = append(s.revoked, dto)

	if s.decideErr != nil {
		return vaultservice.InvitationResp{}, s.decideErr
	}

	return vaultservice.InvitationResp{Item: invitationViewOf(s.decided)}, nil
}

func (s *stubVaults) ConfirmRemoval(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.ConfirmRemovalDTO,
) (vaultservice.FindResp, error) {
	s.confirmed = append(s.confirmed, dto)

	if s.decideErr != nil {
		return vaultservice.FindResp{}, s.decideErr
	}

	return vaultservice.FindResp{Item: vaultViewOf(s.decided)}, nil
}

func (s *stubAccounts) Find(
	_ context.Context,
	_ auth.Principal,
	accountID ids.AccountID,
) (accountservice.FindResp, error) {
	s.accountID = accountID

	if s.err != nil {
		return accountservice.FindResp{}, s.err
	}

	if s.item == nil {
		return accountservice.FindResp{}, errorz.AccountNotFound
	}

	return accountservice.FindResp{Item: view.ToAccountView(s.item)}, nil
}

func (s *stubAccounts) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	dto accountservice.ListDTO,
) (accountservice.ListAndCountResp, error) {
	s.asked = append(s.asked, dto)

	return s.page, s.err
}

func (s *stubTransactions) DecideAuthenticated(
	_ context.Context,
	_ auth.Principal,
	dto transactionservice.DecideDTO,
) (transactionservice.DecideResp, error) {
	s.decisions = append(s.decisions, dto)

	if s.decideErr != nil {
		return transactionservice.DecideResp{}, s.decideErr
	}

	return transactionservice.DecideResp{Item: view.ToTransactionView(s.decided)}, nil
}

func (s *stubTransactions) Find(
	_ context.Context,
	_ auth.Principal,
	intentID ids.IntentID,
) (transactionservice.FindResp, error) {
	s.intentID = intentID

	if s.err != nil {
		return transactionservice.FindResp{}, s.err
	}

	if s.item == nil {
		return transactionservice.FindResp{}, errorz.TransactionNotFound
	}

	return transactionservice.FindResp{Item: view.ToTransactionView(s.item)}, nil
}

func (s *stubTransactions) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	dto transactionservice.ListDTO,
) (transactionservice.ListAndCountResp, error) {
	s.asked = append(s.asked, dto)

	return s.page, s.err
}

func (s *stubAuditEvents) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	dto auditservice.ListDTO,
) (auditservice.ListAndCountResp, error) {
	s.asked = append(s.asked, dto)

	return s.page, s.err
}

func (a boundaryAuth) Authenticate(_ context.Context, token string, _ bool) (auth.Principal, error) {
	if token != "boundary-fixture" {
		return auth.Principal{}, auth.ErrUnauthorized
	}
	_, p, _ := authtest.NewRows(a.t, time.Now)

	return p, nil
}

func (boundarySecurity) Auth(context.Context, oas.OperationName) (oas.Auth, error) {
	return oas.Auth{Token: "boundary-fixture"}, nil
}

func (s *stubVaults) FindInvitation(
	_ context.Context,
	_ auth.Principal,
	id ids.InvitationID,
) (vaultservice.InvitationResp, error) {
	s.invitationID = id

	if s.err != nil {
		return vaultservice.InvitationResp{}, s.err
	}

	if s.invitation != nil {
		return vaultservice.InvitationResp{Item: *s.invitation}, nil
	}

	if s.item == nil {
		return vaultservice.InvitationResp{}, errorz.InvitationNotFound
	}

	return vaultservice.InvitationResp{Item: invitationViewOf(s.item)}, nil
}

// ListInvitations records the whole DTO, filter included, and answers the
// canned invitation page.
func (s *stubVaults) ListInvitations(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.ListDTO,
) (vaultservice.ListInvitationsResp, error) {
	s.invitationsAsked = append(s.invitationsAsked, dto)

	return s.invitations, s.err
}

// vaultViewOf is a stored vault as the vault read projects one this signer
// holds on its first version alone, seated as its first participant.
func vaultViewOf(value *vault.Vault) view.VaultView {
	zero, _ := vault.VersionZero(value)

	return view.ToVaultView(view.VaultStandingInput{
		Memory:          vault.Memory{Vault: value, Chain: []vault.Version{zero}},
		Self:            ids.SignerID(value.Manifest.Participants[0].SignerID),
		ReplacementOpen: false,
	})
}

// invitationViewOf is the invitation to a stored vault's first version, as
// the invitation read projects it.
func invitationViewOf(value *vault.Vault) view.InvitationView {
	shown := vault.ShownState(value.State)
	if value.State == vault.StateInvited {
		shown = vault.ShownStatePending
	}

	detail, err := vault.Memory{Vault: value}.InvitationDetail(vault.InvitationRow{
		InvitationID: ids.InvitationID(value.VaultID), Kind: vault.InvitationKindVault, VaultID: value.VaultID,
		VaultHash: value.VaultHash, Sequence: 0, ShownState: shown,
		ReceivedAt: value.ReceivedAt, ExpiresAt: value.ExpiresAt,
	})
	if err != nil {
		panic(err)
	}

	return view.ToInvitationView(detail, view.InvitationFactsInput{
		AccountsAtRisk: nil, RemovedByAcceptances: nil,
	})
}

func (s *stubPairing) state() pairing.State {
	if s.value == nil {
		return pairing.StateUnpaired
	}

	return pairing.StatePaired
}

// storedRow mirrors the service's own post-write answer: the row as it stands,
// never the request echoed back. A stub with no value answers the zero
// projection, which is what a signer written to with max_accounts alone looks
// like.
func (s *stubSettings) storedRow() settingsservice.OneResp {
	if s.value == nil {
		return settingsservice.OneResp{}
	}

	return settingsservice.OneResp{Item: view.ToSettingsView(s.value)}
}

func (d *deps) complete(t *testing.T) apihandlers.Dependencies {
	t.Helper()

	if d.pairing == nil {
		d.pairing = &stubPairing{}
	}

	// Named deliberately: an unnamed signer is the state pairing's 422 and
	// Status's empty name project, so a test that does not name this stub
	// starts — like the real process — unnamed.
	if d.settings == nil {
		d.settings = &stubSettings{}
	}

	d.pairing.settings = d.settings

	// An empty page still carries the pager the application resolved — that is
	// what a real service returns for an empty collection, and a stub that
	// left it nil would be testing a shape production never produces.
	if d.vaults == nil {
		d.vaults = &stubVaults{
			page:      vaultservice.ListAndCountResp{Pager: emptyPager[vault.OrderBy](t, "-received_at"), Total: 0},
			statePage: vaultservice.ListAndCountResp{Pager: emptyPager[vault.OrderBy](t, "-received_at"), Total: 0},
			invitations: vaultservice.ListInvitationsResp{
				Pager: emptyPager[vault.OrderBy](t, "-received_at"), Total: 0,
			},
		}
	}

	if d.accounts == nil {
		d.accounts = &stubAccounts{
			page: accountservice.ListAndCountResp{Pager: emptyPager[account.OrderBy](t, "-created_at"), Total: 0},
		}
	}

	if d.transactions == nil {
		d.transactions = &stubTransactions{
			page: transactionservice.ListAndCountResp{
				Pager: emptyPager[transactiondomain.OrderBy](t, "-received_at"), Total: 0,
			},
		}
	}

	if d.auditEvents == nil {
		d.auditEvents = &stubAuditEvents{
			page: auditservice.ListAndCountResp{Pager: emptyPager[audit.OrderBy](t, "-created_at"), Total: 0},
		}
	}

	lifecycle := statusservice.NewProcess()
	if d.draining {
		lifecycle.Drain()
	}

	authService := d.auth
	if authService == nil {
		authService = boundaryAuth{AuthService: nil, t: t}
	}

	return apihandlers.Dependencies{
		Auth: authService,
		Status: statusservice.New(statusservice.Params{
			Pairing:   statusPairing{stub: d.pairing},
			Settings:  statusSettings{stub: d.settings},
			Identity:  d.identity,
			Lifecycle: lifecycle,
			Now:       time.Now,
		}),
		Pairing:      d.pairing,
		Settings:     d.settings,
		Vaults:       d.vaults,
		Accounts:     d.accounts,
		Transactions: d.transactions,
		AuditEvents:  d.auditEvents,
	}
}

// statusPairing and statusSettings give the status the stubs' own answers, so
// the status the server assembles is the real one over what each test set.
type (
	statusPairing  struct{ stub *stubPairing }
	statusSettings struct{ stub *stubSettings }
)

func (s statusPairing) Read(ctx context.Context, p auth.Principal) (statusservice.PairingState, error) {
	found, err := s.stub.Status(ctx, p)

	return statusservice.PairingState{State: found.State, Pending: found.Pending}, err
}

func (s statusSettings) Read(ctx context.Context, p auth.Principal) (statusservice.SettingsStatus, error) {
	found, err := s.stub.Status(ctx, p)

	return statusservice.SettingsStatus{
		Name:          found.Name,
		HubName:       found.HubName,
		HubNameStatus: found.HubNameStatus,
	}, err
}
