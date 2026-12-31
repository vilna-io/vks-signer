package announcementresponder_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
	"github.com/vilna-io/vks-signer/internal/testutil/relayhubtest"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The relay plane's own three-runtime proofs: real cb-mpc, real envelopes, and
// between the parties nothing but the registry this package owns and the Hub
// double's spool. The product path (product_live_test.go) runs the same
// ceremony over the application services and a database; these run it over the
// registry ALONE, which is what isolates the three behaviours only it owns —
// an abort that names what it ended, an envelope that outran its recipient,
// and a session-complete ceremony — from everything persistence contributes.

// relayWiring is how one party reaches the Hub double: straight at the relay
// plane, or through the transport this signer actually runs.
type relayWiring int

const (
	// directLink attaches the relay plane to the Hub double's link. It is the
	// cheapest way to exercise the registry and the envelopes, and it is what
	// two of the three proofs here use.
	directLink relayWiring = iota
	// throughSession runs the real supervisor: the fence, the handshake, the
	// reader, the serialized writer, the strands, Worker.Deliver, and the
	// relay plane behind them.
	throughSession
)

// relayParty is one signer node with nothing but its real keys, the real
// cb-mpc backend, the real relay plane and a real master key: storage is in
// memory, because the registry is the subject and the persistence half has its
// own live tests.
type relayParty struct {
	signerID   ids.SignerID
	identity   coreidentity.PrivateKey
	public     coreidentity.PublicKey
	encPublic  envelope.EncryptionPublicKey
	encPrivate envelope.EncryptionPrivateKey

	relay     *workersannouncementresponder.Relay
	worker    *workersannouncementresponder.Worker
	execution *mpcattempt.Execution
	// Keep execution's custody instance so shutdown tests can wrap it without
	// changing the master key used to seal existing material.
	custody  mpcattempt.MaterialCustody
	ended    *endedAttempts
	adopted  *memoryAttempts
	bindings *relayBindings
	detach   workersannouncementresponder.Attachment
}

// The identity capabilities, with this party's real keys: the attestation
// signatures an attempt's own statements need, and the envelope halves the
// relay plane needs. It cannot sign a manager decision, which is the split the
// product harness exercises with two processes.

func (p *relayParty) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{SignerID: p.signerID, IdentityPublicKey: p.public}, nil
}

func (p *relayParty) SignKeyAttestation(
	_ context.Context, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	signed, err := artifacts.NewKeyAttestation(p.identity, value)
	if err != nil {
		return artifact.Signed{}, err
	}

	return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
}

func (p *relayParty) SignActivationAttestation(
	_ context.Context, value domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	return coreidentity.Sign(p.identity, canonical.DomainActivationAttestation, value)
}

func (p *relayParty) SealEnvelope(
	_ context.Context, header envelope.Header, recipient envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return envelope.Seal(rand.Reader, header, p.identity, recipient, plaintext)
}

func (p *relayParty) OpenEnvelope(
	_ context.Context, value *envelope.Envelope, sender coreidentity.PublicKey,
) ([]byte, error) {
	return envelope.Open(value, sender, p.encPrivate)
}

// participant is how the vault manifest pins this party: by its id and two
// real fingerprints, which is what the roster check verifies the Hub's answer
// against.
func (p *relayParty) participant() artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 p.signerID.UUID(),
		Seat:                     artifacts.NewSeat(p.signerID.UUID()),
		IdentityKeyFingerprint:   p.public.Fingerprint(),
		EncryptionKeyFingerprint: p.encPublic.Fingerprint(),
	}
}

// relayOwnPublicShare opens the share party sealed into stored and asks the
// library for its public part, the value party's key attestation must name.
func relayOwnPublicShare(t *testing.T, party *relayParty, stored *account.Material) []byte {
	t.Helper()

	sealed, err := secret.DecodeSealed(stored.SealedBytes)
	require.NoError(t, err)

	opened, err := party.custody.Open(t.Context(), domainsigner.MaterialBinding{
		AccountID:      stored.AccountID,
		KeyEpoch:       uint64(stored.KeyEpoch),
		Suite:          stored.Suite,
		BackendVersion: stored.BackendVersion,
	}, sealed)
	require.NoError(t, err)

	defer opened.Zero()

	share, err := cbmpc.New().OwnPublicShare(t.Context(), opened)
	require.NoError(t, err)

	return share
}

// endedAttempts records every attempt a local refusal ended. A ceremony that
// runs cleanly ends none, so a non-empty list is a finding rather than a
// detail — and it is what makes it safe to drive the composed plane here
// without the application services these fixtures do not build.
type endedAttempts struct {
	mu   sync.Mutex
	rows []ids.AttemptID
}

func (e *endedAttempts) Fail(
	_ context.Context, attemptID ids.AttemptID, _ account.AttemptState, _ string,
) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rows = append(e.rows, attemptID)

	return true, nil
}

// peek reports the attempts ended so far without consuming them.
func (e *endedAttempts) peek() []ids.AttemptID {
	e.mu.Lock()
	defer e.mu.Unlock()

	return slices.Clone(e.rows)
}

func (e *endedAttempts) taken() []ids.AttemptID {
	e.mu.Lock()
	defer e.mu.Unlock()

	return append([]ids.AttemptID(nil), e.rows...)
}

// ceremonyEnds and signingEnds carry the recorder into the two worker ports.
// Every other method is the embedded nil interface: reaching one panics, which
// is the assertion that a relay delivery touches nothing else.
type ceremonyEnds struct {
	workersannouncementresponder.Ceremonies

	into *endedAttempts
}

func (c ceremonyEnds) Fail(
	ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code string,
) (bool, error) {
	return c.into.Fail(ctx, attemptID, state, code)
}

type signingEnds struct {
	workersannouncementresponder.Transactions

	into *endedAttempts
}

func (s signingEnds) FailSigning(
	ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code string,
) (bool, error) {
	return s.into.Fail(ctx, attemptID, state, code)
}

// memoryAttempts is the adopted-row half the relay plane reads for an envelope
// naming an attempt this process is not running. What it says decides whether
// the answer is a terminal code or silence, which is exactly the axis the
// late-runtime test moves.
type memoryAttempts struct {
	mu      sync.Mutex
	attempt *account.Attempt
}

func (m *memoryAttempts) Attempt(_ context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.attempt == nil || m.attempt.AttemptID != attemptID {
		return nil, false, nil
	}

	return m.attempt, true, nil
}

func (m *memoryAttempts) hold(attempt *account.Attempt) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.attempt = attempt
}

// relayBindings is the committed state an attempt reads: the account, the
// vault whose first version authorised it, and the sealed share of one epoch.
type relayBindings struct {
	account  *account.Account
	vault    *vault.Vault
	material *account.Material
}

func (b *relayBindings) Account(_ context.Context, _ ids.AccountID) (*account.Account, bool, error) {
	return b.account, b.account != nil, nil
}

// VersionByHash answers the first version of the one vault row, whatever
// the hash: the ceremony checks that it is the version the account names.
func (b *relayBindings) VersionByHash(_ context.Context, _ string) (vault.Version, bool, error) {
	zero, _ := vault.VersionZero(b.vault)

	return zero, b.vault != nil, nil
}

func (b *relayBindings) Material(
	_ context.Context, _ ids.AccountID, _ int64,
) (*account.Material, bool, error) {
	return b.material, b.material != nil, nil
}

// Membership, RemovedParticipants and CurrentFinal answer for the one vault
// row: its seat, no one removed, and its first version as the current final
// one exactly when the repository would answer it (an accepted vault whose
// chain reaches no further). The row never records a later version.
func (b *relayBindings) Membership(context.Context, ids.VaultID) (vault.Membership, bool, error) {
	if b.vault == nil {
		return "", false, nil
	}

	return b.vault.Membership, true, nil
}

func (*relayBindings) RemovedParticipants(context.Context, ids.VaultID) ([]vault.RemovedParticipant, error) {
	return nil, nil
}

func (b *relayBindings) CurrentFinal(context.Context, ids.VaultID) (vault.Version, bool, error) {
	zero, onChain := vault.VersionZero(b.vault)

	return zero, onChain && b.vault.FinalSequence == 0 && b.vault.State == vault.StateAccepted, nil
}

// relayVault is three parties, one Hub double, the vault manifest they all
// accepted and the one account inside it these ceremonies run for.
type relayVault struct {
	hub           *relayhubtest.Hub
	parties       []*relayParty
	vaultManifest artifacts.VaultManifest
	vaultID       ids.VaultID
	accountID     uuid.UUID
	accountM      artifacts.AccountManifest
}

// newRelayVault builds the demo access structure of this product over the
// wiring named: one required party and two optional ones at threshold 1, so
// {required, either optional} is a minimal quorum and the two optional parties
// alone are not.
func newRelayVault(t *testing.T, how relayWiring) *relayVault {
	t.Helper()

	hub := relayhubtest.New()
	clock := productNow

	parties := []*relayParty{
		newRelayParty(t, hub, clock, how),
		newRelayParty(t, hub, clock, how),
		newRelayParty(t, hub, clock, how),
	}

	// Sorted, because a vault manifest requires its participants in ascending
	// signer-id order and refuses any other. Sorting the fixture's own slice
	// too keeps parties[i] and the manifest's participant i the same node,
	// which is what makes "the required party" a stable thing to name.
	sortRelayParties(parties)

	served, stop := context.WithCancel(t.Context())
	go hub.Serve(served)

	t.Cleanup(stop)

	participants := make([]artifacts.Participant, len(parties))
	for index, party := range parties {
		participants[index] = party.participant()
	}

	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))

	vaultManifest := artifacts.VaultManifest{
		Version:      artifacts.VaultManifestVersion2,
		VaultID:      vaultID.UUID(),
		Change:       artifacts.ChangeCreated,
		Participants: participants,
		AccessRule: accessrule.Rule{
			Required:  []accessrule.SignerID{parties[0].signerID.UUID()},
			Optional:  relayOptionalOf(parties),
			Threshold: 1,
		}.Canonicalize(),
		CreatedAtUnixMs: productNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: productNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, vaultManifest.Validate(), "the relay vault manifest must be valid")

	descriptor := cbmpc.New().Descriptors()[0]

	accountManifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     uuid.Must(uuid.NewV7()),
		VaultHash:     vaultManifest.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          descriptor.Suite,
			Scheme:         descriptor.Scheme,
			Curve:          descriptor.Curve,
			Backend:        descriptor.Backend,
			BackendVersion: descriptor.Version,
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: productNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: productNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, accountManifest.Validate(), "the relay account manifest must be valid")

	live := &relayVault{
		hub: hub, parties: parties, vaultManifest: vaultManifest,
		vaultID: vaultID, accountID: accountManifest.AccountID, accountM: accountManifest,
	}

	for _, party := range parties {
		party.bindings.vault = live.storedVault()
		party.bindings.account = live.storedAccount(t)
	}

	return live
}

func newRelayParty(t *testing.T, hub *relayhubtest.Hub, now func() time.Time, how relayWiring) *relayParty {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.Must(uuid.NewV7()))

	custody := newLiveCustody(t, signerID)

	party := &relayParty{
		signerID: signerID, identity: private, public: public,
		encPublic: encPublic, encPrivate: encPrivate,
		relay: nil, worker: nil, execution: nil, custody: custody,
		ended:   &endedAttempts{mu: sync.Mutex{}, rows: nil},
		adopted: &memoryAttempts{mu: sync.Mutex{}, attempt: nil},
		bindings: &relayBindings{
			account: nil, vault: nil, material: nil,
		},
		detach: nil,
	}

	party.relay = workersannouncementresponder.NewRelay(party, party.adopted, now)

	// The composed plane, as the runtime reaches it: an inbound envelope goes
	// to Worker.Deliver, never to the registry directly.
	party.worker = workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Ceremonies:   ceremonyEnds{Ceremonies: nil, into: party.ended},
		Transactions: signingEnds{Transactions: nil, into: party.ended},
		Relay:        party.relay,
		Chains:       testChains,
		Now:          now,
	})

	party.execution = mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  entrypoint.NewMPCBackend(cbmpc.New()),
		Attempts: entrypoint.NewNativeAttempts(party.relay),
		Bindings: party.bindings,
		Custody:  custody,
		Identity: party,
		Chains:   testChains,
		Now:      now,
	})

	if how == throughSession {
		party.connect(t, hub, public, private, encPublic)

		return party
	}

	hub.Enrol(signerID, party.worker, public, encPublic)
	party.detach = party.relay.Attach(hub.Link(signerID))

	t.Cleanup(party.detach.Withdraw)

	return party
}

// connect starts the transport and waits for its MPC strand to attach the relay.
// A completed handshake alone does not make the peer directory available.
func (p *relayParty) connect(
	t *testing.T,
	hub *relayhubtest.Hub,
	public coreidentity.PublicKey,
	private coreidentity.PrivateKey,
	encPublic envelope.EncryptionPublicKey,
) {
	t.Helper()

	channel := sessiontest.NewChannel(sessiontest.Pinned(t), hub, p.signerID, public, encPublic)

	supervisor := announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       sessiontest.Dialer{Stream: channel},
		Pairings:     sessiontest.NewPairings(sessiontest.Pinned(t)),
		Transactions: sessiontest.Transactions{},
		Identity: sessiontest.Identity{
			SignerID: p.signerID, Public: public, Private: private,
		},
		Control:  sessiontest.Silent{},
		MPC:      p.worker,
		Drain:    sessiontest.NoDrain{},
		Settings: sessiontest.NewSettings(),
		Support:  sessiontest.Support{},
		Config:   sessiontest.Config(),
	}, nil)

	runContext, cancel := context.WithCancel(t.Context())
	tasks := taskgroup.New()
	tasks.Add(supervisor.Task(func() {}))

	finished := make(chan error, 1)
	go func() { finished <- tasks.Run(runContext) }()

	t.Cleanup(func() {
		cancel()

		select {
		case shutdownErr := <-finished:
			t.Logf("Transport joined during cleanup: %v", shutdownErr)
		case <-time.After(30 * time.Second):
			t.Error("a party's transport did not stop")
		}
	})

	require.Eventually(t, func() bool {
		_, err := p.relay.Directory()

		return err == nil && supervisor.Status() == announcementresponder.StatusConnected
	}, 30*time.Second, 5*time.Millisecond, "a party never attached its Hub session to the relay")
}

// storedVault is the vault row every party holds: accepted, with the manifest
// it accepted and the hash of exactly those bytes.
func (v *relayVault) storedVault() *vault.Vault {
	stored := fakevault.New(v.vaultID, v.vaultManifest, productNow().Add(-time.Hour), productNow().Add(time.Hour))
	stored.State = vault.StateAccepted

	return stored
}

// storedAccount is the account row every party holds for the one account these
// ceremonies run for.
func (v *relayVault) storedAccount(t *testing.T) *account.Account {
	t.Helper()

	stored, err := account.NewAccount(v.vaultID, v.accountM, productNow())
	require.NoError(t, err)

	return stored
}

// attempt is one adopted DKG attempt row, as the application service would
// have committed it before the native half runs. Every party holds it,
// because every party's relay plane reads it for an envelope that arrives
// after its own attempt has been released.
//
// Every fixture in this file uses DKG attempts.
func (v *relayVault) attempt() *account.Attempt {
	adopted := &account.Attempt{
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		AccountID: ids.AccountID(v.accountID),
		KeyEpoch:  0,
		Kind:      account.AttemptKindDKG,
		State:     account.AttemptStateRunning,
		ExpiresAt: productNow().Add(time.Hour),
	}

	for _, party := range v.parties {
		party.adopted.hold(adopted)
	}

	return adopted
}

// relayRunDKG runs the key generation on all three parties at once and returns
// what each produced, in party order.
func relayRunDKG(t *testing.T, live *relayVault, attempt *account.Attempt) []mpc.DKGResult {
	t.Helper()

	manifest := live.accountM

	results := make([]mpc.DKGResult, len(live.parties))
	failures := make([]error, len(live.parties))

	relayRun(t, live, func(ctx context.Context, index int) error {
		var release func()

		results[index], release, failures[index] = live.parties[index].execution.RunDKG(
			ctx, mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})

		// This caller has no durable commit; release after consuming the result.
		// Failures before registration have no release function.
		if release != nil {
			release()
		}

		return failures[index]
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "party %d failed its key generation", index)
	}

	for index, party := range live.parties {
		party.bindings.material = results[index].Material
		require.Empty(t, party.ended.taken(),
			"party %d ended an attempt over an envelope its composed plane refused", index)
	}

	return results
}

// relayRunTimeout bounds one multi-party computation. A computation deadlocks
// if one side is late or has failed, so a bounded wait is what turns a hang
// into a named failure.
const relayRunTimeout = 2 * time.Minute

// relayRunGrace is how long the parties still running get, after the first
// failure or the timeout cancels them, to report what they stopped with.
const relayRunGrace = 20 * time.Second

// relayRun executes fn for every party concurrently and reports each party's
// completion as it happens.
//
// The first party to fail cancels the others, so one failed party does not
// look like a timeout of the whole ceremony while its peers wait for it. The
// failure names every party's outcome. A timeout names which parties finished
// and which did not, each error, and what the Hub double and each party's
// relay saw, so a hang can be told apart from a lost frame.
func relayRun(t *testing.T, live *relayVault, fn func(ctx context.Context, index int) error) {
	t.Helper()

	type outcome struct {
		index int
		err   error
		at    time.Duration
	}

	started := time.Now()
	runContext, cancel := context.WithCancel(t.Context())

	defer cancel()

	parties := len(live.parties)
	outcomes := make(chan outcome, parties)

	for index := range parties {
		go func() {
			err := fn(runContext, index)
			outcomes <- outcome{index: index, err: err, at: time.Since(started)}
		}()
	}

	report := make([]string, parties)
	for index := range report {
		report[index] = "still running"
	}

	record := func(done outcome) {
		if done.err != nil {
			report[done.index] = fmt.Sprintf("failed after %s: %v", done.at.Round(time.Millisecond), done.err)
			t.Logf("party %d failed after %s: %v", done.index, done.at.Round(time.Millisecond), done.err)

			return
		}

		report[done.index] = fmt.Sprintf("finished after %s", done.at.Round(time.Millisecond))
		t.Logf("party %d finished after %s", done.index, done.at.Round(time.Millisecond))
	}

	// drain waits for the parties still running after the cancellation, so the
	// report names how each of them ended and not only the one that began it.
	drain := func(remaining int) {
		grace := time.After(relayRunGrace)

		for ; remaining > 0; remaining-- {
			select {
			case done := <-outcomes:
				record(done)
			case <-grace:
				return
			}
		}
	}

	deadline := time.After(relayRunTimeout)

	for remaining := parties; remaining > 0; {
		select {
		case done := <-outcomes:
			remaining--

			record(done)

			if done.err != nil {
				cancel()
				drain(remaining)
				t.Fatalf("party %d failed its multi-party computation first; every party:\n%s",
					done.index, relayDiagnosis(live, report))
			}
		case <-deadline:
			cancel()
			drain(remaining)
			t.Fatalf("the multi-party computation never finished within %s; every party:\n%s",
				relayRunTimeout, relayDiagnosis(live, report))
		}
	}
}

// relayDiagnosis renders what a stuck or failed ceremony left behind: each
// party's outcome, the attempts its relay plane ended, and for each party the
// envelopes the Hub double spooled from it and to it, with how many of those
// the recipient never admitted (the ones the Hub is still redelivering).
func relayDiagnosis(live *relayVault, report []string) string {
	var out strings.Builder

	names := make(map[ids.SignerID]int, len(live.parties))
	for index, party := range live.parties {
		names[party.signerID] = index
	}

	for index, party := range live.parties {
		sent, received := live.hub.SpooledFrom(party.signerID), live.hub.SpooledTo(party.signerID)

		fmt.Fprintf(&out, "  party %d (%s): %s\n", index, party.signerID, report[index])
		fmt.Fprintf(&out, "    sent %d envelopes, %d not admitted by their recipient", len(sent), unadmitted(sent))

		for peer := range live.parties {
			if peer == index {
				continue
			}

			toPeer := 0

			for _, row := range sent {
				if names[row.Envelope().RecipientSignerID] == peer {
					toPeer++
				}
			}

			fmt.Fprintf(&out, "; %d to party %d", toPeer, peer)
		}

		fmt.Fprintf(&out, "\n    received %d envelopes, %d not admitted\n", len(received), unadmitted(received))
		fmt.Fprintf(&out, "    attempts its relay ended: %d\n", len(party.ended.peek()))
	}

	fmt.Fprintf(&out, "  hub spooled %d envelopes, %d refusals", len(live.hub.Spooled()), len(live.hub.Refused()))

	for _, refusal := range live.hub.Refused() {
		fmt.Fprintf(&out, "\n    refusal: %s", refusal.Code)
	}

	return out.String()
}

func unadmitted(rows []relayhubtest.Spool) int {
	count := 0

	for _, row := range rows {
		if !row.Accepted() {
			count++
		}
	}

	return count
}

func sortRelayParties(parties []*relayParty) {
	slices.SortFunc(parties, func(a, b *relayParty) int {
		left, right := a.signerID.UUID(), b.signerID.UUID()

		return bytes.Compare(left[:], right[:])
	})
}

func relayOptionalOf(parties []*relayParty) []accessrule.SignerID {
	optional := make([]accessrule.SignerID, 0, len(parties))
	for _, party := range parties[1:] {
		optional = append(optional, party.signerID.UUID())
	}

	return optional
}

// A shutdown in the middle of a real ceremony ends the native computation and
// names the attempt it was running, so the row can be moved terminal with
// bounded database work.
//
// The ceremony here genuinely cannot finish — one of the three parties never
// starts — which is what leaves the other two blocked inside cb-mpc with the
// shutdown as their only way out.
func TestAShutdownMidCeremonyEndsTheNativeAttempt(t *testing.T) {
	t.Parallel()

	live := newRelayVault(t, directLink)
	attempt := live.attempt()
	manifest := live.accountM

	failures := make(chan error, 2)

	for _, index := range []int{0, 1} {
		go func() {
			// Discarded: this run is ended by AbortNativeAttempts below, not
			// by returning, so whatever release it would have carried is
			// exactly what that sweep already freed by the time this call
			// unblocks.
			_, _, err := live.parties[index].execution.RunDKG(t.Context(),
				mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})
			failures <- err
		}()
	}

	// Party 0 is inside the computation, waiting for the third. The wait is
	// on party 0's OWN registration and not on the first envelope any party
	// spools: party 1 reaching the relay first says nothing about party 0,
	// and an abort that arrives before party 0 registers finds nothing to
	// abort. Aborting an empty registry is a no-op, so asking repeatedly is
	// the same question asked until party 0 can answer it.
	var aborted []*workersannouncementresponder.AbortedAttempt

	require.Eventually(t, func() bool {
		aborted = live.parties[0].relay.AbortNativeAttempts()

		return len(aborted) == 1
	}, 10*time.Second, 5*time.Millisecond, "party 0 never reached the relay with a live attempt")

	require.Len(t, aborted, 1)
	require.Equal(t, attempt.AttemptID, aborted[0].AttemptID)
	require.Equal(t, account.AttemptKindDKG, aborted[0].Kind)

	// Promptly, which is what makes the abort the cause: a party left to its
	// own devices waits out the receive deadline instead, and that is far
	// longer than this bound.
	select {
	case err := <-failures:
		require.Error(t, err, "an aborted key generation reported success")
	case <-time.After(15 * time.Second):
		t.Fatal("the aborted key generation was left to its own deadline")
	}

	// Party 1's own run is still live: nothing above named it, only party 0's.
	// A run does not answer to a cancelled session, so leaving it here would
	// block the second goroutine inside the native call for the rest of the
	// attempt's lease rather than for the length of this test. A real shutdown ends every party's run, not just the one this test
	// asserted on first.
	require.Eventually(t, func() bool {
		live.parties[1].relay.AbortNativeAttempts()

		select {
		case err := <-failures:
			require.Error(t, err, "an aborted key generation reported success")

			return true
		default:
			return false
		}
	}, 15*time.Second, 5*time.Millisecond, "party 1's aborted key generation was left to its own deadline")
}

// Cancelling the session must not cancel the native transport gate.
// Cancel before RunDKG to exercise this boundary without racing goroutines.
//
// The ceremony here cannot finish for the same reason
// TestAShutdownMidCeremonyEndsTheNativeAttempt's cannot: one of the three
// parties never starts, which leaves party 0 blocked inside cb-mpc waiting
// for it -- proof, once reached, that the job got PAST the transport gate
// rather than never having tried.
func TestASessionDropDoesNotReachTheNativeTransportGate(t *testing.T) {
	t.Parallel()

	live := newRelayVault(t, directLink)
	attempt := live.attempt()
	manifest := live.accountM

	session, cancel := context.WithCancel(t.Context())
	cancel()

	failed := make(chan error, 1)

	go func() {
		_, _, err := live.parties[0].execution.RunDKG(session, mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})
		failed <- err
	}()

	// The native job registers its attempt before it makes its first transport
	// call, and the goroutine above may not have started yet on a loaded runner:
	// wait for the registration, not for a guess at how long it takes, or the
	// abort below finds nothing to abort.
	require.Eventually(t, func() bool {
		_, registered := live.parties[0].relay.DeadlineUnixMsForTest(attempt.AttemptID)

		return registered
	}, 10*time.Second, time.Millisecond, "the native job never registered its attempt")

	// Before the fix this returned almost immediately, wrapping
	// context.Canceled, from the very first Send: give the native job a
	// bounded window and require that nothing arrived in it at all.
	select {
	case err := <-failed:
		t.Fatalf("the native job answered to the dropped session at its first transport call: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	// Alive and blocked waiting for the third party, which never starts.
	// Ended the legitimate way, so the goroutine above does not outlive this
	// test.
	aborted := live.parties[0].relay.AbortNativeAttempts()
	require.Len(t, aborted, 1)

	select {
	case err := <-failed:
		require.Error(t, err, "an aborted key generation reported success")
		require.NotErrorIs(t, err, context.Canceled,
			"the native job answered to the dropped session's context instead of its own run context")
	case <-time.After(15 * time.Second):
		t.Fatal("the aborted key generation was left to its own deadline")
	}
}

// With no attached session, the real directory refuses resolution before native
// work or registration begins.
func TestResolveFindsNoHubSessionAttachedThroughTheRealRelay(t *testing.T) {
	t.Parallel()

	live := newRelayVault(t, directLink)
	attempt := live.attempt()
	manifest := live.accountM

	live.parties[0].detach.Withdraw()

	_, _, err := live.parties[0].execution.RunDKG(t.Context(), mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})

	require.ErrorIs(t, err, workersannouncementresponder.ErrNoHubSession,
		"the real Relay.Directory's refusal lost its sentinel before reaching this attempt's caller")
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, stillLive := live.parties[0].relay.DeadlineUnixMsForTest(attempt.AttemptID)
	require.False(t, stillLive, "an attempt was registered despite the Hub session being detached")
}

// Busy and settled-row sentinels must survive the real execution wrapper so the
// worker preserves retryable refusal semantics instead of terminating the attempt.
func TestARealRefusalAtOpenSurvivesTheMpcattemptWrapper(t *testing.T) {
	t.Parallel()

	t.Run("a settled row (ErrAttemptRowSettled)", func(t *testing.T) {
		t.Parallel()

		live := newRelayVault(t, directLink)
		attempt := live.attempt()
		manifest := live.accountM

		// A sibling has committed before this reaction reaches registration.
		settled := *attempt
		settled.State = account.AttemptStateSucceeded
		live.parties[0].adopted.hold(&settled)

		_, _, err := live.parties[0].execution.RunDKG(
			t.Context(), mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})

		require.ErrorIs(t, err, workersannouncementresponder.ErrAttemptRowSettled,
			"the real Execution.RunDKG -> Relay.Open path lost the sentinel before it reached this attempt's caller")

		_, stillLive := live.parties[0].relay.DeadlineUnixMsForTest(attempt.AttemptID)
		require.False(t, stillLive, "a refused Open still registered a live attempt")
	})

	t.Run("a live registration (ErrJobBusy)", func(t *testing.T) {
		t.Parallel()

		live := newRelayVault(t, directLink)
		attempt := live.attempt()
		manifest := live.accountM

		binding := mpc.AttemptBinding{
			AttemptID:           attempt.AttemptID,
			AccountID:           ids.AccountID(live.accountID),
			AccountManifestHash: manifest.Hash(),
			KeyEpoch:            0,
			Suite:               manifest.Protocol.Suite,
			Kind:                account.AttemptKindDKG,
			ExpiresAtUnixMs:     attempt.ExpiresAt.UnixMilli(),
		}

		opened, err := live.parties[0].relay.Open(
			t.Context(), binding, pairing.Roster{}, live.parties[0].signerID)
		require.NoError(t, err, "the fixture's own first registration must succeed")

		defer opened.Release()

		_, _, runErr := live.parties[0].execution.RunDKG(
			t.Context(), mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})

		require.ErrorIs(t, runErr, workersannouncementresponder.ErrJobBusy,
			"the real Execution.RunDKG -> Relay.Open path lost the sentinel before it reached this attempt's caller")
	})
}

// The stand's own shape: one runtime starts two seconds after the others, with
// no attempt row of its own yet, and the ceremony still produces one key.
//
// On a real stand this is not an edge case but the normal case — the Hub
// announces one ceremony start to every participant at once, and the first
// signer to adopt it broadcasts its round-one messages within a second. What
// this test pins is that those early envelopes cost nothing: they are held,
// redelivered, and admitted in order once the late runtime is live.
func TestALateRuntimeStillReachesTheSameKey(t *testing.T) {
	t.Parallel()

	live := newRelayVault(t, directLink)
	attempt := live.attempt()
	manifest := live.accountM

	// The late runtime has not processed the control at all yet, so it holds
	// no row for the attempt its peers are already sending to.
	late := live.parties[2]
	late.adopted.hold(nil)

	results := make([]mpc.DKGResult, len(live.parties))
	failures := make([]error, len(live.parties))

	// The premise is established rather than assumed, and it is about the LATE
	// party specifically: a message the hub holds FOR it, unadmitted, while it
	// still has no row for the attempt. Waiting for any spooled envelope would
	// not do — the first entry in a shared spool can be a message between the
	// other two parties, and the test would then pass over the ordinary path
	// without ever exercising hold-and-redeliver.
	var held atomic.Pointer[ids.MessageID]

	relayRun(t, live, func(ctx context.Context, index int) error {
		if index == 2 {
			messageID, waited := awaitHeldEnvelope(
				func() []relayhubtest.Spool { return live.hub.SpooledTo(late.signerID) },
				10*time.Second, 5*time.Millisecond)
			if waited {
				held.Store(&messageID)
			}

			late.adopted.hold(attempt)
		}

		var release func()

		results[index], release, failures[index] = live.parties[index].execution.RunDKG(
			ctx, mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})

		// relayRunDKG's own reasoning: this test is its own caller, and
		// releases the moment it has read the result, standing in for the
		// commit the product would hold the slot open for.
		if release != nil {
			release()
		}

		return failures[index]
	})

	// Asserted here, on the test goroutine, and before every other assertion:
	// a premise that failed makes the rest of this test report derived
	// reasons, and this is the one that names what actually went wrong.
	waiting := held.Load()
	require.NotNil(t, waiting,
		"no envelope was held for the late runtime while it had no row for the attempt")

	for index, err := range failures {
		require.NoErrorf(t, err, "party %d failed its key generation", index)
	}

	for index, result := range results {
		require.Equal(t, results[0].Material.PublicKey, result.Material.PublicKey,
			"party %d holds another account key", index)
	}

	// The redelivery half: THAT message — the one observed held — is the one
	// the late runtime admitted once its row appeared.
	require.True(t, admittedMessage(live.hub.SpooledTo(late.signerID), *waiting),
		"the envelope held for the late runtime was never admitted after its row appeared")

	require.Empty(t, live.hub.Refused(),
		"an envelope that outran a late runtime was answered with a terminal code")
}

// awaitHeldEnvelope reports the first message the relay double is HOLDING for
// one recipient — spooled and not yet admitted — inside the window.
//
// It is a plain poll rather than require.Eventually: its caller runs on a
// party goroutine, where require's FailNow is undefined behaviour and a named
// message would arrive buried under the derived failures of a ceremony that
// could no longer finish. The answer travels back to the test goroutine,
// which asserts it.
func awaitHeldEnvelope(
	pending func() []relayhubtest.Spool, within, every time.Duration,
) (ids.MessageID, bool) {
	deadline := time.NewTimer(within)
	defer deadline.Stop()

	tick := time.NewTicker(every)
	defer tick.Stop()

	for {
		for _, row := range pending() {
			if !row.Accepted() {
				return row.Envelope().MessageID, true
			}
		}

		select {
		case <-deadline.C:
			return ids.MessageID{}, false
		case <-tick.C:
		}
	}
}

// admittedMessage reports whether the named message is one the recipient
// admitted. The hub marks a row accepted only on the recipient's own receipt,
// so this is the redelivery half of the late-runtime proof read from the wire
// rather than from the computation's result.
func admittedMessage(rows []relayhubtest.Spool, messageID ids.MessageID) bool {
	for _, row := range rows {
		if row.Envelope().MessageID == messageID {
			return row.Accepted()
		}
	}

	return false
}

// One key, three runtimes, and every layer each of them runs in production.
//
// The other two proofs in this file attach the relay plane to the Hub double
// directly. This one runs the WHOLE signer on all three parties at once — the
// supervisor's durable fence, the signed handshake, the reader, the
// serialized writer, the MPC strand, Worker.Deliver, the live-attempt
// registry, real HPKE envelopes and real cb-mpc — with nothing between the
// parties but frames.
//
// What it can catch that neither half can: anything that only breaks when the
// pieces are joined. A frame the writer never sends, an acknowledgement the
// Hub never sees, a strand that blocks the lane its own answer must travel —
// none of those is visible to a test that calls the registry itself.
func TestThreeRuntimesGenerateOneKeyThroughTheirSessions(t *testing.T) {
	t.Parallel()

	live := newRelayVault(t, throughSession)
	results := relayRunDKG(t, live, live.attempt())

	attestations := make([]*artifacts.KeyAttestation, len(results))

	for index, result := range results {
		party := live.parties[index]

		decoded, err := artifacts.DecodeKeyAttestation(result.Attestation.Canonical)
		require.NoError(t, err)

		// The decoder returns no signature: it stands OVER these bytes and
		// cannot be inside them. It travels beside them, in the stored pair.
		decoded.IdentitySignature = result.Attestation.IdentitySignature

		profile, known := keyprofile.For(live.accountM.Protocol.Suite)
		require.True(t, known)

		require.NoErrorf(t, decoded.Verify(party.public, profile),
			"party %d's attestation does not verify under its own identity key", index)

		seat, seated := live.vaultManifest.SeatOf(party.signerID.UUID())
		require.True(t, seated)
		require.Equalf(t, seat, decoded.Seat, "party %d attested another seat than its own", index)

		require.Equalf(t, relayOwnPublicShare(t, party, result.Material), decoded.OwnPublicShare,
			"party %d attested another own public share than its stored share holds", index)
		require.Equalf(t, artifacts.KeyOriginDKG, decoded.Origin,
			"party %d attested a key of another origin than its key generation", index)
		require.Emptyf(t, decoded.BaseCertificateHash,
			"party %d's generated key names a base certificate", index)

		attestations[index] = decoded
	}

	field, agreed := artifacts.AgreeOnKeyAttestations(attestations)
	require.Truef(t, agreed, "the three parties disagree about %s", field)

	for index, result := range results {
		require.Equal(t, results[0].Material.PublicKey, result.Material.PublicKey,
			"party %d holds another account key", index)
		require.Equal(t, account.MaterialStatePending, result.Material.State)
	}

	// Every envelope of the ceremony crossed a real session in both
	// directions, and the Hub double heard no refusal from any of them.
	require.NotEmpty(t, live.hub.Spooled(), "no envelope ever reached the Hub")
	require.Empty(t, live.hub.Refused(), "a party refused an envelope of a ceremony that succeeded")

	spooled := len(live.hub.Spooled())
	require.NotZero(t, spooled, "a key generation through three real sessions relayed no envelope at all")
	require.Less(
		t,
		spooled,
		workersannouncementresponder.DedupeCapacity,
		"a key generation through three real sessions relayed %d envelopes, at or past the %d-id replay-guard ceiling that would end the attempt",
		spooled,
		workersannouncementresponder.DedupeCapacity,
	)
}
