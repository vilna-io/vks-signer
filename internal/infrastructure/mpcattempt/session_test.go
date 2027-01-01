package mpcattempt_test

import (
	"bytes"
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// A participant a final version of the vault removed takes part in no key
// generation or self-test of the vault, and the refusals below, on every node
// that remains, keep it out of them; each comes before any peer is resolved,
// and looks to the Hub exactly like an untrusted roster. A signature is judged
// against the version the account stands on and nothing else: a removed
// holder of that version still signs for it, and a signer that version does
// not name is refused.

// countingDirectory is the untrusted Hub directory, counting every resolve.
type countingDirectory struct {
	inner mpcattempt.Directory
	calls *atomic.Int64
}

func (d countingDirectory) ResolveSigners(
	ctx context.Context, signerIDs []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	d.calls.Add(1)

	return d.inner.ResolveSigners(ctx, signerIDs)
}

// sessionParty is party 0 of the vault wired to the recording backend: every
// step it reaches is recorded, and every directory lookup counted.
type sessionParty struct {
	live      *mpcVault
	order     *recorder
	lookups   *atomic.Int64
	opens     *atomic.Int64
	signedAs  *[]artifacts.VaultManifest
	execution *mpcattempt.Execution
}

// countingCustody is the passthrough custodian, counting every share it
// opens: a refused session must never have its share in memory.
type countingCustody struct {
	passthroughCustody

	opens *atomic.Int64
}

func (c countingCustody) Open(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	c.opens.Add(1)

	return c.passthroughCustody.Open(ctx, binding, sealed)
}

func newSessionParty(t *testing.T, live *mpcVault) *sessionParty {
	t.Helper()

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	party := &sessionParty{
		live: live, order: newRecorder(), lookups: &atomic.Int64{}, opens: &atomic.Int64{},
		signedAs: &[]artifacts.VaultManifest{},
	}
	party.execution = mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend: recordingBackend{
			into: party.order, key: accountKey.PubKey().SerializeUncompressed(),
			onSignDigestsRequest: func(req mpc.SignDigestsRequest) {
				*party.signedAs = append(*party.signedAs, req.Version)
			},
		},
		Attempts: recordingAttempts{
			into: party.order, directory: countingDirectory{inner: live.directory, calls: party.lookups},
		},
		Bindings: live.parties[0].bindings,
		Custody:  countingCustody{passthroughCustody: passthroughCustody{}, opens: party.opens},
		Identity: live.parties[0],
		Chains:   executionChains,
		Now:      live.clock(),
	})

	return party
}

// generate runs the account's key generation and keeps its share as active
// material, so the self-test and the signature have a key to run under.
func (p *sessionParty) generate(t *testing.T) {
	t.Helper()

	manifest := p.live.account

	generated, _, err := p.execution.RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: p.live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})
	require.NoError(t, err)

	generated.Material.State = account.MaterialStateActive
	p.live.parties[0].bindings.material = generated.Material
	p.reset()
}

// reset forgets what the setup reached, so a test asserts only on its own run.
func (p *sessionParty) reset() {
	p.order.mu.Lock()
	p.order.steps = nil
	p.order.mu.Unlock()
	p.lookups.Store(0)
	p.opens.Store(0)
	*p.signedAs = nil
}

// session is one kind of session this node takes part in, run with a signer
// set: the whole vault for a key generation, the Hub's quorum otherwise.
type session struct {
	name string
	kind account.AttemptKind
	run  func(t *testing.T, p *sessionParty, members []ids.SignerID) error
}

// sessionsOf is the sessions of kinds, in the order sessions lists them.
func sessionsOf(kinds ...account.AttemptKind) []session {
	return slices.DeleteFunc(sessions(), func(kind session) bool { return !slices.Contains(kinds, kind.kind) })
}

// keyGeneration is the key generation session.
func keyGeneration() session { return sessionsOf(account.AttemptKindDKG)[0] }

func sessions() []session {
	return []session{
		{name: "key generation", kind: account.AttemptKindDKG, run: func(
			t *testing.T, p *sessionParty, _ []ids.SignerID,
		) error {
			t.Helper()

			manifest := p.live.account
			_, _, err := p.execution.RunDKG(t.Context(), mpc.DKGRequest{
				Attempt: p.live.attempt(account.AttemptKindDKG), Manifest: &manifest,
			})

			return err
		}},
		{name: "activation self-test", kind: account.AttemptKindActivation, run: func(
			t *testing.T, p *sessionParty, members []ids.SignerID,
		) error {
			t.Helper()

			adopted := p.live.attempt(account.AttemptKindActivation)
			_, _, err := p.execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
				Attempt:   adopted,
				Challenge: p.live.challenge(adopted, p.live.parties[0].bindings.material.PublicKey),
				Quorum:    members,
			})

			return err
		}},
		{name: "signing", kind: account.AttemptKindSigning, run: func(
			t *testing.T, p *sessionParty, members []ids.SignerID,
		) error {
			t.Helper()

			_, _, err := p.execution.RunSigning(t.Context(), mpc.SigningRequest{
				Attempt: p.live.attempt(account.AttemptKindSigning),
				Intent:  p.live.intent(t, "eip155:11155111", 11155111),
				Quorum:  members,
			})

			return err
		}},
	}
}

// requireSignedUnder checks a session was admitted, resolved its peers and
// signed under version.
func requireSignedUnder(t *testing.T, p *sessionParty, err error, version artifacts.VaultManifest, what string) {
	t.Helper()

	require.NoError(t, err, "%s was refused", what)
	require.Positive(t, p.lookups.Load(), "%s never resolved its peers", what)
	require.Equal(t, []artifacts.VaultManifest{version}, *p.signedAs, "%s did not sign under the account's version",
		what)
}

// requireUntrusted checks a refusal is the one an untrusted roster gets, and
// that the node neither resolved a peer nor reached the computation.
func requireUntrusted(t *testing.T, p *sessionParty, err error) {
	t.Helper()

	require.ErrorIs(t, err, pairing.ErrRosterUntrusted)
	require.Zero(t, p.lookups.Load(), "the directory was asked before the session was refused")
	require.Zero(t, p.opens.Load(), "the share was opened before the session was refused")
	require.Empty(t, p.order.taken(), "a refused session resolved peers or started computing")
}

// removedRecord is the node's record that a version of the vault removed the
// party.
func removedRecord(party *mpcParty) vault.RemovedParticipant {
	return vault.RemovedParticipant{
		SignerID:              party.signerID,
		IdentityFingerprint:   party.public.Fingerprint(),
		EncryptionFingerprint: party.encPublic.Fingerprint(),
		RemovedByVaultHash:    driftedHash,
	}
}

// TestAnAttemptNamingARemovedParticipantIsRefused checks that a key
// generation and an activation self-test naming a participant the node knows
// was removed from the vault are refused before the directory is asked
// anything, with exactly the answer a signer the vault never named gets.
func TestAnAttemptNamingARemovedParticipantIsRefused(t *testing.T) {
	t.Parallel()

	for _, kind := range sessionsOf(account.AttemptKindDKG, account.AttemptKindActivation) {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()

			live := newMPCVault(t)
			party := newSessionParty(t, live)
			party.generate(t)

			// A signer the vault never named gets the answer the removed
			// participant must get. A key generation names the whole vault,
			// so it has no such signer to name.
			stranger := newMPCParty(t)
			if kind.kind != account.AttemptKindDKG {
				unknown := kind.run(t, party, []ids.SignerID{live.parties[0].signerID, stranger.signerID})
				requireUntrusted(t, party, unknown)
			}

			// The removed participant under other keys is still the one removed.
			record := removedRecord(live.parties[2])
			record.IdentityFingerprint = stranger.public.Fingerprint()
			live.parties[0].bindings.removed = []vault.RemovedParticipant{record}
			party.reset()

			err := kind.run(t, party, live.quorum(0, 2))
			requireUntrusted(t, party, err)
		})
	}
}

// TestAnAccountSignsWithTheHoldersOfItsOwnVersionAfterASeatIsReplaced checks that an
// account created before a later version replaced one of its holders keeps
// signing with the holders of its own version, the one that left included,
// and with no one else: the holder that took the replaced seat holds no
// share of it and is refused. A self-test refuses the holder that left.
func TestAnAccountSignsWithTheHoldersOfItsOwnVersionAfterASeatIsReplaced(t *testing.T) {
	t.Parallel()

	for _, kind := range sessionsOf(account.AttemptKindActivation, account.AttemptKindSigning) {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()

			live := newMPCVault(t)
			party := newSessionParty(t, live)
			party.generate(t)

			newcomer := newMPCParty(t)
			live.directory.parties = append(live.directory.parties, newcomer)
			live.replace(t, 2, newcomer)

			cases := []struct {
				name    string
				members []ids.SignerID
				admits  bool
			}{
				{"two holders the account was created with", live.quorum(0, 1), true},
				{
					"the holder that took the replaced seat",
					[]ids.SignerID{live.parties[0].signerID, newcomer.signerID}, false,
				},
				{"the holder that was replaced", live.quorum(0, 2), kind.kind == account.AttemptKindSigning},
			}

			for _, tc := range cases {
				party.reset()

				err := kind.run(t, party, tc.members)
				if tc.admits {
					requireSignedUnder(t, party, err, live.vault, tc.name)

					continue
				}

				requireUntrusted(t, party, err)
			}
		})
	}
}

// TestAReplacedNodeSignsForAccountsOfItsVersionAndRunsNoOtherSession checks
// that a node a final version of the vault replaced still signs for an
// account of the version that seats it, under that version, and refuses a
// key generation and a self-test of the vault, whether it reads the refusal
// from its own seat or from its own record among the removed participants.
func TestAReplacedNodeSignsForAccountsOfItsVersionAndRunsNoOtherSession(t *testing.T) {
	t.Parallel()

	marks := map[string]func(live *mpcVault){
		"its seat is given up": func(live *mpcVault) {
			live.parties[0].bindings.vault.Membership = vault.MembershipReplaced
		},
		"it is among the removed participants": func(live *mpcVault) {
			live.parties[0].bindings.removed = []vault.RemovedParticipant{removedRecord(live.parties[0])}
		},
	}

	for name, mark := range marks {
		for _, kind := range sessions() {
			t.Run(name+", "+kind.name, func(t *testing.T) {
				t.Parallel()

				live := newMPCVault(t)
				party := newSessionParty(t, live)
				party.generate(t)

				mark(live)
				party.reset()

				err := kind.run(t, party, live.quorum(0, 1))
				if kind.kind == account.AttemptKindSigning {
					requireSignedUnder(t, party, err, live.vault, "a signature by the replaced node")

					return
				}

				requireUntrusted(t, party, err)
			})
		}
	}
}

// TestKeyGenerationRunsOnlyUnderTheCurrentVersion checks that a key
// generation starts under the vault's current final version whatever its
// depth -- the first version, a later version over it -- and under no other:
// an account admitted while the first version was current is refused once a
// later version is final, before any peer is resolved.
func TestKeyGenerationRunsOnlyUnderTheCurrentVersion(t *testing.T) {
	t.Parallel()

	for _, names := range []string{"the first version", "the later version", "the current first version"} {
		for _, state := range []vault.State{vault.StateAccepted, vault.StateJoined} {
			// A first version is current only in a vault this signer
			// accepted, and only while no later version is final.
			if names == "the current first version" && state == vault.StateJoined {
				continue
			}

			t.Run(string(state)+" vault, account of "+names, func(t *testing.T) {
				t.Parallel()

				live := newMPCVault(t)
				live.parties[0].bindings.vault.State = state

				if names != "the current first version" {
					later := live.laterVersion(t, vault.VersionStatusFinal)
					if names == "the later version" {
						live.nameVersion(t, later.VaultHash)
					}
				}

				party := newSessionParty(t, live)
				err := keyGeneration().run(t, party, nil)

				if names == "the first version" {
					require.ErrorIs(t, err, mpc.ErrManifestMismatch)
					require.Zero(t, party.lookups.Load(),
						"the directory was asked before the key generation was refused")
					require.Empty(t, party.order.taken(),
						"a refused key generation resolved peers or started computing")

					return
				}

				require.NoError(t, err, "a key generation under the current version was refused")
				require.NotEmpty(t, party.order.taken(), "the key generation never started computing")
			})
		}
	}
}

// TestAKeyGenerationInAVaultWithAConflictRefusesAHolderTheForkRemoved
// checks that a conflict lets a key generation run under the node's own
// current final version only while no holder that version names was removed
// by the forking version: such a holder is refused like any other removed
// participant, before any peer is resolved or anything is computed.
func TestAKeyGenerationInAVaultWithAConflictRefusesAHolderTheForkRemoved(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	own := live.laterVersion(t, vault.VersionStatusFinal)
	live.nameVersion(t, own.VaultHash)
	live.conflictReplacing(t, 2, newMPCParty(t))

	party := newSessionParty(t, live)
	err := keyGeneration().run(t, party, nil)

	requireUntrusted(t, party, err)
}

// replace stores, on every party, a final version 1 of the vault in which the
// newcomer holds the seat of the party at index, and records that party as
// removed by it. The vault row's chain moves onto the new version.
func (v *mpcVault) replace(t *testing.T, index int, newcomer *mpcParty) {
	t.Helper()

	replaced := v.parties[index]
	manifest := v.replacement(t, index, newcomer, artifacts.NewSeat)
	require.NoError(t, artifacts.CheckSuccessor(v.vault, manifest))

	version := vault.Version{
		VaultID: v.vaultID, VaultHash: manifest.Hash(), Sequence: 1,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: vault.VersionStatusFinal,
		Entry:     &artifacts.LineageEntry{Manifest: manifest, Acceptances: nil},
		ExpiresAt: v.now.Add(time.Hour), ReceivedAt: v.now, StatusAt: v.now,
	}

	record := removedRecord(replaced)
	record.RemovedByVaultHash = version.VaultHash

	for _, party := range v.parties {
		party.bindings.later[version.VaultHash] = version
		party.bindings.vault.FinalSequence = 1
		party.bindings.removed = append(party.bindings.removed, record)
	}
}

// replacement is version 1 of the vault in which the newcomer holds the seat
// of the party at index, every other party keeping its own; seat names the
// seat of each party of the first version by its signer id.
func (v *mpcVault) replacement(
	t *testing.T, index int, newcomer *mpcParty, seat func(uuid.UUID) string,
) artifacts.VaultManifest {
	t.Helper()

	replaced := v.parties[index]

	manifest := v.vault
	manifest.Version = artifacts.VaultManifestVersion
	manifest.Sequence = 1
	manifest.PreviousVaultHash = v.vault.Hash()
	manifest.Change = artifacts.ChangeReplacement
	manifest.Participants = nil

	for _, party := range v.parties {
		holder := party.participant()
		holder.Seat = seat(party.signerID.UUID())

		if party == replaced {
			holder = newcomer.participant()
			holder.Seat = seat(replaced.signerID.UUID())
		}

		manifest.Participants = append(manifest.Participants, holder)
	}

	slices.SortFunc(manifest.Participants, func(left, right artifacts.Participant) int {
		return bytes.Compare(left.SignerID[:], right.SignerID[:])
	})

	swap := func(members []accessrule.SignerID) []accessrule.SignerID {
		swapped := slices.Clone(members)
		for i, member := range swapped {
			if member == replaced.signerID.UUID() {
				swapped[i] = newcomer.signerID.UUID()
			}
		}

		slices.SortFunc(swapped, func(left, right uuid.UUID) int { return bytes.Compare(left[:], right[:]) })

		return swapped
	}

	manifest.AccessRule.Required = swap(manifest.AccessRule.Required)
	manifest.AccessRule.Optional = swap(manifest.AccessRule.Optional)
	require.NoError(t, manifest.Validate())

	return manifest
}

// conflictReplacing records, on every party, what a verified version 1 that
// forks from the node's own leaves behind: the holders it removed from the
// first version, under its hash, as a fork records them. The chain stays on
// the node's own version; the forking version is stored nowhere else.
func (v *mpcVault) conflictReplacing(t *testing.T, index int, newcomer *mpcParty) {
	t.Helper()

	// The forking version keeps each seat by the name the first version gives
	// it, which is what makes it a successor a lineage carries.
	forking := v.replacement(t, index, newcomer, artifacts.NewSeat)
	require.NoError(t, artifacts.CheckSuccessor(v.vault, forking))

	hash := forking.Hash()

	removed := make([]vault.RemovedParticipant, 0, 1)
	for _, holder := range vault.RemovedBy(v.vault, forking) {
		removed = append(removed, vault.RemovedParticipant{
			SignerID: ids.SignerID(holder.SignerID), IdentityFingerprint: holder.IdentityKeyFingerprint,
			EncryptionFingerprint: holder.EncryptionKeyFingerprint, RemovedByVaultHash: hash,
		})
	}

	require.Len(t, removed, 1, "the forking version removes exactly the replaced holder")

	for _, party := range v.parties {
		party.bindings.removed = append(party.bindings.removed, removed...)
	}
}
