package transferservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// doorCase is one admission both doors must judge alike: refused for
// reason, unanswered for silent, or admitted with role.
type doorCase struct {
	name    string
	reason  transfer.Reason
	signed  artifacts.RestoreRefusal
	silent  transfer.Reason
	role    transfer.Role
	prepare func(t *testing.T) scenario
}

// doorCases are every refusal both doors carry the input of, the silent
// cases, the account limit, both roles a try is admitted with, and the
// account rows that are not active, which fall through to the history.
func doorCases() []doorCase {
	cases := make([]doorCase, 0, len(refusalCases())+9)

	for _, refusal := range refusalCases() {
		// The base key epoch travels on the manifest door only; the
		// request carries no such field.
		if refusal.manifestOnly {
			continue
		}

		cases = append(cases, doorCase{
			name: refusal.name, reason: refusal.reason, signed: refusal.signed, silent: "", role: "",
			prepare: refusal.prepare,
		})
	}

	cases = append(cases, inactiveRowCases()...)

	return append(cases,
		doorCase{
			name: "no base yet", reason: "", signed: "", silent: transfer.ReasonBaseNotYet, role: "",
			prepare: func(t *testing.T) scenario {
				t.Helper()

				live := newNode(t, currentShape())
				made := live.joined(t)
				live.settle(t, generousLimit)

				return scenario{
					live:      live,
					admission: manifestDoor(transferManifest(made.account.Manifest, made.joining.Manifest, 1), 0),
					transfers: nil,
				}
			},
		},
		doorCase{
			name: "a target not final yet", reason: "", signed: "", silent: transfer.ReasonVersionNotYet, role: "",
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				next := backuptest.Successor(t, made.target.Manifest,
					[]backuptest.Party{made.holders[0], made.live.self}, made.live.others[3], made.holders[1].ID)

				return scenario{
					live:      made.live,
					admission: manifestDoor(transferManifest(made.account.Manifest, next.Manifest, 1), 0),
					transfers: nil,
				}
			},
		},
		doorCase{
			name: "the account limit", reason: transfer.ReasonOverLimit, signed: "", silent: "", role: "",
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				made.live.holdAccount(t, made.account.Manifest, made.target.Manifest, account.StateProvisioning)
				made.live.settle(t, 1)

				return scenario{live: made.live, admission: manifestDoor(made.manifest(1), 0), transfers: nil}
			},
		},
		doorCase{
			name: "a kept holder", reason: "", signed: "", silent: "", role: transfer.RoleKept,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := keptHolderWorld(t)

				return scenario{live: made.live, admission: manifestDoor(made.manifest(1), 0), transfers: nil}
			},
		},
		doorCase{
			name: "a new holder", reason: "", signed: "", silent: "", role: transfer.RoleNew,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)

				return scenario{live: made.live, admission: manifestDoor(made.manifest(1), 0), transfers: nil}
			},
		},
	)
}

// inactiveRowCases are an account row of a key generation that is not
// active, failed or still provisioning: the node takes the account's state
// from its history as though it held no row, so without a history row the
// frame is unanswered and with one a try is admitted as the seat's new
// holder.
func inactiveRowCases() []doorCase {
	cases := make([]doorCase, 0, 4)

	for _, state := range []account.State{account.StateFailed, account.StateProvisioning} {
		cases = append(cases,
			doorCase{
				name: "a " + string(state) + " account row without history, unanswered", reason: "", signed: "",
				silent: transfer.ReasonBaseNotYet, role: "",
				prepare: func(t *testing.T) scenario {
					t.Helper()

					made := newHolderWorld(t)
					row := made.live.holdAccount(t, made.account.Manifest, made.target.Manifest, state)
					manifest := made.manifest(1)
					manifest.AccountID = row.UUID()

					return scenario{live: made.live, admission: manifestDoor(manifest, 0), transfers: nil}
				},
			},
			doorCase{
				name: "a " + string(state) + " account row with history, a new holder", reason: "", signed: "",
				silent: "", role: transfer.RoleNew,
				prepare: func(t *testing.T) scenario {
					t.Helper()

					made := newHolderWorld(t)
					made.live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.target.Manifest, state)

					return scenario{live: made.live, admission: manifestDoor(made.manifest(1), 0), transfers: nil}
				},
			},
		)
	}

	return cases
}

// The manifest door and the request door run one admission: every case
// gives the same try, the same silence or the same refusal through both,
// except that the request door signs its refusals of the target version and
// of the node's seat in it. Both doors judge one prepared node: a refusal
// and a silence change nothing a judgement reads, and an admitted case runs
// the request door one key epoch higher, so that it is judged afresh rather
// than answered as a repeat; its try replaces the manifest door's, which is
// read before.
func TestBothDoorsAdmitAndRefuseTheSameTries(t *testing.T) {
	t.Parallel()

	for _, tc := range doorCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prepared := tc.prepare(t)
			transfers := prepared.service(t)
			outcome := admitManifest(t, transfers, prepared.admission)

			request := requestDoor(prepared.admission)

			var viaManifest *transfer.Try

			if tc.role != "" {
				var found bool

				viaManifest, found = prepared.live.try(t, prepared.admission.AccountID,
					keyEpochOf(t, prepared.admission))
				require.True(t, found)

				request = nextEpoch(t, request)
			}

			result, err := transferservice.Admit(t.Context(), transfers, request)
			require.NoError(t, err)

			switch {
			case tc.signed != "":
				requireRefused(t, outcome, tc.reason)
				require.Equal(t, transferservice.Admitted{Signed: tc.signed}, result)
			case tc.reason != "":
				requireRefused(t, outcome, tc.reason)
				require.Nil(t, result.Try)
				require.NotNil(t, result.Refusal)
				require.Equal(t, tc.reason, result.Refusal.Reason)
			case tc.silent != "":
				requireAnswersNothing(t, outcome, tc.silent)
				require.Equal(t, transferservice.Admitted{Silent: tc.silent}, result)
			default:
				// The manifest door answers a kept holder's try with its
				// key attestation, a new holder's with nothing.
				if tc.role == transfer.RoleKept {
					require.Nil(t, outcome.Refusal)
					require.NotNil(t, outcome.KeyAttestation)
				} else {
					requireAnswersNothing(t, outcome, "")
				}

				require.NotNil(t, result.Try)

				viaRequest, found := prepared.live.try(t, request.AccountID, keyEpochOf(t, request))
				require.True(t, found)

				require.Equal(t, tc.role, viaManifest.Role)
				require.Equal(t, shapeOf(*viaManifest), shapeOf(*viaRequest))
			}
		})
	}
}

// nextEpoch is the admission of the same manifest one key epoch higher,
// under a fresh attempt.
func nextEpoch(t *testing.T, a transferservice.Admission) transferservice.Admission {
	t.Helper()

	manifest, err := artifacts.DecodeAccountManifest(a.Manifest)
	require.NoError(t, err)

	manifest.KeyEpoch++
	next := manifestDoor(*manifest, 0)

	return requestDoor(next)
}

// tryShape is what two tries the doors admitted from the same facts agree
// on: everything but the key epoch, the attempt, the manifest and the
// instants.
type tryShape struct {
	vaultID   string
	target    string
	role      transfer.Role
	ownSeat   string
	baseHash  string
	baseEpoch uint64
}

func shapeOf(try transfer.Try) tryShape {
	return tryShape{
		vaultID: try.VaultID.String(), target: try.TargetHash, role: try.Role, ownSeat: try.OwnSeat,
		baseHash: try.BaseCertificateHash, baseEpoch: try.BaseKeyEpoch,
	}
}
