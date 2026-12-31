package encode_test

import (
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

// An audit event names its actor, a person or the system. Any other kind, or
// a person without the user it names, is a record the node cannot show, and
// the page it stands on is refused rather than invent an actor.
func TestAnAuditActorIsHumanOrSystem(t *testing.T) {
	t.Parallel()

	user := uuid.Must(uuid.NewV7())

	human, err := encode.ToAuditEvent(view.AuditEventView{Actor: view.AuditActorView{
		Kind: "human", UserID: null.From(user), LoginSnapshot: null.From("owner"),
	}})
	require.NoError(t, err)
	require.Equal(t, oas.HumanAuditActorAuditActor, human.Actor.Type)
	require.Equal(t, user, human.Actor.HumanAuditActor.UserID)

	system, err := encode.ToAuditEvent(view.AuditEventView{Actor: view.AuditActorView{Kind: "system"}})
	require.NoError(t, err)
	require.Equal(t, oas.SystemAuditActorAuditActor, system.Actor.Type)

	for name, actor := range map[string]view.AuditActorView{
		"no kind":           {Kind: ""},
		"an unknown kind":   {Kind: "historical_unknown"},
		"a person unnamed":  {Kind: "human"},
		"a person no login": {Kind: "human", UserID: null.From(user)},
	} {
		_, err = encode.ToAuditEvent(view.AuditEventView{Actor: actor})
		require.ErrorIs(t, err, errorz.BackendFailure, name)

		page := []view.AuditEventView{{Actor: view.AuditActorView{Kind: "system"}}, {Actor: actor}}
		list, listErr := encode.ToAuditEventList(page, nil, len(page))
		require.ErrorIs(t, listErr, errorz.BackendFailure, name)
		require.Nil(t, list, name)
	}
}
