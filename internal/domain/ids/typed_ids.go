package ids

import "github.com/gokern/uid"

// Tags name the entity behind each identifier. They are exported so a decode
// boundary or a test names the entity at the call, as in
// uid.From[ids.Account](raw), where Go infers no type parameter from a result.
type (
	Signer     struct{}
	Hub        struct{}
	Vault      struct{}
	Account    struct{}
	Attempt    struct{}
	Intent     struct{}
	Event      struct{}
	Message    struct{}
	User       struct{}
	Session    struct{}
	Generation struct{}
	RPCSource  struct{}
	Invitation struct{}
	Round      struct{}

	// DirectoryRequest correlates one Hub directory lookup with its reply.
	DirectoryRequest struct{}
)

// Product-defined identifiers. The phantom marker makes every alias a
// distinct instantiated type, so the compiler rejects (for example) an
// AccountID passed where an AttemptID is required. A value received as a
// uuid.UUID at a storage, protocol or transport boundary is adopted with a
// conversion such as AccountID(value); UUID() converts back.
type (
	SignerID     = uid.UUID[Signer]
	HubID        = uid.UUID[Hub]
	VaultID      = uid.UUID[Vault]
	AccountID    = uid.UUID[Account]
	AttemptID    = uid.UUID[Attempt]
	IntentID     = uid.UUID[Intent]
	EventID      = uid.UUID[Event]
	MessageID    = uid.UUID[Message]
	UserID       = uid.UUID[User]
	SessionID    = uid.UUID[Session]
	GenerationID = uid.UUID[Generation]
	RPCSourceID  = uid.UUID[RPCSource]
	InvitationID = uid.UUID[Invitation]
	// RoundID names one backup round of an account. The hub mints it; rounds
	// of one account are ordered by its bytes (Compare), which for a UUIDv7 is
	// the order the hub created them in.
	RoundID = uid.UUID[Round]

	DirectoryRequestID = uid.UUID[DirectoryRequest]
)

// NewSignerID returns a signer-owned UUIDv7 identity.
func NewSignerID() SignerID { return uid.New[Signer]() }

// NewEventID returns a signer-owned UUIDv7 audit-event identity.
func NewEventID() EventID { return uid.New[Event]() }

// NewMessageID returns a signer-owned UUIDv7 outbound relay-message identity.
func NewMessageID() MessageID { return uid.New[Message]() }

// NewRPCSourceID returns a signer-owned UUIDv7 RPC-source identity.
func NewRPCSourceID() RPCSourceID { return uid.New[RPCSource]() }

// NewUserID returns a signer-owned UUIDv7 local-user identity.
func NewUserID() UserID { return uid.New[User]() }

// NewSessionID returns a signer-owned UUIDv7 session identity.
func NewSessionID() SessionID { return uid.New[Session]() }

// NewGenerationID returns a signer-owned UUIDv7 TOTP-generation identity.
func NewGenerationID() GenerationID { return uid.New[Generation]() }

// NewInvitationID returns a signer-owned UUIDv7 identity for the invitation to
// a later version of a vault. The invitation to a vault's first version keeps
// the vault's own identifier.
func NewInvitationID() InvitationID { return uid.New[Invitation]() }

// There is deliberately no NewVaultID or NewAccountID: both identifiers are
// minted inside vks-core artifacts (a VaultManifest names its own vault, an
// AccountManifest names its own account), so this signer only ever adopts
// them from the uuid.UUID those artifacts carry.
