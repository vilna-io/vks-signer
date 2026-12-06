package ids

import "github.com/gokern/uid"

type (
	signerKind     struct{}
	hubKind        struct{}
	vaultKind      struct{}
	accountKind    struct{}
	attemptKind    struct{}
	intentKind     struct{}
	eventKind      struct{}
	messageKind    struct{}
	userKind       struct{}
	sessionKind    struct{}
	generationKind struct{}
	rpcSourceKind  struct{}
)

// Product-defined identifiers. The phantom marker makes every alias a
// distinct instantiated type, so the compiler rejects (for example) an
// AccountID passed where an AttemptID is required. A value received as a
// uuid.UUID at a storage, protocol or transport boundary is adopted with a
// conversion such as AccountID(value); UUID() converts back.
type (
	SignerID     = uid.UUID[signerKind]
	HubID        = uid.UUID[hubKind]
	VaultID      = uid.UUID[vaultKind]
	AccountID    = uid.UUID[accountKind]
	AttemptID    = uid.UUID[attemptKind]
	IntentID     = uid.UUID[intentKind]
	EventID      = uid.UUID[eventKind]
	MessageID    = uid.UUID[messageKind]
	UserID       = uid.UUID[userKind]
	SessionID    = uid.UUID[sessionKind]
	GenerationID = uid.UUID[generationKind]
	RPCSourceID  = uid.UUID[rpcSourceKind]
)

// NewSignerID returns a signer-owned UUIDv7 identity.
func NewSignerID() SignerID { return uid.New[signerKind]() }

// NewEventID returns a signer-owned UUIDv7 audit-event identity.
func NewEventID() EventID { return uid.New[eventKind]() }

// NewMessageID returns a signer-owned UUIDv7 outbound relay-message identity.
func NewMessageID() MessageID { return uid.New[messageKind]() }

// NewRPCSourceID returns a signer-owned UUIDv7 RPC-source identity.
func NewRPCSourceID() RPCSourceID { return uid.New[rpcSourceKind]() }

// NewUserID returns a signer-owned UUIDv7 local-user identity.
func NewUserID() UserID { return uid.New[userKind]() }

// NewSessionID returns a signer-owned UUIDv7 session identity.
func NewSessionID() SessionID { return uid.New[sessionKind]() }

// NewGenerationID returns a signer-owned UUIDv7 TOTP-generation identity.
func NewGenerationID() GenerationID { return uid.New[generationKind]() }

// There is deliberately no NewVaultID or NewAccountID: both identifiers are
// minted inside vks-core artifacts (a VaultManifest names its own vault, an
// AccountManifest names its own account), so this signer only ever adopts
// them from the uuid.UUID those artifacts carry.
