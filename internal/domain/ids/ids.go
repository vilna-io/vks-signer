package ids

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// typedUUID gives each phantom marker a compiler-distinct UUID-backed type.
// Domain and application packages use the aliases below; only storage,
// protocol and transport boundaries convert through UUID or the named parse
// functions.
type typedUUID[T any] uuid.UUID

type (
	signerIDKind     struct{}
	hubIDKind        struct{}
	vaultIDKind      struct{}
	accountIDKind    struct{}
	attemptIDKind    struct{}
	intentIDKind     struct{}
	eventIDKind      struct{}
	messageIDKind    struct{}
	userIDKind       struct{}
	sessionIDKind    struct{}
	generationIDKind struct{}
	rpcSourceIDKind  struct{}
)

// Product-defined identifiers. The phantom marker makes every alias a
// distinct instantiated type, so the compiler rejects (for example) an
// AccountID passed where an AttemptID is required.
type (
	SignerID     = typedUUID[signerIDKind]
	HubID        = typedUUID[hubIDKind]
	VaultID      = typedUUID[vaultIDKind]
	AccountID    = typedUUID[accountIDKind]
	AttemptID    = typedUUID[attemptIDKind]
	IntentID     = typedUUID[intentIDKind]
	EventID      = typedUUID[eventIDKind]
	MessageID    = typedUUID[messageIDKind]
	UserID       = typedUUID[userIDKind]
	SessionID    = typedUUID[sessionIDKind]
	GenerationID = typedUUID[generationIDKind]
	RPCSourceID  = typedUUID[rpcSourceIDKind]
)

// NewSignerID returns a signer-owned UUIDv7 identity.
func NewSignerID() (SignerID, error) { return newV7[signerIDKind]() }

// NewEventID returns a signer-owned UUIDv7 audit-event identity.
func NewEventID() (EventID, error) { return newV7[eventIDKind]() }

// NewMessageID returns a signer-owned UUIDv7 outbound relay-message identity.
func NewMessageID() (MessageID, error) { return newV7[messageIDKind]() }

func NewRPCSourceID() (RPCSourceID, error)            { return newV7[rpcSourceIDKind]() }
func RPCSourceIDFromUUID(value uuid.UUID) RPCSourceID { return RPCSourceID(value) }

// There is deliberately no NewVaultID or NewAccountID: both identifiers are
// minted inside vks-core artifacts (a VaultManifest names its own vault, an
// AccountManifest names its own account), so this signer only ever adopts
// them through the FromUUID boundary below.

func newV7[T any]() (typedUUID[T], error) {
	id, err := uuid.NewV7()
	if err != nil {
		return typedUUID[T]{}, fmt.Errorf("generating a UUIDv7: %w: %w", errorz.BackendFailure, err)
	}

	return typedUUID[T](id), nil
}

func SignerIDFromUUID(value uuid.UUID) SignerID   { return SignerID(value) }
func HubIDFromUUID(value uuid.UUID) HubID         { return HubID(value) }
func VaultIDFromUUID(value uuid.UUID) VaultID     { return VaultID(value) }
func AccountIDFromUUID(value uuid.UUID) AccountID { return AccountID(value) }
func AttemptIDFromUUID(value uuid.UUID) AttemptID { return AttemptID(value) }
func IntentIDFromUUID(value uuid.UUID) IntentID   { return IntentID(value) }
func EventIDFromUUID(value uuid.UUID) EventID     { return EventID(value) }
func MessageIDFromUUID(value uuid.UUID) MessageID { return MessageID(value) }

func ParseSignerID(value string) (SignerID, error) { return parseUUID[signerIDKind](value) }

func parseUUID[T any](value string) (typedUUID[T], error) {
	id, err := uuid.Parse(value)
	if err != nil {
		// A parse failure is the request's own text refused, whatever
		// boundary handed it here: request.invalid keeps the 400 the
		// errcodes InvalidArgument used to carry.
		return typedUUID[T]{}, fmt.Errorf("parsing identifier: %w: %w", errorz.RequestInvalid, err)
	}

	return typedUUID[T](id), nil
}

// UUID converts a product identifier at an explicit storage, protocol or
// transport boundary.
func (id typedUUID[T]) UUID() uuid.UUID { return uuid.UUID(id) }

func (id typedUUID[T]) String() string { return id.UUID().String() }

func (id typedUUID[T]) IsZero() bool { return id.UUID() == uuid.Nil }

func (id typedUUID[T]) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *typedUUID[T]) UnmarshalText(text []byte) error {
	parsed, err := parseUUID[T](string(text))
	if err != nil {
		return err
	}

	*id = parsed

	return nil
}

func NewUserID() (UserID, error)                        { return newV7[userIDKind]() }
func NewSessionID() (SessionID, error)                  { return newV7[sessionIDKind]() }
func NewGenerationID() (GenerationID, error)            { return newV7[generationIDKind]() }
func UserIDFromUUID(value uuid.UUID) UserID             { return UserID(value) }
func SessionIDFromUUID(value uuid.UUID) SessionID       { return SessionID(value) }
func GenerationIDFromUUID(value uuid.UUID) GenerationID { return GenerationID(value) }
