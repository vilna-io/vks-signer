package relaytest

import (
	"testing"

	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// HubFramePayloads is every payload field of the contract's hub frame, read
// from the contract's own descriptor rather than from a list kept here.
func HubFramePayloads(t *testing.T) []protoreflect.FieldDescriptor {
	t.Helper()

	oneof := (&relayv1.HubFrame{}).ProtoReflect().Descriptor().Oneofs().ByName("payload")
	require.NotNil(t, oneof, "the hub frame has no payload in this contract")

	fields := make([]protoreflect.FieldDescriptor, 0, oneof.Fields().Len())
	for i := range oneof.Fields().Len() {
		fields = append(fields, oneof.Fields().Get(i))
	}

	return fields
}

// HubFramePayload is the payload field of the hub frame with the given name.
func HubFramePayload(t *testing.T, name protoreflect.Name) protoreflect.FieldDescriptor {
	t.Helper()

	field := (&relayv1.HubFrame{}).ProtoReflect().Descriptor().Fields().ByName(name)
	require.NotNil(t, field, "the contract's hub frame has no payload %s", name)

	return field
}

// EmptyPayload is a hub frame whose payload is field, set with nothing in it.
func EmptyPayload(t *testing.T, field protoreflect.FieldDescriptor) *relayv1.HubFrame {
	t.Helper()

	wire := &relayv1.HubFrame{}
	message := wire.ProtoReflect()
	message.Set(field, protoreflect.ValueOfMessage(message.NewField(field).Message()))
	require.Equal(t, field.Number(), message.WhichOneof(field.ContainingOneof()).Number())

	return wire
}

// RuleBreakingPayload is a hub frame whose payload is field with every
// singular bytes field three bytes long: no identifier, key, signature or
// digest the contract declares has that length, so the frame breaks the
// contract's validation rules while every field is present.
func RuleBreakingPayload(t *testing.T, field protoreflect.FieldDescriptor) *relayv1.HubFrame {
	t.Helper()

	wire := EmptyPayload(t, field)
	payload := wire.ProtoReflect().Mutable(field).Message()

	fields := payload.Descriptor().Fields()
	for i := range fields.Len() {
		inner := fields.Get(i)
		if inner.Kind() == protoreflect.BytesKind && inner.Cardinality() != protoreflect.Repeated {
			payload.Set(inner, protoreflect.ValueOfBytes([]byte{1, 2, 3}))
		}
	}

	return wire
}
