package signer_test

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/signer"
)

func TestSigningInputsRemainDistinctTypes(t *testing.T) {
	t.Parallel()

	types := []reflect.Type{
		reflect.TypeFor[signer.EnrollmentChallengeCanonical](),
		reflect.TypeFor[signer.VaultDecisionCanonical](),
		reflect.TypeFor[signer.TransactionDecisionCanonical](),
		reflect.TypeFor[signer.SessionHelloCanonical](),
	}
	for i, left := range types {
		for j, right := range types {
			if i != j {
				require.NotEqual(t, left, right)
			}
		}
	}
}
