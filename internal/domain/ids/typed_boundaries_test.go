package ids_test

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

func TestDomainModelsUseProductIdentifierTypes(t *testing.T) {
	t.Parallel()

	assertFieldType(t, pairing.HubPairing{}, "HubID", ids.HubID{})
	assertFieldType(t, vault.Vault{}, "VaultID", ids.VaultID{})
	assertFieldType(t, account.Account{}, "AccountID", ids.AccountID{})
	assertFieldType(t, account.Account{}, "VaultID", ids.VaultID{})
	assertFieldType(t, account.Epoch{}, "AccountID", ids.AccountID{})
	assertFieldType(t, account.Attempt{}, "AttemptID", ids.AttemptID{})
	assertFieldType(t, account.Attempt{}, "AccountID", ids.AccountID{})
	assertFieldType(t, account.CertificateRow{}, "AccountID", ids.AccountID{})
	assertFieldType(t, account.CertificateRow{}, "VaultID", ids.VaultID{})
	assertFieldType(t, account.Material{}, "AccountID", ids.AccountID{})
	assertFieldType(t, account.Material{}, "AttemptID", ids.AttemptID{})
	assertFieldType(t, transactiondomain.Transaction{}, "IntentID", ids.IntentID{})
	assertFieldType(t, transactiondomain.Transaction{}, "AccountID", ids.AccountID{})
	assertFieldType(t, transactiondomain.Transaction{}, "SigningAttemptID", ids.AttemptID{})
	assertFieldType(t, audit.Event{}, "EventID", ids.EventID{})
	assertFieldType(t, audit.Event{}, "SignerID", ids.SignerID{})
	assertFieldType(t, domainsigner.MaterialBinding{}, "AccountID", ids.AccountID{})
	assertFieldType(t, secret.AAD{}, "SignerID", ids.SignerID{})
	assertFieldType(t, secret.AAD{}, "AccountID", ids.AccountID{})
}

// The application half of the same boundary: what a service is ADDRESSED by.
//
// The domain half above pins the types a row carries, and it is passed by an
// application that takes a bare uuid.UUID at its own door and converts once
// inside — which is where a vault id gets read as an account id and nothing
// tells anybody. What a service's by-id lookup takes, and what its repository
// port takes, are the two places that cannot be allowed to widen.
//
// The lookup is named per service rather than fixed here: all three answer it
// as Find, which turns a miss into the public NotFound sentinel. The NAME is
// the vocabulary's business; what this test pins
// is the argument type, which no rename may widen.
func TestApplicationLookupsUseProductIdentifierTypes(t *testing.T) {
	t.Parallel()

	assertServiceLookupType(t, (*vaultservice.Service)(nil), "Find", ids.VaultID{})
	assertServiceLookupType(t, (*accountservice.Service)(nil), "Find", ids.AccountID{})
	assertServiceLookupType(t, (*transactionservice.Service)(nil), "Find", ids.IntentID{})

	assertInterfaceMethodArgumentType(t, (*vaultservice.Repository)(nil), "GetByVaultID", ids.VaultID{})
	assertInterfaceMethodArgumentType(
		t, (*accountservice.AccountRepository)(nil), "GetByAccountID", ids.AccountID{})
	assertInterfaceMethodArgumentType(
		t, (*transactionservice.Repository)(nil), "GetByIntentID", ids.IntentID{})
}

func assertServiceLookupType(t *testing.T, service any, methodName string, want any) {
	t.Helper()

	method, ok := reflect.TypeOf(service).MethodByName(methodName)
	require.True(t, ok, "%T must declare %s", service, methodName)
	require.Equal(t, 4, method.Type.NumIn(), "management lookup takes receiver, context, principal and identifier")
	require.Equal(t, reflect.TypeFor[auth.Principal](), method.Type.In(2))
	require.Equal(t, reflect.TypeOf(want), method.Type.In(3),
		"%T.%s is addressed by a bare or wrong identifier type", service, methodName)
}

func assertInterfaceMethodArgumentType(t *testing.T, pointer any, methodName string, want any) {
	t.Helper()

	method, ok := reflect.TypeOf(pointer).Elem().MethodByName(methodName)
	require.True(t, ok, "%T must declare method %s", pointer, methodName)
	require.Equal(t, reflect.TypeOf(want), method.Type.In(1),
		"%T.%s is addressed by a bare or wrong identifier type", pointer, methodName)
}

func assertFieldType(t *testing.T, value any, fieldName string, want any) {
	t.Helper()

	field, ok := reflect.TypeOf(value).FieldByName(fieldName)
	require.True(t, ok, "%T must declare field %s", value, fieldName)
	require.Equal(t, reflect.TypeOf(want), field.Type, "%T.%s uses a bare or wrong identifier type", value, fieldName)
}
