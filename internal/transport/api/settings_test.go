package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The settings resource carries the two levers the manager owns before this
// signer pairs with a Hub: the name it announces and the ceiling on its
// accounts. What these tests pin is the partial-update contract at the
// boundary — a read answers the stored row or the 404 of a row never written,
// a write carries exactly the fields present, and the domain's own rules
// surface as the operation's 400 rather than as a default 500.

func TestGetSettingsAnswersNotFoundUntilSomethingIsWritten(t *testing.T) {
	t.Parallel()

	_, client := newServerAndClient(t, &deps{})

	answer, err := client.GetSettings(t.Context(), oas.GetSettingsParams{})
	require.NoError(t, err)

	problem, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusNotFound, problem.Status)
	require.Equal(t, "request.not_found", problem.Code)
}

func TestGetSettingsMapsTheStoredRow(t *testing.T) {
	t.Parallel()

	updatedAt := time.Unix(1_700_000_600, 0).UTC()
	settings := &stubSettings{value: &domainsettings.Settings{
		Name:        "signer-01",
		MaxAccounts: 1000,
		UpdatedAt:   updatedAt,
	}}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.GetSettings(t.Context(), oas.GetSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, "signer-01", got.Item.Name.Value)
	require.Equal(t, int64(1000), got.Item.MaxAccounts)
	require.Equal(t, updatedAt, got.Item.UpdatedAt)
}

// A settings row can exist without a name: a PUT carrying only max_accounts
// creates nameless settings, and pairing begin — not this read — is where the
// missing name is refused. The read answers the row with the name absent.
func TestGetSettingsLeavesANamelessRowWithoutTheName(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{
		MaxAccounts: 500,
		UpdatedAt:   time.Unix(1_700_000_600, 0).UTC(),
	}}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.GetSettings(t.Context(), oas.GetSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.False(t, got.Item.Name.Set, "a nameless row must not render a name")
	require.Equal(t, int64(500), got.Item.MaxAccounts)
}

func TestUpdateSettingsCarriesTheRawNameAndAnswersWithTheStoredRow(t *testing.T) {
	t.Parallel()

	updatedAt := time.Unix(1_700_000_700, 0).UTC()
	settings := &stubSettings{value: &domainsettings.Settings{
		Name:        "signer-01",
		MaxAccounts: 1000,
		UpdatedAt:   updatedAt,
	}}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.UpdateSettings(t.Context(),
		&oas.UpdateSettingsRequest{Name: oas.NewOptString("signer-01")}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, []string{"signer-01"}, settings.written,
		"the raw name crosses this boundary untouched; the domain owns the rules")
	require.Empty(t, settings.maxWritten, "a name-only write must not touch max_accounts")
	require.Equal(t, "signer-01", got.Item.Name.Value)
	require.Equal(t, int64(1000), got.Item.MaxAccounts)
	require.Equal(t, updatedAt, got.Item.UpdatedAt)
}

// The partial update is partial in both directions: a body carrying only
// max_accounts writes only max_accounts, and leaves whatever name the row
// carries alone.
func TestUpdateSettingsWritesMaxAccountsAlone(t *testing.T) {
	t.Parallel()

	updatedAt := time.Unix(1_700_000_800, 0).UTC()
	settings := &stubSettings{value: &domainsettings.Settings{
		MaxAccounts: 500,
		UpdatedAt:   updatedAt,
	}}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.UpdateSettings(t.Context(),
		&oas.UpdateSettingsRequest{MaxAccounts: oas.NewOptInt64(500)}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, []int{500}, settings.maxWritten)
	require.Empty(t, settings.written, "a max_accounts-only write must not touch the name")
	require.False(t, got.Item.Name.Set)
	require.Equal(t, int64(500), got.Item.MaxAccounts)
	require.Equal(t, updatedAt, got.Item.UpdatedAt)
}

func TestUpdateSettingsWritesBothFieldsWhenBothArePresent(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{
		Name:        "signer-02",
		MaxAccounts: 750,
		UpdatedAt:   time.Unix(1_700_000_900, 0).UTC(),
	}}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.UpdateSettings(t.Context(), &oas.UpdateSettingsRequest{
		Name:        oas.NewOptString("signer-02"),
		MaxAccounts: oas.NewOptInt64(750),
	}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, []string{"signer-02"}, settings.written)
	require.Equal(t, []int{750}, settings.maxWritten)
	require.Equal(t, "signer-02", got.Item.Name.Value)
	require.Equal(t, int64(750), got.Item.MaxAccounts)
}

// The contract declares the empty object invalid (minProperties: 1), and the
// generated decoder enforces it: the refusal is the boundary's fixed 400,
// derived from nothing the caller sent, and nothing is asked of the service.
func TestUpdateSettingsRefusesAnEmptyBodyWithoutWritingAnything(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{MaxAccounts: 1000}}
	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.UpdateSettings(t.Context(), &oas.UpdateSettingsRequest{}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	problem, ok := answer.(*oas.InvalidRequestProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusBadRequest, problem.Status)
	require.Equal(t, "request.invalid", problem.Code)
	require.Empty(t, problem.Fields, "the transport's fixed decode refusal carries no field entries")
	require.Empty(t, settings.written)
	require.Empty(t, settings.maxWritten)
}

// The bounds live in the contract's own schema, so the generated decoder
// refuses them before a handler runs: nothing is written, and the refusal
// NAMES the field the manager must fix while saying nothing about the value
// that broke it.
//
// The field entry is what makes the answer actionable. The schema's bounds
// equal the domain's, so the validator refuses first on every real request and
// the field-bearing arm inside the handler is unreachable from one; without
// these names a manager sending max_accounts: 0 is told only "the request
// could not be decoded".
func TestUpdateSettingsBoundsAreTheContractOwnsAndNameTheirField(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body  string
		field string
	}{
		"max_accounts below the minimum": {body: `{"max_accounts":0}`, field: "max_accounts"},
		"an empty name":                  {body: `{"name":""}`, field: "name"},
		"a name past its maximum length": {body: `{"name":"` + stringOf(65) + `"}`, field: "name"},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settings := &stubSettings{value: &domainsettings.Settings{MaxAccounts: 1000}}
			server := newTestServer(t, &deps{settings: settings})

			got := do(t, server, http.MethodPut, "/v1/settings", "application/json", testCase.body)

			require.Equal(t, http.StatusBadRequest, got.status)
			require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
			require.Contains(t, got.body, `"code":"request.invalid"`)
			require.Contains(t, got.body, `"name":"`+testCase.field+`"`,
				"the refusal does not name the field the manager must fix")
			require.NotContains(t, got.body, "minimum",
				"the refusal reflected the contract's bound back at the caller")
			require.Empty(t, settings.written)
			require.Empty(t, settings.maxWritten)
		})
	}
}

// The boundary NAMES fields only when the validator named them. A body whose
// value is of the wrong type never reaches validation — the JSON decoder
// refuses it first — so the answer is the fixed 400 with no field entries at
// all, rather than a guess about which field the caller meant.
func TestUpdateSettingsAnswersAWrongTypeWithoutInventingAField(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{MaxAccounts: 1000}}
	server := newTestServer(t, &deps{settings: settings})

	got := do(t, server, http.MethodPut, "/v1/settings", "application/json", `{"max_accounts":"many"}`)

	require.Equal(t, http.StatusBadRequest, got.status)
	require.Contains(t, got.body, `"code":"request.invalid"`)
	require.NotContains(t, got.body, `"fields"`, "a decode refusal invented a field entry")
	require.NotContains(t, got.body, "many", "the refusal reflected the caller's own value back at it")
	require.Empty(t, settings.written)
	require.Empty(t, settings.maxWritten)
}

// A query parameter the decoder refuses names the PARAMETER, on the same rule
// and with the same fixed reason: an unknown enum value is a field a client can
// fix, and "the request could not be decoded" does not say which one.
func TestAnUnknownSortValueNamesTheParameterItRefused(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{})

	got := do(t, server, http.MethodGet, "/v1/vaults?sort=nonsense", "", "")

	require.Equal(t, http.StatusBadRequest, got.status)
	require.Contains(t, got.body, `"code":"request.invalid"`)
	require.Contains(t, got.body, `"name":"sort"`)
	require.NotContains(t, got.body, "nonsense",
		"the refusal reflected the caller's own value back at it")
}

// The positive control of the lower bound: the value AT it is accepted, so
// the refusal above is a bound rather than an off-by-one that would refuse a
// legal ceiling.
func TestUpdateSettingsAcceptsTheLowerBound(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{MaxAccounts: 1000}}
	server := newTestServer(t, &deps{settings: settings})

	got := do(t, server, http.MethodPut, "/v1/settings", "application/json", `{"max_accounts":1}`)

	require.Equal(t, http.StatusOK, got.status, got.body)
	require.Equal(t, []int{1}, settings.maxWritten)
}

// A signer may hold up to a million accounts: the contract's upper bound is
// accepted by the request validator and by the domain alike, and written.
func TestSettingsAcceptAMillionAccounts(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{MaxAccounts: 1000}}
	server := newTestServer(t, &deps{settings: settings})

	got := do(t, server, http.MethodPut, "/v1/settings", "application/json", `{"max_accounts":1000000}`)

	require.Equal(t, http.StatusOK, got.status, got.body)
	require.Equal(t, []int{1_000_000}, settings.maxWritten)
}

// One account more than a million is the contract's 400, naming the field,
// and nothing is written.
func TestSettingsRefuseOneMoreThanAMillion(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{MaxAccounts: 1000}}
	server := newTestServer(t, &deps{settings: settings})

	got := do(t, server, http.MethodPut, "/v1/settings", "application/json", `{"max_accounts":1000001}`)

	require.Equal(t, http.StatusBadRequest, got.status)
	require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
	require.Contains(t, got.body, `"code":"request.invalid"`)
	require.Contains(t, got.body, `"name":"max_accounts"`)
	require.NotContains(t, got.body, "1000001", "the refusal reflected the caller's own value back at it")
	require.Empty(t, settings.maxWritten)
}

func stringOf(length int) string {
	value := make([]byte, length)

	for i := range value {
		value[i] = 'x'
	}

	return string(value)
}

func TestUpdateSettingsAnswersTheNameRuleRefusal(t *testing.T) {
	t.Parallel()

	// The domain's ParseName raises the sentinel the transport matches; the
	// rule it broke travels as a WithParam reason, which no problem body
	// renders — the detail is the sentinel's curated sentence.
	refusal := werr.Wrapf(
		errorz.SignerNameInvalid.WithParam(errorz.ParamReason, "control characters"),
		"parsing the signer name",
	)
	settings := &stubSettings{writeErr: refusal}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.UpdateSettings(t.Context(),
		&oas.UpdateSettingsRequest{Name: oas.NewOptString("bad\x00name")}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	problem, ok := answer.(*oas.InvalidRequestProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusBadRequest, problem.Status)
	require.Equal(t, "signer.name_invalid", problem.Code)
	require.Equal(t, "the signer name does not satisfy the naming rules", problem.Detail,
		"the problem carries the sentinel's curated detail, not the error chain's own spelling")
}

// The range the storage CHECK would enforce is the domain's own refusal, and
// the field entry names the axis the manager must fix — the sentinel's detail
// alone says "settings", which is not actionable enough to act on.
func TestUpdateSettingsAnswersTheRangeRefusalWithTheFieldNamed(t *testing.T) {
	t.Parallel()

	refusal := werr.Wrapf(errorz.SignerSettingsInvalid, "writing the ceiling")
	settings := &stubSettings{maxErr: refusal, value: &domainsettings.Settings{MaxAccounts: 1000}}

	_, client := newServerAndClient(t, &deps{settings: settings})

	answer, err := client.UpdateSettings(t.Context(),
		&oas.UpdateSettingsRequest{MaxAccounts: oas.NewOptInt64(500)}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	problem, ok := answer.(*oas.InvalidRequestProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusBadRequest, problem.Status)
	require.Equal(t, "signer.settings_invalid", problem.Code)
	require.Equal(t, "the settings value is outside its accepted range", problem.Detail)
	require.Len(t, problem.Fields, 1)
	require.Equal(t, "max_accounts", problem.Fields[0].Name)
	require.NotEmpty(t, problem.Fields[0].Reason)
}

// Status is where the two halves of the settings row meet the manager: the
// name this signer announced and what the Hub answered about it. The unnamed
// state is spelled the way the contract describes it — an empty name and the
// neutral unknown — not as a missing resource, because Status must answer
// before anything else exists.
func TestStatusProjectsTheNameAndTheHubsAnswer(t *testing.T) {
	t.Parallel()

	settings := &stubSettings{value: &domainsettings.Settings{
		Name:          "signer-01",
		HubName:       "Signer-01",
		HubNameStatus: domainsettings.HubNameStatusConflict,
	}}
	server := newTestServer(t, &deps{settings: settings})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)

	status := decodeStatus(t, got.body).Item
	require.Equal(t, "signer-01", status.Name)
	require.Equal(t, "Signer-01", status.HubName)
	require.Equal(t, "conflict", status.HubNameStatus)
}

func TestStatusSpellsTheUnnamedStateAsEmptyAndUnknown(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)

	status := decodeStatus(t, got.body).Item
	require.Empty(t, status.Name)
	require.Empty(t, status.HubName)
	require.Equal(t, "unknown", status.HubNameStatus)
}
