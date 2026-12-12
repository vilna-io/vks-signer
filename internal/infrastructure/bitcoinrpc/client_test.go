//nolint:testpackage // exercises the unexported satoshi amount parser and the maxResponseBytes bound, which the exported Lookup folds into a generic invalid-response reason.
package bitcoinrpc

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
)

const genesis = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

type batchCall struct {
	ID     int               `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

func writeRPCResponse(t *testing.T, writer http.ResponseWriter, body string) {
	t.Helper()
	_, err := writer.Write([]byte(body))
	assert.NoError(t, err)
}
func readRPCCall(t *testing.T, request *http.Request) json.RawMessage {
	t.Helper()
	var raw json.RawMessage
	err := json.NewDecoder(request.Body).Decode(&raw)
	if !assert.NoError(t, err) {
		return nil
	}

	return raw
}
func TestCheckedBatchExactSatoshiNullAndRPCError(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		raw := readRPCCall(t, request)
		if len(raw) == 0 {
			return
		}
		if raw[0] != '[' {
			writeRPCResponse(t, writer, fmt.Sprintf(`{"id":0,"result":%q,"error":null}`, genesis))

			return
		}
		var calls []batchCall
		err := json.Unmarshal(raw, &calls)
		if !assert.NoError(t, err) {
			return
		}
		for _, call := range calls {
			assert.Equal(t, "gettxout", call.Method)
			if !assert.Len(t, call.Params, 3) {
				return
			}
			assert.Equal(t, "true", string(call.Params[2]))
		}
		writeRPCResponse(
			t,
			writer,
			fmt.Sprintf(
				`[{"id":3,"error":{"code":-1,"message":"secret"},"result":null},{"id":2,"result":null,"error":null},{"id":1,"result":{"bestblock":%q,"value":0.00000001,"scriptPubKey":{"hex":"0014"}},"error":null}]`,
				genesis,
			),
		)
	}))
	defer server.Close()
	got := New(
		time.Second,
	).Lookup(t.Context(), rpcsource.Config{Endpoint: server.URL}, "bip122:"+genesis[:32], []tc.Outpoint{{}, {}, {}})
	require.Equal(t, "1", got[0].Amount)
	require.Equal(t, "available", got[0].Status)
	require.Equal(t, "not_found", got[1].Status)
	require.Equal(t, tc.ReasonRPCError, got[2].Reason)
}
func TestWrongNetworkStopsBeforeInputQuery(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeRPCResponse(t, writer, fmt.Sprintf(`{"id":0,"result":%q,"error":null}`, strings.Repeat("a", 64)))
	}))
	defer server.Close()
	got := New(
		time.Second,
	).Lookup(t.Context(), rpcsource.Config{Endpoint: server.URL}, "bip122:"+genesis[:32], []tc.Outpoint{{}})
	require.Equal(t, int32(1), calls.Load())
	require.Equal(t, tc.ReasonWrongNetwork, got[0].Reason)
}
func TestBatchCorruptionDoesNotFabricateNull(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`[{"id":1,"result":null},{"id":1,"result":null}]`, `[{"id":1,"result":null}]`,
		`[{"id":1,"result":null},{"id":3,"result":null}]`,
		`[{"id":7,"id":1,"result":null},{"id":2,"result":null}]`, `[{"id":1},{"id":2,"result":null}]`,
	} {
		t.Run(body, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				raw := readRPCCall(t, request)
				if len(raw) == 0 {
					return
				}
				if raw[0] == '[' {
					writeRPCResponse(t, writer, body)
				} else {
					writeRPCResponse(t, writer, fmt.Sprintf(`{"id":0,"result":%q}`, genesis))
				}
			}))
			defer server.Close()
			got := New(
				time.Second,
			).Lookup(t.Context(), rpcsource.Config{Endpoint: server.URL}, "bip122:"+genesis[:32], []tc.Outpoint{{}, {}})
			for _, result := range got {
				require.Equal(t, tc.ReasonInvalidResponse, result.Reason)
			}
		})
	}
}
func TestExactSatoshiParsing(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{"0": "0", "1.00000001": "100000001", "21000000.00000000": "2100000000000000", "0.00000001": "1"} {
		got, valid := satoshi(json.RawMessage(text))
		require.True(t, valid)
		require.Equal(t, want, got)
	}
	for _, text := range []string{"0.000000001", "-1", "1e-8", `"1"`, "21000000.00000001"} {
		_, valid := satoshi(json.RawMessage(text))
		require.False(t, valid)
	}
}
func TestTimeoutRedirectAndOversizeAreSanitized(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"timeout", "redirect", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			// Closed once the client call has returned, which is what lets the
			// "timeout" handler finish and the server close.
			clientDone := make(chan struct{})
			var targetCalls atomic.Int32
			target := httptest.NewServer(
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalls.Add(1) }),
			)
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch mode {
				case "timeout":
					// Held until the client gives up, so the outcome does not depend
					// on how long the handler would have taken.
					<-clientDone
				case "redirect":
					http.Redirect(writer, request, target.URL, http.StatusFound)
				case "oversize":
					// The client deliberately stops reading this response after its byte bound.
					_, _ = writer.Write([]byte(strings.Repeat("s", maxResponseBytes+1)))
				default:
					t.Errorf("unknown test mode %q", mode)
				}
			}))
			defer server.Close()
			// Only the timeout case wants the client's deadline to fire; the others
			// finish at once, and a bound a loaded machine cannot reach keeps their
			// outcome their own.
			timeout := time.Minute
			expected := tc.ReasonInvalidResponse
			if mode == "timeout" {
				timeout = 10 * time.Millisecond
				expected = tc.ReasonTimeout
			}
			if mode == "redirect" {
				expected = tc.ReasonRPCError
			}
			got := New(
				timeout,
			).Lookup(t.Context(), rpcsource.Config{Endpoint: server.URL}, "bip122:"+genesis[:32], []tc.Outpoint{{}})
			close(clientDone)
			require.Equal(t, "unavailable", got[0].Status)
			require.Zero(t, targetCalls.Load())
			require.Equal(t, expected, got[0].Reason)
		})
	}
}
func TestUnreachableSourceReturnsOnlyStableReason(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	endpoint := server.URL
	server.Close()
	got := New(time.Second).Lookup(t.Context(), rpcsource.Config{Endpoint: endpoint + "/private?secret=credential",
		Headers: map[string]string{"Authorization": "secret"}}, "bip122:"+genesis[:32], []tc.Outpoint{{}})
	require.Len(t, got, 1)
	require.Equal(t, "unavailable", got[0].Status)
	require.Equal(t, tc.ReasonUnreachable, got[0].Reason)
}

// A transport failure is answered as a reason and nothing else: the endpoint, which
// carries the node's credentials in its userinfo, never reaches a result a caller
// could log or report.
func TestTransportFailureCarriesNoEndpoint(t *testing.T) {
	t.Parallel()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	endpoint := "http://NODE_USER_SENTINEL:NODE_PASSWORD_SENTINEL@" + address + "/wallet_PATH_SENTINEL"

	got := New(
		time.Second,
	).Lookup(t.Context(), rpcsource.Config{Endpoint: endpoint}, "bip122:"+genesis[:32], []tc.Outpoint{{}})

	require.Len(t, got, 1)

	rendered := fmt.Sprintf("%+v", got)
	for _, sentinel := range []string{"NODE_USER_SENTINEL", "NODE_PASSWORD_SENTINEL", "PATH_SENTINEL", address} {
		require.NotContains(t, rendered, sentinel)
	}
}
