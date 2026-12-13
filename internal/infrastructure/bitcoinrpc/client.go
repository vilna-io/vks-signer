package bitcoinrpc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
)

const (
	maxResponseBytes  = 1 << 20
	satoshiDecimals   = 8
	satoshiPerBitcoin = 100000000
	maxBitcoin        = 21000000
	maxSatoshi        = maxBitcoin * satoshiPerBitcoin
)

var errInvalidEnvelope = errors.New("invalid RPC envelope")

// Client has no source selection, cache, retry or approval capability.
type Client struct {
	http    *http.Client
	timeout time.Duration
}

func New(timeout time.Duration) *Client {
	return &Client{timeout: timeout, http: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}
type response struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// UnmarshalJSON rejects duplicate envelope fields; unknown additive fields are ignored.
func (r *response) UnmarshalJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return werr.Wrap(errInvalidEnvelope)
	}
	err = r.readFields(decoder)
	if err != nil {
		return err
	}
	_, err = decoder.Token()
	if err != nil {
		return werr.Wrap(errInvalidEnvelope)
	}

	return nil
}

func (r *response) readFields(decoder *json.Decoder) error {
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return werr.Wrap(errInvalidEnvelope)
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return werr.Wrap(errInvalidEnvelope)
		}
		seen[key] = true
		var value json.RawMessage
		err = decoder.Decode(&value)
		if err != nil {
			return werr.Wrap(errInvalidEnvelope)
		}
		switch key {
		case "id":
			r.ID = value
		case "result":
			r.Result = value
		case "error":
			r.Error = value
		default: // Additive protocol fields do not affect ID/result/error matching.
		}
	}

	return nil
}

func failed(count int, reason tc.Reason) []tc.Result {
	out := make([]tc.Result, count)
	for i := range out {
		out[i] = tc.Unavailable(reason)
	}

	return out
}

func (c *Client) Lookup(
	parent context.Context,
	config rpcsource.Config,
	chain string,
	inputs []tc.Outpoint,
) []tc.Result {
	if len(inputs) == 0 {
		return []tc.Result{}
	}
	if c.timeout <= 0 {
		return failed(len(inputs), tc.ReasonTimeout)
	}
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	reason := c.checkNetwork(ctx, config, chain)
	if reason != "" {
		return failed(len(inputs), reason)
	}
	batch := make([]request, len(inputs))
	for i, input := range inputs {
		batch[i] = request{JSONRPC: "2.0", ID: i + 1, Method: "gettxout", Params: []any{input.TxID, input.Vout, true}}
	}
	raw, reason := c.call(ctx, config, batch)
	if reason != "" {
		return failed(len(inputs), reason)
	}

	return decodeBatch(raw, len(inputs))
}

func (c *Client) checkNetwork(ctx context.Context, config rpcsource.Config, chain string) tc.Reason {
	raw, reason := c.call(ctx, config, request{JSONRPC: "2.0", ID: 0, Method: "getblockhash", Params: []any{0}})
	if reason != "" {
		return reason
	}
	var genesis response
	err := json.Unmarshal(raw, &genesis)
	if err != nil {
		return tc.ReasonInvalidResponse
	}
	if !matchingID(genesis.ID, 0) || !validEnvelope(genesis) {
		return tc.ReasonInvalidResponse
	}
	if rpcFailed(genesis) {
		return tc.ReasonRPCError
	}
	var hash string
	err = json.Unmarshal(genesis.Result, &hash)
	if err != nil {
		return tc.ReasonInvalidResponse
	}
	if !validHash(hash) {
		return tc.ReasonInvalidResponse
	}
	if chain != "bip122:"+hash[:32] {
		return tc.ReasonWrongNetwork
	}

	return ""
}

func decodeBatch(raw []byte, count int) []tc.Result {
	var replies []response
	err := json.Unmarshal(raw, &replies)
	if err != nil {
		return failed(count, tc.ReasonInvalidResponse)
	}
	if len(replies) != count {
		return failed(count, tc.ReasonInvalidResponse)
	}
	out := make([]tc.Result, count)
	seen := make([]bool, count)
	for _, reply := range replies {
		id, parseErr := strconv.Atoi(string(reply.ID))
		if parseErr != nil || id < 1 || id > count {
			return failed(count, tc.ReasonInvalidResponse)
		}
		if seen[id-1] || !validEnvelope(reply) {
			return failed(count, tc.ReasonInvalidResponse)
		}
		seen[id-1] = true
		out[id-1] = prevoutResult(reply)
	}

	return out
}

func prevoutResult(reply response) tc.Result {
	if rpcFailed(reply) {
		return tc.Unavailable(tc.ReasonRPCError)
	}
	if bytes.Equal(bytes.TrimSpace(reply.Result), []byte("null")) {
		return tc.Result{Status: "not_found", Reason: "", Amount: "", ScriptPubKey: "", BestBlockHash: ""}
	}
	// Bitcoin Core's external scriptPubKey spelling is not an internal DTO naming convention.
	var fields map[string]json.RawMessage
	err := json.Unmarshal(reply.Result, &fields)
	if err != nil {
		return tc.Unavailable(tc.ReasonInvalidResponse)
	}
	var bestBlock string
	err = json.Unmarshal(fields["bestblock"], &bestBlock)
	if err != nil {
		return tc.Unavailable(tc.ReasonInvalidResponse)
	}
	script, valid := prevoutScript(fields["scriptPubKey"])
	if !valid || !validHash(bestBlock) {
		return tc.Unavailable(tc.ReasonInvalidResponse)
	}
	amount, valid := satoshi(fields["value"])
	if !valid {
		return tc.Unavailable(tc.ReasonInvalidResponse)
	}

	return tc.Result{Status: "available", Reason: "", Amount: amount, ScriptPubKey: script, BestBlockHash: bestBlock}
}

func prevoutScript(raw json.RawMessage) (string, bool) {
	var fields map[string]json.RawMessage
	err := json.Unmarshal(raw, &fields)
	if err != nil {
		return "", false
	}
	var script string
	err = json.Unmarshal(fields["hex"], &script)
	if err != nil {
		return "", false
	}

	return script, validHex(script)
}

func matchingID(raw json.RawMessage, want int) bool {
	return string(bytes.TrimSpace(raw)) == strconv.Itoa(want)
}
func rpcFailed(reply response) bool {
	return len(reply.Error) > 0 && !bytes.Equal(bytes.TrimSpace(reply.Error), []byte("null"))
}
func validEnvelope(reply response) bool {
	if !rpcFailed(reply) {
		return len(reply.Result) > 0
	}
	var problem struct {
		Code    *int    `json:"code"`
		Message *string `json:"message"`
	}
	err := json.Unmarshal(reply.Error, &problem)
	if err != nil {
		return false
	}

	return problem.Code != nil && problem.Message != nil &&
		(len(reply.Result) == 0 || bytes.Equal(bytes.TrimSpace(reply.Result), []byte("null")))
}

// call answers a stable reason and never the transport error. Kept on purpose
// (leak path): the endpoint and headers are the customer's own RPC credentials,
// usable from any host, and net/http repeats the endpoint's path and query in the
// error; the reason is what the transaction-context answer carries to the API
// caller, and the process log would otherwise carry the credential to its readers.
// TestTransportFailureCarriesNoEndpoint pins the absence.
func (c *Client) call(ctx context.Context, config rpcsource.Config, payload any) ([]byte, tc.Reason) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, tc.ReasonInvalidResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, config.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, tc.ReasonUnreachable
	}
	for name, value := range config.Headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, transportReason(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, tc.ReasonRPCError
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, transportReason(ctx, err)
	}
	if len(raw) > maxResponseBytes {
		return nil, tc.ReasonInvalidResponse
	}

	return raw, ""
}

func transportReason(ctx context.Context, err error) tc.Reason {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return tc.ReasonTimeout
	}

	return tc.ReasonUnreachable
}
func validHash(value string) bool { return len(value) == 64 && validHex(value) }
func validHex(value string) bool {
	if value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)

	return err == nil
}
func decimalDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return false
		}
	}

	return true
}

// satoshi parses Bitcoin Core's fixed decimal amounts without float64 or rounding.
func satoshi(raw json.RawMessage) (string, bool) {
	wholeText, fraction, hasFraction := strings.Cut(string(raw), ".")
	if !decimalDigits(wholeText) {
		return "", false
	}
	if hasFraction && !decimalDigits(fraction) {
		return "", false
	}
	if len(fraction) > satoshiDecimals {
		return "", false
	}
	whole, err := strconv.ParseUint(wholeText, 10, 64)
	if err != nil || whole > maxBitcoin {
		return "", false
	}
	fraction += strings.Repeat("0", satoshiDecimals-len(fraction))
	fractionalValue, err := strconv.ParseUint(fraction, 10, 64)
	if err != nil {
		return "", false
	}
	value := whole*satoshiPerBitcoin + fractionalValue
	if value > maxSatoshi {
		return "", false
	}

	return strconv.FormatUint(value, 10), true
}
