package rpcsource

import (
	"context"
	"maps"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/net/http/httpguts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

var chainPattern = regexp.MustCompile(`^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$`)

type Metadata struct {
	ChainGID string
	SourceID ids.RPCSourceID
}
type Source struct {
	Metadata

	ConfigCiphertext []byte
}
type Config struct {
	Endpoint string
	Headers  map[string]string
}
type Binding struct {
	SignerID ids.SignerID
	ChainGID string
	SourceID ids.RPCSourceID
}

// Protector exposes only the local RPC configuration purpose, never root custody.
type Protector interface {
	SealRPCSource(ctx context.Context, binding Binding, config Config) ([]byte, error)
	OpenRPCSource(ctx context.Context, binding Binding, ciphertext []byte) (Config, error)
}

// Clone returns an owned configuration, including an independent header map.
func (c Config) Clone() Config {
	return Config{Endpoint: c.Endpoint, Headers: maps.Clone(c.Headers)}
}

func ValidChain(chain string) bool { return chainPattern.MatchString(chain) }
func Validate(chain string, config Config) error {
	if !ValidChain(chain) {
		return werr.Wrapf(errorz.RequestInvalid, "invalid chain identifier")
	}
	if !validEndpoint(config.Endpoint) {
		return werr.Wrapf(errorz.RequestInvalid, "invalid RPC endpoint")
	}
	for name, value := range config.Headers {
		if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
			return werr.Wrapf(errorz.RequestInvalid, "invalid RPC header")
		}
	}

	return nil
}

func validEndpoint(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	if parsed.Fragment != "" || parsed.Opaque != "" || parsed.Hostname() == "" {
		return false
	}
	switch parsed.Scheme {
	case "https", "http":
	default:
		return false
	}
	if strings.ContainsAny(endpoint, "\r\n") {
		return false
	}
	port := parsed.Port()
	if port == "" {
		return true
	}
	_, parseErr := strconv.ParseUint(port, 10, 16)

	return parseErr == nil
}
