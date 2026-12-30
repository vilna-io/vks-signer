package config

import (
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/gokern/secret"
	"github.com/gokern/werr/v2"
)

// validators is this service's addition to the validation vocabulary, read by
// load.go. listen_address is the one field rule: hostname_port with port 0
// allowed. The other three rules compare two fields of one component, which no
// stock tag words the way an operator reads it, so each is a struct-level rule:
// the heartbeat deadline must exceed the beat interval, the reconnect maximum
// must not be below the initial delay, and the session windows must nest.
//
//nolint:gochecknoglobals // read-only table, read once by load.go's validator
var validators = []Rule{
	FieldRule(listenAddressTag, "a valid hostname and port", validateListenAddress),
	StructRule[HubSessionConfig](validateHubSession),
	StructRule[AuthConfig](validateAuthWindows),
}

// listenAddressTag names the one field rule this package adds to the library's own.
const listenAddressTag = "listen_address"

// retiredNames lists the variables this service renamed and still has to know
// about. An Accepted entry keeps the old name working, with a warning, for
// deployments that have not been updated yet.
//
//nolint:gochecknoglobals // read-only table, read once per Load
var retiredNames = []RetiredName{
	{
		Old:      "API_HTTP_MAX_IN_FLIGHT",
		New:      "API_HTTP_CONCURRENCY",
		State:    Accepted,
		Binaries: []reflect.Type{reflect.TypeFor[APIEnv]()},
	},
}

// validateHubSession checks the two relations that are wrong rather than merely
// unusual: a heartbeat deadline at or below the beat interval ends every
// healthy session, and a reconnect maximum below the initial delay makes the
// first delay the longest one. Both values come from different lines of an
// environment file, so they are checked rather than trusted.
func validateHubSession(level validator.StructLevel) {
	cfg, ok := reflect.TypeAssert[HubSessionConfig](level.Current())
	if !ok {
		return
	}

	if cfg.HeartbeatTimeout <= cfg.HeartbeatInterval {
		level.ReportError(
			cfg.HeartbeatTimeout,
			"SIGNER_HUB_HEARTBEAT_TIMEOUT",
			"HeartbeatTimeout",
			RuleTag,
			"greater than SIGNER_HUB_HEARTBEAT_INTERVAL",
		)
	}

	if cfg.BackoffMax < cfg.BackoffInitial {
		level.ReportError(
			cfg.BackoffMax,
			"SIGNER_HUB_BACKOFF_MAX",
			"BackoffMax",
			RuleTag,
			"at least SIGNER_HUB_BACKOFF_INITIAL",
		)
	}
}

// validateAuthWindows checks that the shorter session windows nest inside the
// longer ones they are carved from.
func validateAuthWindows(level validator.StructLevel) {
	cfg, ok := reflect.TypeAssert[AuthConfig](level.Current())
	if !ok {
		return
	}

	if cfg.SessionIdleTTL > cfg.SessionTTL {
		level.ReportError(
			cfg.SessionIdleTTL,
			"API_AUTH_SESSION_IDLE_TTL",
			"SessionIdleTTL",
			RuleTag,
			"at most API_AUTH_SESSION_TTL",
		)
	}

	if cfg.TOTPDraftTTL > cfg.LimitedSessionTTL {
		level.ReportError(
			cfg.TOTPDraftTTL,
			"API_AUTH_TOTP_DRAFT_TTL",
			"TOTPDraftTTL",
			RuleTag,
			"at most API_AUTH_LIMITED_SESSION_TTL",
		)
	}
}

// APIDatabaseConfig configures the API process database role.
type APIDatabaseConfig struct {
	// URL is the API-role PostgreSQL connection URL.
	URL secret.Value `env:"API_DATABASE_URL,required,notEmpty" validate:"url"`
}

// SignerDatabaseConfig configures the signer process database role.
type SignerDatabaseConfig struct {
	// URL is the signer-role PostgreSQL connection URL.
	URL secret.Value `env:"SIGNER_DATABASE_URL,required,notEmpty" validate:"url"`
}

// SignerAPIConfig configures the manager-facing signer API listener.
type SignerAPIConfig struct {
	// Address is the host and TCP port on which the API process will listen.
	//nolint:revive // struct-tag knows only the library's built-in rules; listen_address is registered in config.go.
	Address string `env:"SIGNER_API_ADDRESS,notEmpty" envDefault:"127.0.0.1:8080" validate:"listen_address"`
	// ReadTimeout bounds reading one whole inbound request, body included. It
	// also stands in for the header deadline: net/http falls back to this value
	// when ReadHeaderTimeout is unset, so a client dribbling headers is bounded
	// here and no second field declares it.
	ReadTimeout time.Duration `env:"SIGNER_API_READ_TIMEOUT" envDefault:"5s" validate:"gt=0"`
	// IdleTimeout is how long a kept-alive connection may sit between requests.
	// It is declared rather than left unset, because net/http then reuses
	// ReadTimeout for it — a keep-alive window chosen for a different question.
	IdleTimeout time.Duration `env:"SIGNER_API_IDLE_TIMEOUT" envDefault:"120s" validate:"gt=0"`
	// ShutdownDelay keeps accepting requests after readiness withdrawal while
	// routing layers remove this instance. Unlike the drain timeout, it is
	// always spent in full.
	ShutdownDelay time.Duration `env:"SIGNER_API_SHUTDOWN_DELAY" envDefault:"5s" validate:"gte=0"`
	// ShutdownTimeout bounds the subsequent graceful drain. It must outlast
	// the request budget plus write headroom; together with ShutdownDelay,
	// it must fit inside the orchestrator's termination grace period.
	ShutdownTimeout time.Duration `env:"SIGNER_API_SHUTDOWN_TIMEOUT" envDefault:"15s" validate:"gt=0"`
}

// APIHTTPConfig configures the request-serving chain's own bounds: how long
// one request may run, enforced through the request's own context rather
// than a socket deadline, and how many may run at once before the rest are
// refused.
type APIHTTPConfig struct {
	// RequestTimeout bounds handlers through their request context. The server
	// derives its write timeout from this budget plus response headroom.
	// Bootstrap warns if the configured graceful drain is shorter.
	RequestTimeout time.Duration `env:"API_HTTP_REQUEST_TIMEOUT" envDefault:"10s" validate:"gt=0"`
	// MaxInFlight caps concurrent requests; excess requests receive 503
	// immediately instead of waiting for an admission slot. A request holds a
	// connection of the API_DATABASE_URL pool only while it queries, so the pool
	// is sized in that URL on its own and may be smaller than this number.
	// The former name, API_HTTP_MAX_IN_FLIGHT, is still read, with a warning.
	MaxInFlight int `env:"API_HTTP_CONCURRENCY" envDefault:"256" validate:"gte=1"`
}

// SignerHealthConfig is the same listener for the signer process, on its own
// default port. Two processes of one product run on one host during
// development and during the qualification harness, and a shared default would
// make the second one fail to bind for a reason that reads like a bug. The
// deployment sets both explicitly; the defaults only have to differ.
type SignerHealthConfig struct {
	// Port is the probe server's listen port (startupz/livez/readyz). Zero
	// binds an ephemeral port, which is what tests use.
	Port int `env:"HEALTH_PORT" envDefault:"8003" validate:"gte=0,lte=65535"`
}

// SignerMetricsConfig is the same listener for the signer process, on its own
// default port -- the same reason SignerHealthConfig has one: two processes
// of one product run on one host during development and during the
// qualification harness, and a shared default would make the second one fail
// to bind for a reason that reads like a bug. Neither default collides with
// either process's own probe port (8002/8003).
type SignerMetricsConfig struct {
	// Port is the metrics server's listen port. The path is fixed in code at
	// /metrics. Zero binds an ephemeral port, which is what tests use.
	Port int `env:"METRICS_PORT" envDefault:"8013" validate:"gte=0,lte=65535"`
}

// HubSessionConfig configures the signer process's one Hub session runtime:
// the bounds on establishing a connection and proving it alive, the reconnect
// window, and the bounded relay ingress.
//
// What is deliberately NOT here is everything the architecture fixes as a
// normative value: the one-second unpaired poll, the control
// queue capacity of 64 and the control concurrency of 2, and
// the MPC concurrency of 1. Those are correctness settings wearing performance
// settings' clothes -- the relay plane's ordering IS the fact that there is
// one strand, and a deployment that could raise it could break the protocol
// from an environment file. internal/transport/announcementresponder spells them, and only
// its own tests inject anything else.
type HubSessionConfig struct {
	// DialTimeout bounds establishing the channel and the stream. It never
	// bounds the session that follows.
	DialTimeout time.Duration `env:"SIGNER_HUB_DIAL_TIMEOUT" envDefault:"10s" validate:"gt=0"`
	// HandshakeTimeout bounds waiting for the coordinator's signed hello.
	HandshakeTimeout time.Duration `env:"SIGNER_HUB_HANDSHAKE_TIMEOUT" envDefault:"10s" validate:"gt=0"`
	// HeartbeatInterval is how often this signer beats, and how often it
	// checks how long the coordinator has been silent.
	HeartbeatInterval time.Duration `env:"SIGNER_HUB_HEARTBEAT_INTERVAL" envDefault:"10s" validate:"gt=0"`
	// HeartbeatTimeout is how much silence a session tolerates before
	// treating the connection as dead. It must be strictly greater than the
	// interval above, or a single late beat ends a healthy session -- and
	// that relation is checked rather than trusted, because the two values
	// come from different lines of an environment file.
	HeartbeatTimeout time.Duration `env:"SIGNER_HUB_HEARTBEAT_TIMEOUT" envDefault:"30s" validate:"gt=0"`
	// BackoffInitial and BackoffMax bound the reconnect delay, which is
	// exponential between them and jittered inside each step. It starts over
	// only after a session that lasted one heartbeat interval. The maximum
	// must not be below the initial value: the growth stops at the maximum,
	// so an inverted pair would make the FIRST delay the longest one and the
	// bound would name a window nothing is inside.
	BackoffInitial time.Duration `env:"SIGNER_HUB_BACKOFF_INITIAL" envDefault:"1s" validate:"gt=0"`
	// The relation to BackoffInitial that makes this the maximum is enforced
	// by the validate tag; the comment above explains why it must hold.
	BackoffMax time.Duration `env:"SIGNER_HUB_BACKOFF_MAX" envDefault:"30s" validate:"gt=0"`
	// RefusedRetry is how long the worker waits before connecting again after
	// the Hub refused this release with a signed refusal that verified. The
	// process keeps running and retries at this interval, so a Hub whose
	// support policy changed admits it without a restart.
	RefusedRetry time.Duration `env:"SIGNER_HUB_REFUSED_RETRY" envDefault:"1h" validate:"gt=0"`
	// PolicyMinInterval is the least time between two fetches of the Hub's
	// signed support policy. The worker fetches it after each
	// handshake, accepted or refused, and skips a fetch that would start
	// sooner than this after the last one.
	PolicyMinInterval time.Duration `env:"SIGNER_HUB_POLICY_MIN_INTERVAL" envDefault:"10m" validate:"gt=0"`
	// MPCQueueCapacity bounds the ordered relay ingress.
	MPCQueueCapacity int `env:"SIGNER_MPC_QUEUE_CAPACITY" envDefault:"64" validate:"gt=0"`
	// BackupQueueCapacity bounds the backup frames a session holds for its
	// backup strand, the one being handled included. A frame the queue cannot
	// take is dropped: the Hub repeats a backup frame that is still due, and
	// a dropped abort of a transfer try is not repeated and costs nothing,
	// since the try still ends when it is replaced or its window ends. The
	// memory the queue may hold is this many frames of at most 4 MiB each, so
	// it is capped at 256.
	BackupQueueCapacity int `env:"SIGNER_BACKUP_QUEUE_CAPACITY" envDefault:"16" validate:"gt=0,lte=256"`
	// BackupKeyPassInterval is how often the backup strand issues the
	// recovery keys that are due and announces the ones the session has not
	// announced yet, after the pass it runs when a session starts.
	BackupKeyPassInterval time.Duration `env:"SIGNER_BACKUP_KEY_PASS_INTERVAL" envDefault:"60s" validate:"gt=0"`
	// DrainTimeout bounds each step of the bounded shutdown sequence.
	DrainTimeout time.Duration `env:"SIGNER_SESSION_DRAIN_TIMEOUT" envDefault:"10s" validate:"gt=0"`
}

// ExpirySweepConfig configures the signer process's expiry sweep: the periodic
// pass that moves every transaction intent and vault invitation whose window
// closed without a decision to expired, and deletes every transfer try whose
// manifest window ended and every count of transfer self-tests whose end has
// passed. The sweep is idempotent and safe to run
// from several processes, so none of these bounds is a correctness setting.
type ExpirySweepConfig struct {
	// Interval is the pause between two sweeps. It is also how late a lapsed
	// window can read as still open on the management API, so keep it short;
	// the decision endpoints refuse a lapsed window on their own regardless.
	Interval time.Duration `env:"SIGNER_EXPIRY_SWEEP_INTERVAL" envDefault:"10s" validate:"gt=0"`
	// BatchSize caps how many rows of each kind one statement retires. A sweep
	// repeats until a batch comes back short, so this bounds the lock time and
	// the transaction size of one statement, not the work of one sweep.
	BatchSize int32 `env:"SIGNER_EXPIRY_SWEEP_BATCH_SIZE" envDefault:"200" validate:"gte=1,lte=10000"`
	// Timeout bounds one statement of the sweep, so a wedged database ends the
	// pass and the next interval tries again.
	Timeout time.Duration `env:"SIGNER_EXPIRY_SWEEP_TIMEOUT" envDefault:"30s" validate:"gt=0"`
}

// PairingConfig configures the one in-memory enrollment attempt an API
// process may hold.
type PairingConfig struct {
	// AttemptTTL caps how long a pending pairing — and the enrollment
	// token inside it — may live in this process's memory. It is a ceiling on
	// top of the coordinator's own token expiry, never an extension of it: the attempt
	// ends at whichever comes first.
	AttemptTTL time.Duration `env:"SIGNER_PAIRING_ATTEMPT_TTL" envDefault:"15m" validate:"gt=0"`
}

// SignerDataConfig configures local signer secret storage.
type SignerDataConfig struct {
	// Dir is the directory containing the root master key and other local data.
	Dir string `env:"SIGNER_DATA_DIR,required,notEmpty"`
	// ShutdownTimeout bounds in-process secret zeroization during shutdown.
	ShutdownTimeout time.Duration `env:"SIGNER_IDENTITY_SHUTDOWN_TIMEOUT" envDefault:"5s" validate:"gt=0"`
}

// HubTransportConfig selects transport for both enrollment and authenticated Connect.
// Configure both signer processes consistently for the same endpoint.
type HubTransportConfig struct {
	// Plaintext explicitly permits an unencrypted local development endpoint.
	// Production connections verify TLS certificate and endpoint name by default.
	Plaintext bool `env:"SIGNER_HUB_PLAINTEXT" envDefault:"false"`
	// CAFile optionally adds PEM trust roots for the coordinator certificate. Empty uses
	// system roots. It cannot be combined with plaintext and never disables name verification.
	CAFile string `env:"SIGNER_HUB_CA_FILE"`
}

// AuthConfig configures local API authentication; the worker has no auth fields.
type AuthConfig struct {
	// TempPasswordTTL bounds a newly issued temporary password.
	TempPasswordTTL time.Duration `env:"API_AUTH_TEMP_PASSWORD_TTL" envDefault:"24h" validate:"gt=0"`
	// SessionTTL is the absolute full-session lifetime.
	SessionTTL time.Duration `env:"API_AUTH_SESSION_TTL" envDefault:"12h" validate:"gt=0"`
	// SessionIdleTTL cannot exceed the full-session lifetime.
	SessionIdleTTL time.Duration `env:"API_AUTH_SESSION_IDLE_TTL" envDefault:"30m" validate:"gt=0"`
	// LimitedSessionTTL cannot exceed the full-session or temporary-password lifetime.
	LimitedSessionTTL time.Duration `env:"API_AUTH_LIMITED_SESSION_TTL" envDefault:"10m" validate:"gt=0"`
	// TOTPDraftTTL cannot exceed the limited-session lifetime.
	TOTPDraftTTL time.Duration `env:"API_AUTH_TOTP_DRAFT_TTL" envDefault:"5m" validate:"gt=0"`
	// AllowedOrigins is an explicit comma-separated list of HTTP(S) SPA origins, without paths or wildcards.
	AllowedOrigins []string `env:"API_AUTH_ALLOWED_ORIGINS"`
}

// validateAuth is the part of the authentication rules that no tag or
// struct-level rule words: the limited-session bound against the two lifetimes
// it is carved from, and the explicit origin list.
func validateAuth(auth AuthConfig) error {
	if auth.LimitedSessionTTL > auth.TempPasswordTTL || auth.LimitedSessionTTL > auth.SessionTTL {
		return werr.Wrapf(
			errInvalidConfig,
			"API_AUTH_LIMITED_SESSION_TTL exceeds temporary-password or full-session lifetime",
		)
	}
	if len(auth.AllowedOrigins) == 0 {
		return werr.Wrapf(errInvalidConfig, "API_AUTH_ALLOWED_ORIGINS must contain explicit origins")
	}
	for _, origin := range auth.AllowedOrigins {
		if !validOrigin(origin) {
			return werr.Wrapf(errInvalidConfig, "API_AUTH_ALLOWED_ORIGINS contains an invalid origin")
		}
	}

	return nil
}
func validOrigin(origin string) bool {
	if strings.ContainsAny(origin, "*\\ \t\r\n") {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if parsed.Scheme+"://"+parsed.Host != origin || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" {
		return false
	}

	return validOriginHost(parsed)
}
func validOriginHost(parsed *url.URL) bool {
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return false
	}

	return !strings.Contains(parsed.Hostname(), ":") || net.ParseIP(parsed.Hostname()) != nil
}

// Validate is the hook load.go calls after the tag pass.
func (c APIEnv) Validate() error { return validateAuth(c.Auth) }

// APIEnv is the complete environment read by the API process.
type APIEnv struct {
	// Auth configures local authentication and permitted SPA origins.
	Auth         AuthConfig
	HubTransport HubTransportConfig
	Database     APIDatabaseConfig
	SignerAPI    SignerAPIConfig
	HTTP         APIHTTPConfig
	Postgres     PostgresConfig
	SignerData   SignerDataConfig
	Health       HealthConfig
	Metrics      MetricsConfig
	Reporter     ReporterConfig
	Tracing      TracingConfig
	Log          LogConfig
	Pairing      PairingConfig
}

// SignerEnv is the complete environment read by the signer process.
type SignerEnv struct {
	HubTransport HubTransportConfig
	Database     SignerDatabaseConfig
	Postgres     PostgresConfig
	SignerData   SignerDataConfig
	HubSession   HubSessionConfig
	Expiry       ExpirySweepConfig
	Health       SignerHealthConfig
	Metrics      SignerMetricsConfig
	Reporter     ReporterConfig
	Tracing      TracingConfig
	Log          LogConfig
}
