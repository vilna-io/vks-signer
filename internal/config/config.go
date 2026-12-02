package config

// .env.example is the one document that lists every variable the two
// processes read, and it is generated from the types below so it cannot drift
// from them. The `*Config` types own variables and the `*Env` types compose
// them, so generating from the first kind lists each variable once per
// declaration -- HEALTH_PORT appears twice because two types declare it with
// different defaults, which is the fact an operator has to see.
//
// Every field comment here is operator documentation and reads as such:
// envdoc copies it into the generated file, and it sees no `validate` tag, so
// a constraint an operator must respect is stated in the comment as well as
// enforced on the field.
//
// The -files glob covers this file and service.go together:
// it is matched against the whole path, so a bare `{config,service}.go`
// matches nothing and emits two empty documents without failing anything,
// and a bare `*.go` is worse -- it pulls an `env`-tagged fixture out of a
// _test.go file into .env.example, where it reads as a real variable.
//go:generate go tool envdoc -format dotenv -output ../../.env.example -types *Config -files *{config,service}.go
//go:generate go tool envdoc -format markdown -output ../../docs/environments.md -types *Env -files *{config,service}.go

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/go-playground/validator/v10"
	"github.com/rs/zerolog"
)

// PostgresConfig declares independent client budgets.
// .env.example is a reference, not a shared environment for both processes:
// give API and signer their own health and metrics ports.
type PostgresConfig struct {
	// ConnectTimeout bounds connecting to PostgreSQL or PgBouncer.
	ConnectTimeout time.Duration `env:"POSTGRES_CONNECT_TIMEOUT" envDefault:"5s" validate:"gt=0"`
	// AcquireTimeout bounds waiting for a free local pool connection.
	AcquireTimeout time.Duration `env:"POSTGRES_ACQUIRE_TIMEOUT" envDefault:"5s" validate:"gt=0"`
	// QueryTimeout bounds SQL I/O through result consumption; earlier caller
	// deadlines and cancellation still apply.
	QueryTimeout time.Duration `env:"POSTGRES_QUERY_TIMEOUT" envDefault:"35s" validate:"gt=0"`
	// StartupTimeout bounds opening the pool and its initial ping.
	StartupTimeout time.Duration `env:"POSTGRES_STARTUP_TIMEOUT" envDefault:"10s" validate:"gt=0"`
}

// HealthConfig configures the lifecycle probe listener, which is served on its
// own port so an operator's readiness question never competes with the manager
// API for the same socket.
type HealthConfig struct {
	// Port is the probe server's listen port (startupz/livez/readyz). Zero
	// binds an ephemeral port, which is what tests use.
	Port int `env:"HEALTH_PORT" envDefault:"8002" validate:"gte=0,lte=65535"`
}

// MetricsConfig configures the API process's Prometheus exposition server,
// on its own port: neither the manager-facing listener nor
// HealthConfig.Port, so a scrape never competes with a request or a
// readiness probe for the same socket.
type MetricsConfig struct {
	// Port is the metrics server's listen port. The path is fixed in code at
	// /metrics: a per-deployment path is a scrape config that drifts from the
	// binary that changed it. Zero binds an ephemeral port, which is what
	// tests use.
	Port int `env:"METRICS_PORT" envDefault:"8012" validate:"gte=0,lte=65535"`
}

// LogConfig configures the process-wide logger. It settles one thing: the
// level the whole process is measured against.
type LogConfig struct {
	// Level is the minimum severity logged, trace (-1) through error (3).
	// zerolog accepts fatal, panic and disabled as well, and all three silence
	// the process including its own startup lines, so the range check turns a
	// deployment typo into a loud boot failure instead of a mute binary.
	Level zerolog.Level `env:"LOG_LEVEL" envDefault:"info" validate:"gte=-1,lte=3"`
}

// ReporterConfig identifies the optional error-reporting channel for both binaries.
type ReporterConfig struct {
	// DSN is the operator-managed error destination. Empty disables reporting.
	DSN string `env:"SENTRY_DSN"`
	// Environment selects the deployment bucket and refuses misspelled names.
	Environment string `env:"SENTRY_ENVIRONMENT" envDefault:"development" validate:"oneof=development staging production"`
}

//nolint:gochecknoglobals // validator compiles immutable tag metadata for all Load calls.
var validate = newValidator()

// listenAddressTag names the one rule this package adds to the library's own.
const listenAddressTag = "listen_address"

func newValidator() *validator.Validate {
	instance := validator.New(validator.WithRequiredStructEnabled())
	instance.RegisterTagNameFunc(func(field reflect.StructField) string {
		name, _, _ := strings.Cut(field.Tag.Get("env"), ",")
		if name == "" {
			return field.Name
		}

		return name
	})

	// The registration cannot fail for a non-empty tag and a non-nil
	// function, both of which are literals here.
	_ = instance.RegisterValidation(listenAddressTag, validateListenAddress)

	return instance
}

// validateListenAddress is hostname_port plus exactly one allowance: port 0,
// which is how a caller asks the kernel for any free port. The library refuses
// it, and refusing it here would mean every test that must not fight another
// process for a fixed port would have to invent one instead — bind it, release
// it, and race whoever takes it next.
//
// Everything else about the address is checked by the library's own rule, on
// the same value with a concrete port substituted, so the host semantics are
// the ones the operator-facing message already names.
func validateListenAddress(field validator.FieldLevel) bool {
	value := field.Field().String()

	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return false
	}

	if port == "0" {
		value = net.JoinHostPort(host, "1")
	}

	return addressRules().Var(value, "hostname_port") == nil
}

// addressRules is a plain validator, separate from the one above because that
// one is built by registering this rule on it — referring back to it here
// would be an initialization cycle. It is built on first use and reused.
//
//nolint:gochecknoglobals // compiled once, read-only, and read only by the rule above.
var addressRules = sync.OnceValue(func() *validator.Validate { return validator.New() })

// Load parses and validates exactly the environment type T composes.
func Load[T any]() (T, error) {
	cfg, err := env.ParseAs[T]()
	if err != nil {
		return cfg, fmt.Errorf("parsing configuration: %w", err)
	}

	err = validate.Struct(cfg)
	if err != nil {
		return cfg, fmt.Errorf("validating configuration: %w", validationError(err))
	}

	custom, ok := any(cfg).(interface{ Validate() error })

	if ok {
		err = custom.Validate()
		if err != nil {
			return cfg, fmt.Errorf("validating configuration: %w", err)
		}
	}

	return cfg, nil
}

var errInvalidConfig = errors.New("invalid configuration")

func validationError(err error) error {
	var failures validator.ValidationErrors
	if !errors.As(err, &failures) {
		return err
	}

	reasons := make([]string, 0, len(failures))
	for _, failure := range failures {
		reasons = append(reasons, fmt.Sprintf("%s must be %s, got %s",
			failure.Field(), constraint(failure), rejectedValue(failure)))
	}

	return fmt.Errorf("%w:\n%s", errInvalidConfig, strings.Join(reasons, "\n"))
}

func constraint(failure validator.FieldError) string {
	switch failure.Tag() {
	case "url":
		return "a valid URL"
	case "hostname_port", listenAddressTag:
		return "a valid hostname and port"
	case "gte":
		return "at least " + failure.Param()
	case "gtefield":
		return "at least " + peerEnvName(failure.Param())
	case "gtfield":
		return "greater than " + peerEnvName(failure.Param())
	case "lte":
		return "at most " + failure.Param()
	case "oneof":
		return "one of [" + failure.Param() + "]"
	default:
		rule := strings.ReplaceAll(failure.Tag(), "_", " ")
		if failure.Param() == "" {
			return "valid according to the " + rule + " rule"
		}

		return "valid according to the " + rule + " rule (" + failure.Param() + ")"
	}
}
