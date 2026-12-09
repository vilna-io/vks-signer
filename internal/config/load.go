package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/caarlos0/env/v11"
	"github.com/go-playground/validator/v10"
	"github.com/gokern/secret"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
)

// This file is the loader, and it is byte-identical in every service that
// follows this layout: it imports no package of its own
// module and names no type of its own repository. Everything a repository adds
// to it is declared in service.go — the `validators` table and the
// `retiredNames` table below read from there — so a change to the loader is a
// change to every copy at once, and a check that compares the copies catches the
// one that drifted.

// RuleTag is the tag a struct-level rule reports under: the operator-facing
// wording of the constraint travels as the failure's parameter, so the renderer
// needs no per-rule knowledge.
const RuleTag = "rule"

// Rule is one validation a repository adds to the tag vocabulary. A rule is
// either a field tag, named by Tag and decided by Field, or a rule about a whole
// struct, named by Type and decided by Struct, which reports each failure under
// RuleTag with the wording as its parameter.
type Rule struct {
	// Tag is the name a field's `validate` tag uses for this rule.
	Tag string
	// Words is the constraint as an operator reads it, completing "<VARIABLE>
	// must be": "an absolute http or https URL". Used for a field rule only.
	Words string
	// Field decides a field rule.
	Field validator.Func
	// Type is the zero value of the struct a struct-level rule governs.
	Type any
	// Struct decides a struct-level rule.
	Struct validator.StructLevelFunc
}

// FieldRule is a rule for a field tag: `validate:"<tag>"` runs check, and a
// failure reads "<VARIABLE> must be <words>".
func FieldRule(tag, words string, check validator.Func) Rule {
	return Rule{Tag: tag, Words: words, Field: check, Type: nil, Struct: nil}
}

// StructRule is a rule about the whole struct T. check reports each failure with
// level.ReportError under RuleTag, the operator's wording as the parameter.
func StructRule[T any](check validator.StructLevelFunc) Rule {
	var zero T

	return Rule{Tag: "", Words: "", Field: nil, Type: zero, Struct: check}
}

// RetiredState is what the loader does with a variable that has been renamed.
type RetiredState int

const (
	// Accepted reads the old name when the new one is unset and warns once.
	Accepted RetiredState = iota
	// Refused fails the boot when the old name is set and the new one is not.
	Refused
)

// RetiredName is one renamed variable still known to the loader. A variable
// that is no longer worth refusing is deleted from the table, which is the
// third state: the name is then an unknown variable like any other.
type RetiredName struct {
	// Old is the variable's former name.
	Old string
	// New is the name that replaced it.
	New   string
	State RetiredState
	// Binaries scopes the entry to the *Env types of the binaries it concerns,
	// each named by the zero value's reflect.TypeFor. Nil means every binary:
	// the common case, a rename in a component all of them read. A name only one
	// binary read is scoped to that binary, so another binary — whose own
	// environment may legitimately use the same name for something else — is
	// not refused for it.
	Binaries []reflect.Type
}

// appliesTo reports whether the entry concerns the binary whose *Env type is T.
func (r RetiredName) appliesTo(binary reflect.Type) bool {
	return len(r.Binaries) == 0 || slices.Contains(r.Binaries, binary)
}

// validate yields this package's validator, built on first use because compiling
// a tag into a plan is the work it caches, and once because every Load call reads
// it. Its tag-name function is what makes a failure usable: by default the
// library names the Go field, "SampleRate", which appears nowhere in a
// deployment — reading the `env` tag names SENTRY_SAMPLE_RATE instead.
// Building it can fail only on a rule table that is itself
// wrong, and that failure is returned like any other so no step of the boot
// panics.
//
//nolint:gochecknoglobals // built once, read-only, and read by every Load call
var validate = sync.OnceValues(func() (*validator.Validate, error) { return newValidator(validators) })

func newValidator(rules []Rule) (*validator.Validate, error) {
	// WithRequiredStructEnabled closes a silent no-op rather than adding
	// behaviour: without it a `validate:"required"` on a struct-typed field is
	// ignored.
	instance := validator.New(validator.WithRequiredStructEnabled())

	instance.RegisterTagNameFunc(func(field reflect.StructField) string {
		name, _, _ := strings.Cut(field.Tag.Get("env"), ",")

		return name
	})

	for _, rule := range rules {
		if rule.Field == nil {
			instance.RegisterStructValidation(rule.Struct, rule.Type)

			continue
		}

		// A repository's own tag is registered or the load fails: an unregistered
		// tag in a `validate` tag would otherwise panic inside the first Struct call.
		err := instance.RegisterValidation(rule.Tag, rule.Field)
		if err != nil {
			return nil, werr.Wrap(err)
		}
	}

	return instance, nil
}

// Load binds the process environment into T and then checks what it parsed
// against the `validate` tags declared beside the `env` ones. T is this binary's own *Env type, so what gets parsed, required and
// validated is exactly what this binary declared it reads.
//
// The two passes do not name a failure the same way, which is worth knowing
// before reading one. The validator names the variable, and so does the binder
// for a `,required` one it can see is unset — but a value the binder failed to
// *parse* it reports as `parse error on field "Level"`, the Go field, with no
// hook to change that. So one class of failure still reads as a field name: a
// value some type's own parser refused.
func Load[T any]() (T, error) {
	var opts env.Options

	return LoadWithOptions[T](opts)
}

// LoadWithOptions is Load for a caller that has to say something about how the
// environment is read — an offline command that sets a defaulting hook or
// supplies its own environment map. It is the same loader with the same
// checks, so a command is never exempt from what a service refuses.
func LoadWithOptions[T any](opts env.Options) (T, error) {
	var cfg T

	environment, err := resolveRetired(retiredNames, opts.Environment, reflect.TypeFor[T]())
	if err != nil {
		return cfg, err
	}

	opts.Environment = environment

	cfg, err = env.ParseAsWithOptions[T](opts)
	if err != nil {
		return cfg, werr.Wrap(err)
	}

	checker, err := validate()
	if err != nil {
		return cfg, err
	}

	err = checker.Struct(cfg)
	if err != nil {
		return cfg, validationError(err)
	}

	err = callValidate(&cfg)
	if err != nil {
		return cfg, err
	}

	return cfg, nil
}

// callValidate runs the optional Validate hook after the tag pass: the one place
// for a rule that compares two fields, which no tag spells readably. The hook is
// on the top-level type, so a rule that spans components is stated where the
// components meet.
func callValidate(cfg any) error {
	hook, ok := cfg.(interface{ Validate() error })
	if !ok {
		return nil
	}

	return werr.Wrap(hook.Validate())
}

// errInvalidConfig is the static sentinel every validation failure wraps.
var errInvalidConfig = errors.New("invalid configuration")

// errRetiredName is the static sentinel for a refused renamed variable.
var errRetiredName = errors.New("retired environment variable")

// resolveRetired applies the retired-name table to the environment the binder is
// about to read and returns the environment to hand it. Presence is os.LookupEnv
// semantics — an empty value counts as set, and the binder applies `envDefault`
// to an empty value anyway — so a name set to nothing is still a name set.
//
// Every refusal is collected into the one error, so a deployment that carries
// several stale names learns them all from one failed boot rather than one per
// restart. Entries scoped to other binaries are skipped.
//
// An accepted rename is implemented by copying the old value under the new name
// into a map the binder reads, never by os.Setenv: the process environment stays
// exactly what the deployment gave it. A nil environment means the process's own.
func resolveRetired(
	table []RetiredName,
	environment map[string]string,
	binary reflect.Type,
) (map[string]string, error) {
	lookup := lookupIn(environment)

	var (
		accepted []RetiredName
		refused  []string
	)

	for _, retired := range table {
		_, oldSet := lookup(retired.Old)
		_, newSet := lookup(retired.New)

		switch {
		case newSet || !oldSet || !retired.appliesTo(binary):
			continue
		case retired.State == Refused:
			refused = append(refused, retired.Old+" is no longer read: set "+retired.New+" instead")
		default:
			accepted = append(accepted, retired)
		}
	}

	if len(refused) > 0 {
		return nil, werr.Wrapf(errRetiredName, "%s", strings.Join(refused, "; "))
	}

	if len(accepted) == 0 {
		return environment, nil
	}

	effective := baseEnvironment(environment)

	for _, retired := range accepted {
		value, _ := lookup(retired.Old)
		effective[retired.New] = value

		log.Warn().Str("old", retired.Old).Str("new", retired.New).
			Msg("environment variable was renamed; the old name is still read, set the new one")
	}

	return effective, nil
}

// lookupIn is the presence test over the caller's environment, or over the
// process's own when the caller gave none.
func lookupIn(environment map[string]string) func(string) (string, bool) {
	if environment == nil {
		return os.LookupEnv
	}

	return func(name string) (string, bool) {
		value, ok := environment[name]

		return value, ok
	}
}

// baseEnvironment is a map the loader may add to: a copy of the caller's, or of
// the process's own when the caller gave none.
func baseEnvironment(environment map[string]string) map[string]string {
	if environment == nil {
		return env.ToMap(os.Environ())
	}

	copied := make(map[string]string, len(environment)+1)
	maps.Copy(copied, environment)

	return copied
}

// validationError renders a failure the way whoever has to fix it reads it: by
// variable, with the rule in words and the rejected value shown, unless the
// field is a secret.Value, whose value stays out of the message. The library's own
// message stops at the tag — "failed on the 'lte' tag" names neither the bound
// nor the value that exceeded it.
//
// Secrecy is read from the failing value's type, which the validator reports
// with every failure, so no lookup decides it and none can fail open. Were a
// secret.Value printed anyway, it would print as [REDACTED].
func validationError(err error) error {
	failures, ok := errors.AsType[validator.ValidationErrors](err)
	if !ok {
		// Struct was handed something that is not a struct: a programming error
		// rather than a deployment's, and nothing here improves on what the
		// library said about it.
		return werr.Wrap(err)
	}

	reasons := make([]string, 0, len(failures))
	for _, failure := range failures {
		reason := failure.Field() + " must be " + constraint(failure)
		if failure.Type() != reflect.TypeFor[secret.Value]() {
			reason += fmt.Sprintf(", got %v", failure.Value())
		}

		reasons = append(reasons, reason)
	}

	return werr.Wrapf(errInvalidConfig, "%s", strings.Join(reasons, "; "))
}

// constraint spells one failed tag in an operator's words. A repository's own
// field tag carries its wording in its Rule, a struct-level rule carries it as
// the failure's parameter, and the stock tags this package's fields use are
// spelled in stockWords. Anything else falls back to the tag's own name and
// parameter, which says less but never lies. The bound comes from Param(), so
// this holds no per-field knowledge.
func constraint(failure validator.FieldError) string {
	for _, rule := range validators {
		if rule.Field != nil && rule.Tag == failure.Tag() {
			return rule.Words
		}
	}

	if failure.Tag() == RuleTag {
		return failure.Param()
	}

	words, known := stockWords[failure.Tag()]
	if !known {
		if failure.Param() == "" {
			return failure.Tag()
		}

		return failure.Tag() + "=" + failure.Param()
	}

	return strings.ReplaceAll(words, "{}", failure.Param()) + sizeUnit(failure)
}

// sizeUnit says what a size bound counts when the field is a string or a
// collection, and "must be at least 8" alone would read as a value to an operator.
// A number's bound is its value and takes no unit.
func sizeUnit(failure validator.FieldError) string {
	if !sizeTags[failure.Tag()] {
		return ""
	}

	kind := failure.Kind()
	if kind == reflect.String {
		return " characters"
	}

	if kind == reflect.Slice || kind == reflect.Array || kind == reflect.Map {
		return " in length"
	}

	return ""
}

// sizeTags are the stock tags that bound a length when the field is a string or a
// collection and a value when it is a number.
//
//nolint:gochecknoglobals // read-only table
var sizeTags = map[string]bool{"min": true, "max": true, "len": true, "gt": true, "gte": true, "lt": true, "lte": true}

// stockWords is the wording of each stock tag, "{}" standing for the tag's
// parameter.
//
//nolint:gochecknoglobals // read-only table
var stockWords = map[string]string{
	"gt":               "greater than {}",
	"gte":              "at least {}",
	"lt":               "less than {}",
	"lte":              "at most {}",
	"min":              "at least {}",
	"max":              "at most {}",
	"len":              "exactly {}",
	"oneof":            "one of [{}]",
	"url":              "an absolute URL",
	"http_url":         "an absolute http or https URL",
	"hostname_rfc1123": "a hostname",
}
