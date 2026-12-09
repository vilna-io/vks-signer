package config_test

import (
	"github.com/caarlos0/env/v11"

	"github.com/vilna-io/vks-signer/internal/config"
)

// loadFrom is config.Load over an environment the test names, and only that: a
// nil map is an empty environment, never the process's own.
func loadFrom[T any](environment map[string]string) (T, error) {
	if environment == nil {
		environment = map[string]string{}
	}

	return config.LoadWithOptions[T](
		env.Options{Environment: environment},
	)
}
