// Package bootstrap builds the process's infrastructure from configuration:
// one constructor per dependency, each returning something already proved to
// work rather than something that will fail at first use.
package bootstrap
