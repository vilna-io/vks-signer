// Command api runs the manager-facing signer API process.
package main

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/entrypoints/api"
)

func main() {
	if appinfo.VersionRequested() {
		appinfo.PrintVersion()

		return
	}

	bootstrap.Exit(api.Run(context.Background()))
}
