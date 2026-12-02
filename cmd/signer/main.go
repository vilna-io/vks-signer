// Command signer runs the Hub session and MPC signer process.
package main

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
)

func main() {
	if appinfo.VersionRequested() {
		appinfo.PrintVersion()

		return
	}

	bootstrap.Exit(signer.Run(context.Background()))
}
