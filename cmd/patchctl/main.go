// Command patchctl compares installed runtimes against upstream security
// releases and the team baseline, and plans patch or version-jump upgrades.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tejaspratap/patchctl"
	"github.com/tejaspratap/patchctl/internal/cli"
	"github.com/tejaspratap/patchctl/internal/sys"
)

// Set at build time:
//
//	-X main.version=v0.1.0
//	-X main.baselineURL=https://raw.githubusercontent.com/tejaspratap/patchctl/main/baseline.json
var (
	version     = "dev"
	baselineURL = ""
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Deps{
		Sys:              sys.Host{},
		Hostname:         os.Hostname,
		Now:              time.Now,
		Version:          version,
		BaselineURL:      baselineURL,
		EmbeddedBaseline: patchctl.DefaultBaseline,
	})
	stop()
	os.Exit(code)
}
