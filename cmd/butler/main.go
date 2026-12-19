// Command butler is the Compute Lease agent CLI.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ql/compute-lease/internal/butler"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app := butler.NewApp()
	os.Exit(app.Run(ctx, os.Args[1:]))
}
