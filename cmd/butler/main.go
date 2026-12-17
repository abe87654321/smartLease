// Command butler is the Compute Lease agent CLI.
package main

import (
	"context"
	"os"

	"github.com/ql/compute-lease/internal/butler"
)

func main() {
	app := butler.NewApp()
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
