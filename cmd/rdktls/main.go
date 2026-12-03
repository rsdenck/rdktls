package main

import (
	"fmt"
	"os"

	"github.com/rsdenck/rdktls/internal/app"
	"github.com/rsdenck/rdktls/internal/cli"
)

func main() {
	ctx, stop := app.Context()
	defer stop()

	a := cli.New(os.Stdout, os.Stderr)
	code := a.Run(ctx, os.Args[1:])
	if code == cli.ExitCanceled {
		fmt.Fprintln(os.Stderr, "Canceled.")
	}
	os.Exit(code)
}
