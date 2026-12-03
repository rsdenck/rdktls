package cli

import (
	"fmt"

	"github.com/rsdenck/rdktls/internal/config"
)

func (a *App) runVersion(g GlobalOptions, args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls version")
		return ExitOK
	}
	if len(args) > 0 {
		a.errf("version does not accept arguments\n")
		return ExitUsage
	}
	fmt.Fprintln(a.Out, config.Name, config.BuildInfo())
	return ExitOK
}
