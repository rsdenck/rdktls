package cli

import (
	"context"
	"fmt"
	"text/tabwriter"
)

func (a *App) runEngines(ctx context.Context, g GlobalOptions, args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls engines")
		return ExitOK
	}
	if len(args) > 0 {
		a.errf("engines does not accept arguments\n")
		return ExitUsage
	}
	a.infof(g, "Detecting cryptographic engines...\n\n")
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ENGINE\tAVAILABLE\tPQC\tVERSION")
	for _, e := range a.Registry.All() {
		cap, err := e.Detect(ctx)
		if err != nil {
			fmt.Fprintf(w, "%s\tno\t-\terror: %v\n", e.Name(), err)
			continue
		}
		avail := "no"
		if cap.Available {
			avail = "yes"
		}
		pqc := "no"
		if cap.PQCSupported {
			pqc = "yes"
		}
		version := cap.Version
		if version == "" {
			version = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", cap.Engine, avail, pqc, version)
		if g.Debug {
			for _, n := range cap.Notes {
				fmt.Fprintf(w, "  note\t%s\t\t\n", n)
			}
			for _, gr := range cap.Groups {
				fmt.Fprintf(w, "  group\t%s\t\t\n", gr)
			}
		}
	}
	_ = w.Flush()
	return ExitOK
}
