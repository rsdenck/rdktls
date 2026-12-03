package cli

import (
	"context"
	"fmt"
	"sort"

	"github.com/rsdenck/rdktls/internal/discovery"
)

func (a *App) runDetect(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls detect")
		return ExitOK
	}
	if len(args) > 0 {
		a.errf("detect does not accept arguments\n")
		return ExitUsage
	}
	a.infof(g, "Detecting TLS environment...\n\n")
	env := discovery.Detect(ctx)
	fmt.Fprintln(a.Out, "OS:         ", env.OS)
	fmt.Fprintln(a.Out, "Arch:       ", env.Arch)
	fmt.Fprintln(a.Out, "Go:         ", env.GoVersion)
	fmt.Fprintln(a.Out, "Tools:")
	if len(env.Tools) == 0 {
		fmt.Fprintln(a.Out, "  (none detected)")
	} else {
		keys := make([]string, 0, len(env.Tools))
		for k := range env.Tools {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(a.Out, "  - %s: %s\n", k, env.Tools[k])
		}
	}
	fmt.Fprintln(a.Out, "Engines:")
	for _, e := range a.Registry.All() {
		cap, err := e.Detect(ctx)
		if err != nil {
			fmt.Fprintf(a.Out, "  - %s: error: %v\n", e.Name(), err)
			continue
		}
		status := "unavailable"
		if cap.Available {
			status = "available"
		}
		fmt.Fprintf(a.Out, "  - %s: %s", e.Name(), status)
		if cap.Version != "" {
			fmt.Fprintf(a.Out, " (%s)", cap.Version)
		}
		if cap.PQCSupported {
			fmt.Fprint(a.Out, " [pqc]")
		}
		fmt.Fprintln(a.Out)
	}
	return ExitOK
}
