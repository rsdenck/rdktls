package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestHelp(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	code := app.Run(context.Background(), []string{"--help"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "rdktls - Post-Quantum TLS Manager") {
		t.Fatalf("missing help output: %s", out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	code := app.Run(context.Background(), []string{"nope"})
	if code != ExitUsage {
		t.Fatalf("code=%d", code)
	}
}

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	code := app.Run(context.Background(), []string{"version"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "rdktls") {
		t.Fatalf("unexpected output: %s", out.String())
	}
}
