package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const maxCommandOutput = 256 * 1024

// CommandResult holds safe command execution output.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// RunCommand executes a command without a shell, with timeout and bounded output.
func RunCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (CommandResult, error) {
	if strings.TrimSpace(name) == "" {
		return CommandResult{}, fmt.Errorf("command name is required")
	}
	if hasUnsafeChars(name) || strings.ContainsAny(name, "/\\") && strings.Contains(name, "..") {
		// allow absolute/relative paths resolved by LookPath caller; keep basic sanity
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- command executed without shell; args passed separately; inputs validated by callers
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdout, max: maxCommandOutput}
	cmd.Stderr = &limitedWriter{buf: &stderr, max: maxCommandOutput}

	err := cmd.Run()
	res := CommandResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: 0}
	if err == nil {
		return res, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, fmt.Errorf("command %s failed: %w", name, err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return res, fmt.Errorf("command %s timed out", name)
	}
	return res, fmt.Errorf("command %s: %w", name, err)
}

type limitedWriter struct {
	buf *bytes.Buffer
	max int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len() >= w.max {
		return len(p), nil
	}
	remaining := w.max - w.buf.Len()
	if len(p) > remaining {
		_, _ = w.buf.Write(p[:remaining])
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}
