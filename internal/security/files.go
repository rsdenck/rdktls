package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ValidateOutputPath validates a user-provided output path for managed writes.
func ValidateOutputPath(path string) (string, error) {
	v := strings.TrimSpace(path)
	if v == "" {
		return "", fmt.Errorf("output path is required")
	}
	if hasUnsafeChars(v) {
		return "", fmt.Errorf("output path contains invalid characters")
	}
	clean := filepath.Clean(v)
	if clean == "." || clean == string(filepath.Separator) {
		return "", fmt.Errorf("invalid output path")
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return "", fmt.Errorf("invalid output path: %w", err)
	}
	return abs, nil
}

// WriteFileAtomicWithBackup writes data to path atomically. If file exists, creates a timestamped backup.
func WriteFileAtomicWithBackup(path string, data []byte, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("output path is a directory")
		}
		backup := path + ".bak." + time.Now().UTC().Format("20060102T150405Z")
		old, err := os.ReadFile(path) // #nosec G304 -- path validated by ValidateOutputPath and cleaned to absolute path
		if err != nil {
			return fmt.Errorf("read existing file for backup: %w", err)
		}
		if err := os.WriteFile(backup, old, info.Mode().Perm()); err != nil { // #nosec G703 -- backup path derived from validated absolute output path
			return fmt.Errorf("write backup: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat output path: %w", err)
	}
	tmp := path + ".tmp." + fmt.Sprintf("%d", time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename temp file: %w", err)
	}
	return nil
}
