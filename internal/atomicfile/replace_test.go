package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestReplaceRetriesTransientErrorsAndSucceeds(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("transient sharing-violation retries apply on Windows")
	}
	oldDelays := renameRetryDelays
	renameRetryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { renameRetryDelays = oldDelays }()

	attempts := 0
	err := replaceWith(func(src, dst string) error {
		attempts++
		if attempts < 3 {
			return &os.LinkError{Op: "rename", Old: src, New: dst, Err: os.ErrPermission}
		}
		return nil
	}, "src", "dst")
	if err != nil {
		t.Fatalf("replaceWith failed after transient permission errors: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}
}

func TestReplaceDoesNotRetryNonTransientErrors(t *testing.T) {
	oldDelays := renameRetryDelays
	renameRetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { renameRetryDelays = oldDelays }()

	attempts := 0
	boom := errors.New("disk full")
	err := replaceWith(func(string, string) error {
		attempts++
		return boom
	}, "src", "dst")
	if !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}
	if attempts != 1 {
		t.Fatalf("expected 1 attempt for non-transient error, got %d", attempts)
	}
}

func TestReplaceOverwritesTargetFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "runtime.json")
	src := filepath.Join(dir, "runtime.tmp")
	if err := os.WriteFile(dst, []byte(`{"state":"old"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte(`{"state":"new"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(src, dst); err != nil {
		t.Fatalf("Replace() failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"state":"new"}` {
		t.Fatalf("unexpected dst content: %q", string(got))
	}
}
