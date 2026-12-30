package vcs

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// countGit puts a git on PATH that logs each call's arguments before running the real one, and
// returns a func that counts the calls whose arguments contain a string.
func countGit(t *testing.T) func(args string) int {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the shim is a shell script")
	}
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	shim := "#!/bin/sh\necho \"$*\" >> '" + log + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(shim), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func(args string) int {
		calls, _ := os.ReadFile(log)
		return strings.Count(string(calls), args)
	}
}

func TestCaptureListsUntrackedFilesOnce(t *testing.T) {
	dir, _ := initRepo(t)
	writeAged(t, filepath.Join(dir, "new.py"), "x = 1\n", time.Hour)
	calls := countGit(t)

	block, err := captureRepo(dir, "capture-listing")

	if err != nil {
		t.Fatal(err)
	}
	if n := calls("ls-files --others"); n != 1 {
		t.Errorf("untracked files listed %d times, want once", n)
	}
	if !strings.Contains(block, "\tnew.py\n") || !strings.Contains(block, untrackedBlobPrefix) {
		t.Errorf("the snapshot must still hold the file's fingerprint and its blob:\n%s", block)
	}
}

// ls-files lists only the current folder, relative to it, so a session started in a subfolder
// recorded none of the untracked files and they were all reviewed as written this turn.
func TestCaptureFromASubfolderKnowsWhatWasUntracked(t *testing.T) {
	dir, session := initRepo(t)
	writeAged(t, filepath.Join(dir, "top.py"), "x = 1\n", time.Hour)
	writeAged(t, filepath.Join(dir, "sub", "in.py"), "x = 1\n", time.Hour)
	cwd := filepath.Join(dir, "sub")
	if err := CaptureBaseline(cwd, session); err != nil {
		t.Fatal(err)
	}
	writeAged(t, filepath.Join(dir, "sub", "new.py"), "y = 2\n", 0)

	got := changedSet(t, cwd, session)

	if len(got) != 1 || !got["sub/new.py"] {
		t.Errorf("reviewed %v, want only sub/new.py", got)
	}
}
