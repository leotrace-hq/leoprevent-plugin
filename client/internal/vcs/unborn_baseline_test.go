package vcs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func unbornRepo(t *testing.T) (dir, session string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	isolateSessionScratch(t)
	dir = t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "master")
	session = sanitize(t.Name())
	t.Cleanup(func() { _ = os.Remove(scratchPath(scopedSession(dir, session))) })
	return dir, session
}

func changedPaths(t *testing.T,
	dir string,
	session string) map[string]string {
	t.Helper()
	got, ok, skip, err := ChangedFiles(dir, session)
	if err != nil || !ok {
		t.Fatalf("ChangedFiles: ok=%v skip=%q err=%v", ok, skip, err)
	}
	out := map[string]string{}
	for _, c := range got {
		out[c.FilePath] = c.AddedText
	}
	return out
}

func TestUnbornRepoDoesNotReReportFilesStagedBeforeTheTurn(t *testing.T) {
	// Arrange
	dir, session := unbornRepo(t)
	writeFile(t, filepath.Join(dir, "Dockerfile"), "FROM alpine\n")
	writeFile(t, filepath.Join(dir, "a.ts"), "export const a = 1\n")
	writeFile(t, filepath.Join(dir, "b/c.ts"), "export const c = 2\n")
	gitRun(t, dir, "add", "-A")

	// Act
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	got := changedPaths(t, dir, session)

	// Assert
	if len(got) != 0 {
		t.Fatalf("files staged before the turn and untouched must not be reported, got %v", got)
	}
}

func TestUnbornRepoReportsOnlyThisTurnsEditToAStagedFile(t *testing.T) {
	// Arrange
	dir, session := unbornRepo(t)
	writeFile(t, filepath.Join(dir, "a.ts"), "export const a = 1\n")
	writeFile(t, filepath.Join(dir, "b.ts"), "export const b = 2\n")
	gitRun(t, dir, "add", "-A")
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}

	// Act
	writeFile(t, filepath.Join(dir, "a.ts"), "export const a = 1\nexport const evil = eval(x)\n")
	writeFile(t, filepath.Join(dir, "new.ts"), "export const n = 3\n")
	got := changedPaths(t, dir, session)

	// Assert
	if _, ok := got["b.ts"]; ok {
		t.Errorf("untouched staged b.ts was reported: %v", got)
	}
	if added, ok := got["a.ts"]; !ok || strings.Contains(added, "export const a = 1") || !strings.Contains(added, "eval(x)") {
		t.Errorf("a.ts must carry only this turn's line, got ok=%v added=%q", ok, added)
	}
	if _, ok := got["new.ts"]; !ok {
		t.Errorf("a file created this turn must be reported, got %v", got)
	}
}

func TestUnbornRepoKeepsUnstagedEditsToStagedFilesInTheBaseline(t *testing.T) {
	// Arrange
	dir, session := unbornRepo(t)
	writeFile(t, filepath.Join(dir, "a.ts"), "export const a = 1\n")
	gitRun(t, dir, "add", "-A")
	writeFile(t, filepath.Join(dir, "a.ts"), "export const a = 1\nexport const dev = 2\n")

	// Act
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	got := changedPaths(t, dir, session)

	// Assert
	if len(got) != 0 {
		t.Fatalf("an edit made before the turn is not this turn's work, got %v", got)
	}
}

func TestUnbornRepoReportsAFileTheAgentStagedAndCommittedFirst(t *testing.T) {
	// Arrange
	dir, session := unbornRepo(t)
	writeFile(t, filepath.Join(dir, "old.ts"), "export const o = 1\n")
	gitRun(t, dir, "add", "-A")
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}

	// Act
	writeFile(t, filepath.Join(dir, "new.ts"), "export const n = 2\n")
	gitRun(t, dir, "add", "new.ts")
	gitRun(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "first")
	got := changedPaths(t, dir, session)

	// Assert
	if _, ok := got["old.ts"]; ok {
		t.Errorf("old.ts was staged before the turn and must not be reported: %v", got)
	}
	if _, ok := got["new.ts"]; !ok {
		t.Errorf("new.ts was written this turn and must be reported: %v", got)
	}
}

func TestUnbornBaselineKeepsSecretContentOutOfThePinnedCommit(t *testing.T) {
	// Arrange
	noGitIdentity(t)
	dir, _ := unbornRepo(t)
	writeFile(t, filepath.Join(dir, "app.py"), "import os\n")
	writeFile(t, filepath.Join(dir, ".env"), "TOKEN=staged\n")
	writeFile(t, filepath.Join(dir, "deploy.pem"), "-----BEGIN KEY-----\n")
	gitRun(t, dir, "add", "-A")
	writeFile(t, filepath.Join(dir, ".env"), "TOKEN=unstaged\n")

	// Act
	block, err := captureRepo(dir, "test")

	// Assert
	if err != nil {
		t.Fatalf("captureRepo: %v", err)
	}
	ref := strings.SplitN(block, "\n", 2)[0]
	if ref == emptyTree {
		t.Fatalf("expected a baseline commit for staged files, got the empty tree")
	}
	files := gitOut(t, dir, "ls-tree", "-r", "--name-only", ref)
	if strings.Contains(files, ".env") || strings.Contains(files, "deploy.pem") {
		t.Errorf("baseline holds secret paths:\n%s", files)
	}
	if !strings.Contains(files, "app.py") {
		t.Errorf("baseline lost app.py:\n%s", files)
	}
	if staged := gitOut(t, dir, "diff", "--cached", "--name-only"); !strings.Contains(staged, ".env") || !strings.Contains(staged, "deploy.pem") {
		t.Errorf("the developer's real index changed; staged=%q", staged)
	}
	if pins := gitOut(t, dir, "for-each-ref", "--format=%(objectname)", baselineRefPrefix); pins != ref {
		t.Errorf("baseline commit must be pinned, pins=%q ref=%q", pins, ref)
	}
}
