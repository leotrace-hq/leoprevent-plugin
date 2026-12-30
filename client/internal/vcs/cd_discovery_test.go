package vcs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
)

func recordCommand(t *testing.T,
	command string,
	cwd string,
	sessionID string) {
	t.Helper()
	for _, p := range agent.BashPathCandidates(command) {
		if err := RecordEditedRepo(p, cwd, sessionID); err != nil {
			t.Fatalf("RecordEditedRepo(%q): %v", p, err)
		}
	}
}

func workspaceWithRepo(t *testing.T) (string, string) {
	t.Helper()
	workspace := resolveDir(t.TempDir())
	return workspace, seedRepoAt(t, filepath.Join(workspace, "project"), "app.py", "x = 1\n")
}

func ageFile(t *testing.T,
	path string) {
	t.Helper()
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func writeTool(t *testing.T,
	repo string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(repo, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "tools", "new.py"), []byte("import requests\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestACdIntoARepoRootBaselinesItBeforeTheWrite(t *testing.T) {
	needGit(t)
	for _, tc := range []struct{ name, command string }{
		{"absolute root", "cd %s && cat > tools/new.py <<'E'\nimport requests\nE"},
		{"trailing slash", "cd %s/ && cat > tools/new.py <<'E'\nimport requests\nE"},
		{"git dir", "ls %s/.git && cat > $OUT"},
		{"relative root", "cd ./project && cat > tools/new.py <<'E'\nimport requests\nE"},
		{"bare name", "cd project && cat > tools/new.py <<'E'\nimport requests\nE"},
		{"git -C bare name", "git -C project apply $PATCH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			workspace, repo := workspaceWithRepo(t)
			s := session(t, "vcs-cd-root")
			appendTo(t, filepath.Join(repo, "app.py"), "earlier = 1\n")
			if err := CaptureBaseline(workspace, s); err != nil {
				t.Fatal(err)
			}

			// Act
			recordCommand(t, strings.ReplaceAll(tc.command, "%s", repo), workspace, s)
			writeTool(t, repo)
			changes, ok, skip, info, err := ChangedFilesWithInfo(repo, s)

			// Assert
			if err != nil || !ok {
				t.Fatalf("ok=%v skip=%q err=%v, want the git path", ok, skip, err)
			}
			if len(info.HeadAnchored) != 0 {
				t.Fatalf("reviewed against HEAD (%v), want the turn-start baseline", info.HeadAnchored)
			}
			if got := paths(changes); len(got) != 1 || got[0] != "project/tools/new.py" {
				t.Fatalf("paths = %v, want only [project/tools/new.py]", got)
			}
			if len(changes[0].AddedLines) == 0 {
				t.Fatal("no added line numbers, so a finding could never be anchored as introduced")
			}
		})
	}
}

func TestAWorktreeOutsideTheCwdRepoIsBaselinedOnTheCd(t *testing.T) {
	needGit(t)
	// Arrange
	base := resolveDir(t.TempDir())
	cwd := seedRepoAt(t, filepath.Join(base, "main"), "app.py", "x = 1\n")
	other := seedRepoAt(t, filepath.Join(base, "scratch", "wt"), "engine.py", "y = 1\n")
	s := session(t, "vcs-cd-worktree")
	if err := CaptureBaseline(cwd, s); err != nil {
		t.Fatal(err)
	}

	// Act
	recordCommand(t, "cd "+other+" && python3 - <<'E'\nopen('engine.py','a').write('import requests')\nE", cwd, s)
	appendTo(t, filepath.Join(other, "engine.py"), "import requests\n")
	recordCommand(t, "cd "+other+"/sub && go test ./...", cwd, s)
	changes, ok, skip, _, err := ChangedFilesWithInfo(cwd, s)

	// Assert
	if err != nil || !ok {
		t.Fatalf("ok=%v skip=%q err=%v, want the git path", ok, skip, err)
	}
	if got := paths(changes); len(got) != 1 || got[0] != "wt/engine.py" {
		t.Fatalf("paths = %v, want [wt/engine.py]", got)
	}
}

func TestAnUnnamedCdIntoARepoFallsBackToHead(t *testing.T) {
	needGit(t)
	// Arrange
	workspace, repo := workspaceWithRepo(t)
	s := session(t, "vcs-cd-unnamed")
	if err := CaptureBaseline(workspace, s); err != nil {
		t.Fatal(err)
	}

	// Act
	recordCommand(t, "cd $REPO && cat > $OUT", workspace, s)
	writeTool(t, repo)
	changes, ok, skip, info, err := ChangedFilesWithInfo(repo, s)

	// Assert
	if err != nil || !ok {
		t.Fatalf("ok=%v skip=%q err=%v, want the HEAD fallback", ok, skip, err)
	}
	if got := paths(changes); len(got) != 1 || got[0] != "project/tools/new.py" {
		t.Fatalf("paths = %v, want [project/tools/new.py]", got)
	}
	if len(info.HeadAnchored) != 1 || info.HeadAnchored[0] != "project" {
		t.Fatalf("HeadAnchored = %v, want [project] so nothing is force-fixed", info.HeadAnchored)
	}
}

func TestAnUnnamedCdIntoARepoWithOnlyOlderWorkReviewsNothing(t *testing.T) {
	needGit(t)
	// Arrange
	workspace, repo := workspaceWithRepo(t)
	s := session(t, "vcs-cd-older")
	appendTo(t, filepath.Join(repo, "app.py"), "earlier = 1\n")
	ageFile(t, filepath.Join(repo, "app.py"))
	if err := CaptureBaseline(workspace, s); err != nil {
		t.Fatal(err)
	}

	// Act
	changes, ok, skip, _, _ := ChangedFilesWithInfo(repo, s)

	// Assert
	if ok || len(changes) != 0 || skip != SkipNoBaselineFile {
		t.Fatalf("ok=%v skip=%q paths=%v, want an unreviewed turn", ok, skip, paths(changes))
	}
}

func TestAFailedCaptureIsStillReportedInsideARepo(t *testing.T) {
	needGit(t)
	// Arrange
	_, repo := workspaceWithRepo(t)
	s := session(t, "vcs-cd-failed")
	scoped := scopedSession(repo, s)
	markTurnStart(scoped)
	if err := os.WriteFile(captureFailedPath(scoped), []byte("git timed out"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTool(t, repo)

	// Act
	_, ok, skip, _, _ := ChangedFilesWithInfo(repo, s)

	// Assert
	if ok || skip != SkipCaptureFailed {
		t.Fatalf("ok=%v skip=%q, want %q", ok, skip, SkipCaptureFailed)
	}
}
