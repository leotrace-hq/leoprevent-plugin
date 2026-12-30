package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/sweep"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func gitIn(t *testing.T,
	dir string,
	args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)
	out, err := exec.Command("git", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestResolveCountsAnUneditedFileInAnEditedBatchAsUnchanged(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/outcome" {
			_ = json.NewEncoder(w).Encode(wire.OutcomeResponse{Scored: true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	defer config.SetUserConfigDirForTest(tmp)()
	defer sweep.SetUserConfigDirForTest(tmp)()
	t.Setenv("HOME", tmp)
	t.Setenv("LEOPREVENT_LOG", filepath.Join(tmp, "client.log"))
	t.Setenv("LEOPREVENT_SERVER_URL", srv.URL)
	t.Setenv("LEOPREVENT_LICENSE_KEY", "lp_live_test")

	dir := disputeRepoDir(t)
	gitIn(t, dir, "commit", "-q", "-m", "base")
	base := gitIn(t, dir, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("q = 'select %s', (id,)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	edited := wire.Finding{Rule: "aikido:AIK_nosql", Location: "app.py:1", Issue: "user input reaches the query"}
	unedited := wire.Finding{Rule: "aikido:AIK_ssrf", Location: "ids.py:1", Issue: "user input reaches a fetch"}
	if err := sweep.Save(sweep.State{Tool: "aikido", Repo: disputeRepo,
		Open: []sweep.Open{{ReviewID: "rev_1", Commit: base, Findings: []wire.Finding{edited, unedited}, At: time.Now()}},
	}); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(tmp, "stdout")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = f

	// Act
	code := runSweepResolve(aikidoSweep, []string{"--agent", "claude"})

	// Assert
	os.Stdout = saved
	_ = f.Close()
	raw, _ := os.ReadFile(out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, raw)
	}
	var report resolveReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if len(report.Fixed) != 1 || len(report.StillOpen) != 0 || report.Unchanged != 1 || report.NotChecked != 0 {
		t.Fatalf("every finding must be counted once, got %+v", report)
	}
	state, _ := sweep.Load("aikido", disputeRepo)
	if len(state.Open) != 1 || len(state.Open[0].Findings) != 1 || state.Open[0].Findings[0].Location != "ids.py:1" {
		t.Fatalf("the unedited finding must stay open, got %+v", state.Open)
	}
}

func TestResolveReportsAFileThatCanNoLongerBeSentAsUnreadableNotUnchanged(t *testing.T) {
	// Arrange
	outcomes := 0
	var notice wire.SweepNoticeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/outcome":
			outcomes++
			_ = json.NewEncoder(w).Encode(wire.OutcomeResponse{Scored: true})
		case "/aikido/sweep/notice":
			_ = json.NewDecoder(r.Body).Decode(&notice)
			_ = json.NewEncoder(w).Encode(wire.SweepNoticeResponse{Notice: "> notice"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	defer config.SetUserConfigDirForTest(tmp)()
	defer sweep.SetUserConfigDirForTest(tmp)()
	t.Setenv("HOME", tmp)
	t.Setenv("LEOPREVENT_LOG", filepath.Join(tmp, "client.log"))
	t.Setenv("LEOPREVENT_SERVER_URL", srv.URL)
	t.Setenv("LEOPREVENT_LICENSE_KEY", "lp_live_test")

	dir := disputeRepoDir(t)
	gitIn(t, dir, "commit", "-q", "-m", "base")
	base := gitIn(t, dir, "rev-parse", "HEAD")
	if err := os.Remove(filepath.Join(dir, "app.py")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("ids.py", filepath.Join(dir, "app.py")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	linked := wire.Finding{Rule: "aikido:AIK_nosql", Location: "app.py:1", Issue: "user input reaches the query"}
	unedited := wire.Finding{Rule: "aikido:AIK_ssrf", Location: "ids.py:1", Issue: "user input reaches a fetch"}
	if err := sweep.Save(sweep.State{Tool: "aikido", Repo: disputeRepo,
		Open: []sweep.Open{{ReviewID: "rev_1", Commit: base, Findings: []wire.Finding{linked, unedited}, At: time.Now()}},
	}); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(tmp, "stdout")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = f

	// Act
	code := runSweepResolve(aikidoSweep, []string{"--agent", "claude"})

	// Assert
	os.Stdout = saved
	_ = f.Close()
	raw, _ := os.ReadFile(out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, raw)
	}
	var report resolveReport
	if err := json.Unmarshal(raw[strings.Index(string(raw), "{"):], &report); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if outcomes != 0 || report.Unchanged != 1 || len(report.Fixed) != 0 || len(report.StillOpen) != 0 {
		t.Fatalf("only the readable unchanged file counts as unchanged, got %+v", report)
	}
	if len(report.Unreadable) != 1 || report.Unreadable[0].Location != "app.py:1" || report.Unreadable[0].Reason != sweep.SkipSymlink {
		t.Fatalf("the symlinked file must be listed with its reason, got %+v", report.Unreadable)
	}
	if notice.Unchanged != 1 || notice.NotChecked != 1 || notice.Unreadable != 1 {
		t.Fatalf("the notice must count it as not checked, got %+v", notice)
	}
	state, _ := sweep.Load("aikido", disputeRepo)
	if len(state.Open) != 1 || len(state.Open[0].Findings) != 2 {
		t.Fatalf("both findings must stay open, got %+v", state.Open)
	}
}

func TestResolveRechecksAFindingWhoseFileTheFixDeleted(t *testing.T) {
	// Arrange
	var sent wire.OutcomeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/outcome" {
			_ = json.NewDecoder(r.Body).Decode(&sent)
			_ = json.NewEncoder(w).Encode(wire.OutcomeResponse{Scored: true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	defer config.SetUserConfigDirForTest(tmp)()
	defer sweep.SetUserConfigDirForTest(tmp)()
	t.Setenv("HOME", tmp)
	t.Setenv("LEOPREVENT_LOG", filepath.Join(tmp, "client.log"))
	t.Setenv("LEOPREVENT_SERVER_URL", srv.URL)
	t.Setenv("LEOPREVENT_LICENSE_KEY", "lp_live_test")

	dir := disputeRepoDir(t)
	gitIn(t, dir, "commit", "-q", "-m", "base")
	base := gitIn(t, dir, "rev-parse", "HEAD")
	if err := os.Remove(filepath.Join(dir, "app.py")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	deleted := wire.Finding{Rule: "flawzero:os-command-injection", Location: "app.py:1", Issue: "the command runs in a shell"}
	unedited := wire.Finding{Rule: "flawzero:ssrf", Location: "ids.py:1", Issue: "user input reaches a fetch"}
	if err := sweep.Save(sweep.State{Tool: "flawzero", Repo: disputeRepo,
		Open: []sweep.Open{{ReviewID: "rev_1", Commit: base, Findings: []wire.Finding{deleted, unedited}, At: time.Now()}},
	}); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(tmp, "stdout")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = f

	// Act
	code := runSweepResolve(flawZeroSweep, []string{"--agent", "claude"})

	// Assert
	os.Stdout = saved
	_ = f.Close()
	raw, _ := os.ReadFile(out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, raw)
	}
	var report resolveReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if len(report.Fixed) != 1 || report.Fixed[0] != "app.py:1" || report.Unchanged != 1 || report.NotChecked != 0 {
		t.Fatalf("the deleted file's finding must be re-checked and counted, got %+v", report)
	}
	if !sent.Resolution || len(sent.Findings) != 1 || sent.Findings[0].Location != "app.py:1" {
		t.Fatalf("outcome findings = %+v", sent.Findings)
	}
	if len(sent.Before) != 1 || sent.Before[0].FullContent == "" {
		t.Fatalf("the swept content must go as before, got %+v", sent.Before)
	}
	if len(sent.After) != 1 || sent.After[0].Path != "app.py" || !sent.After[0].Deleted || sent.After[0].FullContent != "" {
		t.Fatalf("the deleted file must go as its path and deleted only, got %+v", sent.After)
	}
}

// The re-check of a scanner's findings leaves out changed files that a review skips, and says how
// many. None of them goes as an unchanged file either: not one that the flagged file imports, and not
// one whose name looks like a --context file (LEO-1381). Notes with a line of a flagged file that can't be
// read, a secret file or an empty one, stay out too: that finding is not checked (LEO-1379).
func TestResolveLeavesOutChangesAFixCannotBeIn(t *testing.T) {
	// Arrange
	var got wire.OutcomeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/outcome" {
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(wire.OutcomeResponse{Scored: true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	defer config.SetUserConfigDirForTest(tmp)()
	defer sweep.SetUserConfigDirForTest(tmp)()
	t.Setenv("HOME", tmp)
	t.Setenv("LEOPREVENT_LOG", filepath.Join(tmp, "client.log"))
	t.Setenv("LEOPREVENT_SERVER_URL", srv.URL)
	t.Setenv("LEOPREVENT_LICENSE_KEY", "lp_live_test")

	dir := disputeRepoDir(t)
	writeFiles(t, dir, map[string]string{
		"app.py":             "from src.env.policy import run\nfrom src.build.rules import NAMES\nrun(name, NAMES)\n",
		"src/env/policy.py":  "def run(name, names): os.system(name)\n",
		"src/build/rules.py": "NAMES = {}\n",
		"policy.py":          "ALLOWED = {}\n",
		"lib/build/new.py":   "LIMIT = 1\n",
		"conf/.ENV":          "TOKEN=invented-4711\n",
		"settings.py":        "LIMITS = {'day': 10}\n",
	})
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "base")
	base := gitIn(t, dir, "rev-parse", "HEAD")
	writeFiles(t, dir, map[string]string{
		"src/env/policy.py":  "def run(name, names): subprocess.run(names[name])\n",
		"src/build/rules.py": "NAMES = {'list': 'ls'}\n",
		"docs/notes.md":      "# Notes\nTOKEN=invented-4711\nLIMITS = {'day': 10}\n",
		"settings.py":        "",
		"package-lock.json":  "{}\n",
		"build/policy.py":    "ALLOWED = {'ls'}\n",
		"lib/build/new.py":   "LIMIT = 2\n",
		"build/new.py":       "NEW = 1\n",
	})
	t.Chdir(dir)
	if err := sweep.Save(sweep.State{Tool: "aikido", Repo: disputeRepo, Open: []sweep.Open{{ReviewID: "rev_1", Commit: base, At: time.Now(),
		Findings: []wire.Finding{{Rule: "aikido:AIK_cmdi", Location: "app.py:2", Issue: "user input reaches a shell"},
			{Rule: "aikido:AIK_secret", Location: "conf/.ENV:1", Issue: "a key in a file"},
			{Rule: "aikido:AIK_limit", Location: "settings.py:1", Issue: "no limit per hour"}}}}}); err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = devNull
	defer func() { os.Stdout = stdout; _ = devNull.Close() }()

	// Act
	code := runSweepResolve(aikidoSweep, []string{"--agent", "claude", "--context", "policy.py", "--context", "build/new.py"})

	// Assert
	if code != 0 || got.SkippedFiles == nil || *got.SkippedFiles != 5 {
		t.Fatalf("exit %d, skipped_files %v, want 5", code, got.SkippedFiles)
	}
	if after := sentPaths(got.After); after != "app.py build/new.py src/env/policy.py" || len(got.Context) != 1 || got.Context[0].Path != "policy.py" {
		t.Errorf("after %q, context %+v", after, got.Context)
	}
	if len(got.Findings) != 1 || sentPaths(got.Before) != "app.py" {
		t.Errorf("a finding that can't be checked was sent: %+v, before %q", got.Findings, sentPaths(got.Before))
	}
}
