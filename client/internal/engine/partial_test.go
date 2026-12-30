package engine

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/claude"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/notify"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/review"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func TestPartlyReviewedTurnIsAlwaysSaid(t *testing.T) {
	session := "engine-partial"
	notify.Clear(session)
	t.Cleanup(func() { notify.Clear(session); outcome.Clear(session) })

	refused := &review.SkipError{Reason: review.SkipServerError,
		Notice: &wire.ServerNotice{ID: "credits", Message: "Out of credits.", ActionURL: "https://example.com/buy"}}
	for name, r := range map[string]*fakeReviewer{
		"clean":    {unreviewed: []string{"late.py"}},
		"findings": {unreviewed: []string{"late.py"}, prompt: "FIX THIS", pending: &outcome.Pending{ReviewID: "rid-p"}},
		"refused":  {unreviewed: []string{"late.py"}, unreviewedErr: refused},
	} {
		// Twice: it is about this turn's files, so it isn't limited to once a session.
		for range 2 {
			code, stdout, _ := runWith(claude.New(), r, hintStdin(t, session))
			if code != 0 || !strings.Contains(stdout, "NOT reviewed: late.py") {
				t.Errorf("%s: code=%d, the unreviewed file isn't named: %s", name, code, stdout)
			}
			if r.unreviewedErr != nil && !strings.Contains(stdout, "Out of credits. https://example.com/buy") {
				t.Errorf("%s: the server's reason is missing: %s", name, stdout)
			}
			if r.prompt != "" && !strings.Contains(reason(t, stdout), "NOT reviewed: late.py") {
				t.Errorf("%s: the agent isn't asked to repeat it: %s", name, stdout)
			}
			if blocked := strings.Contains(stdout, `"decision":"block"`); blocked != (r.prompt != "") {
				t.Errorf("%s: blocked=%v: %s", name, blocked, stdout)
			}
			outcome.Clear(session)
		}
	}
}

func TestFailedFixTurnReviewIsSaid(t *testing.T) {
	r, stdin, _, y := blockThenRewake(t, "engine-fixturn-failed")
	r.err = errors.New("timed out")
	_, stdout, _ := runWith(claude.New(), r, stdin)
	if !strings.Contains(stdout, "NOT reviewed") || !strings.Contains(stdout, filepath.Base(y)) {
		t.Errorf("the unreviewed fix isn't named: %s", stdout)
	}
}

func TestParkedOutcomesBeyondTheBudgetWaitForTheNextStop(t *testing.T) {
	session := "engine-parked-budget"
	prev := resolveBudget
	resolveBudget = 0
	t.Cleanup(func() { resolveBudget = prev; outcome.TakeParked(session) })
	if err := outcome.Park(session, outcome.Pending{ReviewID: "rid-late", Recovery: &outcome.Recovery{}}); err != nil {
		t.Fatal(err)
	}
	r := &fakeReviewer{}
	if shipRecovery(r, session, slog.Default()) || r.shipCount != 0 {
		t.Error("nothing may be sent once the budget is spent")
	}
	if got := outcome.TakeParked(session); len(got) != 1 || got[0].ReviewID != "rid-late" {
		t.Errorf("the outcome must be kept, got %+v", got)
	}
}

func TestFixTurnReviewsUnchangedFilesTheFirstReviewMissed(t *testing.T) {
	before := []wire.ChangedFile{{Path: "seen.py", AddedText: "a"}, {Path: "late.py", AddedText: "b"}}
	after := []transcript.Change{{FilePath: "seen.py", AddedText: "a"}, {FilePath: "late.py", AddedText: "b"}}
	got := fixTurnChanges(before, []string{"late.py"}, after)
	if len(got) != 1 || got[0].FilePath != "late.py" || got[0].AddedText != "b" {
		t.Errorf("only the missed file is new to the review, whole: %+v", got)
	}
}

func TestRecoverySkipsFilesTheReviewMissed(t *testing.T) {
	p := &outcome.Pending{Unreviewed: []string{"late.py"}, Before: []wire.ChangedFile{{Path: "a.py"}, {Path: "late.py"}}}
	root := t.TempDir()
	prepareRecovery(p, root, []transcript.Change{{FilePath: "a.py", RepoRoot: root}, {FilePath: "late.py", RepoRoot: root}}, wire.TurnMeta{})
	if len(p.Sources) != 1 || p.Sources[0].Path != "a.py" {
		t.Errorf("want only the reviewed file as a source, got %+v", p.Sources)
	}
}

func TestRecoveryIgnoresLargeUntouchedMissedFiles(t *testing.T) {
	dir := t.TempDir()
	session := "recover-missed-" + filepath.Base(dir)
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
	seedRepo(t, dir)
	if err := vcs.CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("app.py", "import os\nos.system(input())\n")
	// Body and added text each count, so these two alone pass the 256 KiB recovery budget.
	large := strings.Repeat("value = compute(1)\n", 80*1024/19)
	write("late1.py", large)
	write("late2.py", large)
	r := &fakeReviewer{prompt: "Fix it", snapshotBefore: true, unreviewed: []string{"late1.py", "late2.py"},
		pending: &outcome.Pending{ReviewID: "original", Unreviewed: []string{"late1.py", "late2.py"},
			Findings: []wire.Finding{{Rule: "command-injection", Location: "app.py:2"}}}}
	ev := agent.Event{Name: "Stop", SessionID: session, Cwd: dir}
	var out, stderr bytes.Buffer
	Run(claude.New(), r, ev, &out, &stderr)
	write("app.py", "import os\n")
	ev.Name = "UserPromptSubmit"
	CaptureRecovery(claude.New(), &fakeReviewer{}, ev)()
	p, ok := outcome.Load(session)
	if !ok || p.Recovery == nil {
		t.Fatal("the interrupted fix was not captured")
	}
	if len(p.Before) != 1 || len(p.Recovery.After) != 1 || p.Recovery.After[0].Path != "app.py" {
		t.Errorf("want app.py alone on both sides, got %d before and %d after", len(p.Before), len(p.Recovery.After))
	}
}
