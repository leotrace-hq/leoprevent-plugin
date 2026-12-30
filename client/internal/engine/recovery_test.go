package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/claude"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/codex"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func TestRecoveryAfterCancellation(
	t *testing.T,
) {
	for _, a := range []agent.Agent{claude.New(), codex.New()} {
		for _, newEdit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/new-edit=%v", a.Name(), newEdit), func(t *testing.T) {
				dir := t.TempDir()
				session := "recover-" + filepath.Base(dir)
				t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
				seedRepo(t, dir)
				if err := vcs.CaptureBaseline(dir, session); err != nil {
					t.Fatal(err)
				}
				vulnerable := "import os\nos.system(input())\n"
				path := filepath.Join(dir, "app.py")
				if err := os.WriteFile(path, []byte(vulnerable), 0600); err != nil {
					t.Fatal(err)
				}
				ev := agent.Event{Name: "Stop", SessionID: session, Cwd: dir}
				r := &fakeReviewer{prompt: "Fix the command injection", pending: &outcome.Pending{ReviewID: "original", Before: []wire.ChangedFile{{Path: "app.py", FullContent: vulnerable}}}}
				var out, stderr bytes.Buffer
				Run(a, r, ev, &out, &stderr)
				if !r.called || !strings.Contains(out.String(), "block") {
					t.Fatalf("expected initial block: %s %s", out.String(), stderr.String())
				}
				if err := os.WriteFile(path, []byte("import os\n"), 0600); err != nil {
					t.Fatal(err)
				}
				ev.Name = "UserPromptSubmit"
				CaptureRecovery(a, r, ev)()
				p, ok := outcome.Load(session)
				if !ok || p.Recovery == nil {
					t.Fatal("cancelled turn was not captured")
				}
				if err := vcs.CaptureBaseline(dir, session); err != nil {
					t.Fatal(err)
				}
				if newEdit {
					if err := os.WriteFile(path, []byte(vulnerable), 0600); err != nil {
						t.Fatal(err)
					}
				}
				CaptureRecovery(a, r, ev)()
				r = &fakeReviewer{}
				ev.Name = "Stop"
				ev.LastAssistantMessage = "unrelated new reply"
				out.Reset()
				Run(a, r, ev, &out, &stderr)
				if !r.shipped || r.shippedPending.ReviewID != "original" {
					t.Fatal("original outcome not delivered")
				}
				if len(r.shippedAfter) != 1 || r.shippedAfter[0].FullContent != "import os\n" {
					t.Fatalf("wrong recovery snapshot: %+v", r.shippedAfter)
				}
				if r.shippedResponse != "" || r.shippedMeta.DurationMs != 0 || r.shippedMeta.InputTokens != 0 {
					t.Fatalf("new turn attributed to recovery: %+v", r.shippedMeta)
				}
				if r.called != newEdit {
					t.Fatalf("current turn review=%v, want %v", r.called, newEdit)
				}
				if _, ok := outcome.Load(session); ok {
					t.Fatal("delivered recovery retained")
				}
				r = &fakeReviewer{}
				Run(a, r, ev, &out, &stderr)
				if r.shipped {
					t.Fatal("duplicate recovery")
				}
			})
		}
	}
}

func TestRecoveryRejectsUnavailableSource(
	t *testing.T,
) {
	for _, kind := range []string{"escape", "directory", "dangling", "root-gone"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			session := filepath.Base(dir)
			t.Cleanup(func() { outcome.Clear(session) })
			path := filepath.Join(dir, "app.py")
			root := dir
			if kind == "dangling" {
				if err := os.Symlink(filepath.Join(dir, "gone.py"), path); err != nil {
					t.Skip(err)
				}
			}
			if kind == "root-gone" {
				root = filepath.Join(dir, "removed-worktree")
			}
			if kind == "escape" {
				other := filepath.Join(t.TempDir(), "private.py")
				if err := os.WriteFile(other, []byte("private"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, path); err != nil {
					t.Skip(err)
				}
			}
			if kind == "directory" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			p := outcome.Pending{ReviewID: "r", Sources: []outcome.Source{{Path: "app.py", Root: root, Relative: "app.py"}}}
			if err := outcome.Remember(session, p); err != nil {
				t.Fatal(err)
			}
			CaptureRecovery(claude.New(), &fakeReviewer{}, agent.Event{SessionID: session, Cwd: dir})()
			got, ok := outcome.Load(session)
			if !ok || got.Recovery != nil {
				t.Fatal("unavailable source must not be scored as fixed")
			}
		})
	}
}

// A flagged file deleted before the next prompt is captured as Deleted with no body, so
// the re-judge can credit the deletion instead of resolving it as unverifiable (LEO-516).
func TestRecoveryCapturesDeletedSource(
	t *testing.T,
) {
	dir := t.TempDir()
	session := filepath.Base(dir)
	t.Cleanup(func() { outcome.Clear(session) })
	p := outcome.Pending{ReviewID: "r", Sources: []outcome.Source{{Path: "app.py", Root: dir, Relative: "app.py"}}}
	if err := outcome.Remember(session, p); err != nil {
		t.Fatal(err)
	}
	CaptureRecovery(claude.New(), &fakeReviewer{}, agent.Event{SessionID: session, Cwd: dir})()
	got, ok := outcome.Load(session)
	if !ok || got.Recovery == nil {
		t.Fatal("deleted source not captured")
	}
	want := []wire.ChangedFile{{Path: "app.py", Deleted: true}}
	if fmt.Sprint(got.Recovery.After) != fmt.Sprint(want) {
		t.Fatalf("recovery After = %+v, want %+v", got.Recovery.After, want)
	}
	r := &fakeReviewer{}
	if !shipRecovery(r, session, slog.New(slog.NewTextHandler(io.Discard, nil))) || !r.shipped {
		t.Fatal("recovery not shipped")
	}
	if len(r.shippedAfter) != 1 || !r.shippedAfter[0].Deleted || r.shippedAfter[0].FullContent != "" {
		t.Fatalf("Deleted lost on the way to ShipOutcome: %+v", r.shippedAfter)
	}
}

func TestNormalCompletionTakesPrecedenceOverRecovery(
	t *testing.T,
) {
	dir := t.TempDir()
	session := "normal-" + filepath.Base(dir)
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
	seedRepo(t, dir)
	if err := vcs.CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	fixed := "import os\nprint('final fix')\n"
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(fixed), 0600); err != nil {
		t.Fatal(err)
	}
	p := outcome.Pending{ReviewID: "r", Recovery: &outcome.Recovery{After: []wire.ChangedFile{{Path: "app.py", FullContent: "stale snapshot"}}}}
	if err := outcome.Remember(session, p); err != nil {
		t.Fatal(err)
	}
	r := &fakeReviewer{}
	var out, stderr bytes.Buffer
	Run(claude.New(), r, agent.Event{Name: "Stop", SessionID: session, Cwd: dir, StopHookActive: true}, &out, &stderr)
	if !r.shipped || len(r.shippedAfter) != 1 || r.shippedAfter[0].FullContent != fixed {
		t.Fatalf("normal outcome replaced by stale snapshot: %+v", r.shippedAfter)
	}
}

// A fix that returns a flagged file to its turn-start state leaves it with no diff, so the
// git path no longer lists it. The outcome must still carry the file as it now stands, or
// the re-judge sees nothing in AFTER and records the fix as declined (LEO-485). A deleted
// file is the one that must stay absent: there is nothing to read, and still-firing is the
// honest verdict for a fix nobody can see.
func TestOutcomeCarriesAFlaggedFileTheFixReverted(
	t *testing.T,
) {
	for _, a := range []agent.Agent{claude.New(), codex.New()} {
		for _, deleted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/deleted=%v", a.Name(), deleted), func(t *testing.T) {
				dir := t.TempDir()
				session := "reverted-" + filepath.Base(dir)
				t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
				seedRepo(t, dir)
				if err := vcs.CaptureBaseline(dir, session); err != nil {
					t.Fatal(err)
				}
				vulnerable := "import os\nos.system(input())\n"
				path := filepath.Join(dir, "app.py")
				if err := os.WriteFile(path, []byte(vulnerable), 0600); err != nil {
					t.Fatal(err)
				}
				ev := agent.Event{Name: "Stop", SessionID: session, Cwd: dir}
				r := &fakeReviewer{prompt: "Fix the command injection", pending: &outcome.Pending{ReviewID: "r", Before: []wire.ChangedFile{{Path: "app.py", FullContent: vulnerable}}}}
				var out, stderr bytes.Buffer
				Run(a, r, ev, &out, &stderr)
				if !r.called || !strings.Contains(out.String(), "block") {
					t.Fatalf("expected initial block: %s %s", out.String(), stderr.String())
				}
				// The fix: take out the line this turn added, which is the whole of this
				// turn's change to the file.
				if deleted {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte("import os\n"), 0600); err != nil {
					t.Fatal(err)
				}
				r = &fakeReviewer{}
				ev.StopHookActive = true
				Run(a, r, ev, &out, &stderr)
				if !r.shipped {
					t.Fatal("outcome not shipped")
				}
				if deleted {
					// Sent as a deletion, not left out: left out, the re-judge resolves it
					// as unverifiable and records a real fix as declined (LEO-516). app.py is
					// tracked (seedRepo), so git reports it deleted WITH its former content
					// (LEO-483); that content must never ship as the after-state.
					if len(r.shippedAfter) != 1 || r.shippedAfter[0].FilePath != "app.py" || !r.shippedAfter[0].Deleted || r.shippedAfter[0].FullContent != "" || r.shippedAfter[0].RemovedText != "" {
						t.Fatalf("deleted file not sent as Deleted: %+v", r.shippedAfter)
					}
					return
				}
				if len(r.shippedAfter) != 1 || r.shippedAfter[0].FilePath != "app.py" || r.shippedAfter[0].FullContent != "import os\n" {
					t.Fatalf("reverted file missing from the outcome: %+v", r.shippedAfter)
				}
			})
		}
	}
}

// countingReviewer counts ShipOutcome calls safely across goroutines; everything
// else is the ordinary fake.
type countingReviewer struct {
	*fakeReviewer
	ships atomic.Int32
}

func (c *countingReviewer) ShipOutcome(outcome.Pending, []transcript.Change, string, wire.TurnMeta) ([]wire.Finding, []wire.Finding, error) {
	c.ships.Add(1)
	return nil, nil, nil
}

// Concurrent Stop hooks on one session must ship a captured recovery once, not once
// per hook that saw the record.
func TestConcurrentShipRecoveryShipsOnce(
	t *testing.T,
) {
	session := "ship-once-" + filepath.Base(t.TempDir())
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	for round := 0; round < 25; round++ {
		p := outcome.Pending{ReviewID: "captured", Recovery: &outcome.Recovery{After: []wire.ChangedFile{{Path: "app.py", FullContent: "import os\n"}}}}
		if err := outcome.Remember(session, p); err != nil {
			t.Fatal(err)
		}
		r := &countingReviewer{fakeReviewer: &fakeReviewer{}}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				shipRecovery(r, session, log)
			}()
		}
		close(start)
		wg.Wait()
		if got := r.ships.Load(); got != 1 {
			t.Fatalf("round %d: recovery shipped %d times, want 1", round, got)
		}
	}
}

// A record with no recovery yet belongs to a turn still in progress: shipRecovery
// must leave it for the normal final Stop, not consume it.
func TestShipRecoveryLeavesUncapturedRecord(
	t *testing.T,
) {
	session := "uncaptured-" + filepath.Base(t.TempDir())
	t.Cleanup(func() { outcome.Clear(session) })
	if err := outcome.Remember(session, outcome.Pending{ReviewID: "pending"}); err != nil {
		t.Fatal(err)
	}
	if shipRecovery(&fakeReviewer{}, session, slog.New(slog.NewTextHandler(io.Discard, nil))) {
		t.Fatal("nothing to recover, must not report a shipment")
	}
	if p, ok := outcome.Load(session); !ok || p.ReviewID != "pending" {
		t.Fatal("uncaptured record must survive shipRecovery")
	}
}

// A fix check that failed on our side is kept with the after-state, reply and meta the
// post-fix Stop sent, and the next Stop sends it again (LEO-496).
func TestTransientOutcomeFailureIsRetriedAtTheNextStop(
	t *testing.T,
) {
	session := "transient-" + filepath.Base(t.TempDir())
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session); outcome.TakeParked(session) })
	if err := outcome.Remember(session, outcome.Pending{ReviewID: "rid-1", Findings: []wire.Finding{{Rule: "ssrf"}}}); err != nil {
		t.Fatal(err)
	}
	r := &fakeReviewer{shipErr: fmt.Errorf("POST /outcome: %w: status 502", outcome.ErrTransient)}
	stdin := fmt.Sprintf(`{"stop_hook_active":true,"session_id":%q,"transcript_path":"/nonexistent/x.jsonl","last_assistant_message":"I resolved the URL to an IP."}`, session)
	if code, _, _ := runWith(claude.New(), r, stdin); code != 0 {
		t.Fatalf("a failed delivery must still fail open, got code=%d", code)
	}

	r2 := &fakeReviewer{}
	if !shipRecovery(r2, session, slog.New(slog.NewTextHandler(io.Discard, nil))) {
		t.Fatal("the kept outcome must be delivered at the next Stop")
	}
	if r2.shippedPending.ReviewID != "rid-1" || r2.shippedResponse != "I resolved the URL to an IP." {
		t.Errorf("the retry must send the same review and reply, got %+v reply=%q", r2.shippedPending, r2.shippedResponse)
	}
	if r2.shippedMeta.Agent == "" {
		t.Error("the retry must send the post-fix Stop's meta, not an empty one")
	}
	if parked := outcome.TakeParked(session); len(parked) != 0 {
		t.Errorf("a delivered outcome must not stay parked, got %+v", parked)
	}
}

// A delivery that keeps failing is dropped after MaxDeliveries tries, and one that
// failed for a reason a retry cannot cure (a 4xx) is not kept at all.
func TestUndeliverableOutcomeIsNotKeptForever(
	t *testing.T,
) {
	session := "undeliverable-" + filepath.Base(t.TempDir())
	t.Cleanup(func() { outcome.Clear(session); outcome.TakeParked(session) })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	captured := outcome.Pending{ReviewID: "rid-1", Recovery: &outcome.Recovery{After: []wire.ChangedFile{{Path: "app.py", FullContent: "x"}}}}
	if err := outcome.Remember(session, captured); err != nil {
		t.Fatal(err)
	}
	r := &fakeReviewer{shipErr: fmt.Errorf("%w: connection refused", outcome.ErrTransient)}
	tries := 0
	for shipRecovery(r, session, log) {
		tries++
		if tries > outcome.MaxDeliveries {
			t.Fatal("a failing outcome must stop being retried")
		}
	}
	if tries != outcome.MaxDeliveries {
		t.Errorf("want %d tries in all, got %d", outcome.MaxDeliveries, tries)
	}

	if err := outcome.Remember(session, captured); err != nil {
		t.Fatal(err)
	}
	r.shipErr = errors.New("POST /outcome: status 400: invalid request body")
	shipRecovery(r, session, log)
	if parked := outcome.TakeParked(session); len(parked) != 0 {
		t.Errorf("a 4xx failure must not be kept, got %+v", parked)
	}
}

func TestRecoveredFixCheckCarriesTheAgentsReply(
	t *testing.T,
) {
	// Arrange
	dir := t.TempDir()
	session := "recover-reply-" + filepath.Base(dir)
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
	seedRepo(t, dir)
	if err := vcs.CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	vulnerable := "import os\nos.system(input())\n"
	path := filepath.Join(dir, "app.py")
	if err := os.WriteFile(path, []byte(vulnerable), 0600); err != nil {
		t.Fatal(err)
	}
	a := replyAgent{Agent: claude.New(), reply: "This is a test fixture, so I left it."}
	ev := agent.Event{Name: "Stop", SessionID: session, Cwd: dir}
	r := &fakeReviewer{prompt: "Fix the command injection", pending: &outcome.Pending{ReviewID: "original", Before: []wire.ChangedFile{{Path: "app.py", FullContent: vulnerable}}}}
	var out, stderr bytes.Buffer
	Run(a, r, ev, &out, &stderr)

	// Act
	ev.Name = "UserPromptSubmit"
	CaptureRecovery(a, r, ev)()

	// Assert
	p, ok := outcome.Load(session)
	if !ok || p.Recovery == nil {
		t.Fatal("cancelled turn was not captured")
	}
	if p.Recovery.Reply != a.reply {
		t.Fatalf("recovered reply %q, want %q", p.Recovery.Reply, a.reply)
	}
}

// The outcome's read-back egresses a flagged file exactly as the review does (LEO-637):
// never a secret path, never through a symlink, never a special file.
func TestRecoveryContentRefusesWhatTheReviewRefuses(t *testing.T) {
	// Arrange
	dir := t.TempDir()
	const token = "API_TOKEN=dummy-0123456789"
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".env", token+"\n")
	write("settings.py", "x = 1\n")
	write("ok.py", "ok = 1\n")
	if err := os.Symlink(".env", filepath.Join(dir, "config.py")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("settings.py", filepath.Join(dir, "alias.py")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		rel  string
		want string
	}{{".env", ""}, {"config.py", ""}, {"alias.py", ""}, {"ok.py", "ok = 1\n"}} {
		// Act
		body, err := recoveryContent(outcome.Source{Path: tc.rel, Root: dir, Relative: tc.rel})

		// Assert
		if tc.want == "" && err == nil {
			t.Errorf("%s: read %q, want a refusal", tc.rel, body)
		}
		if tc.want != "" && (err != nil || body != tc.want) {
			t.Errorf("%s: got %q, %v", tc.rel, body, err)
		}
		if strings.Contains(body, token) {
			t.Errorf("%s: the secret left the disk", tc.rel)
		}
	}
}
