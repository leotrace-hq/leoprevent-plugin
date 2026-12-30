package engine

import (
	"bytes"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/claude"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// panicCheck is a check that dies on its own goroutine, where main's recover cannot reach.
type panicCheck struct{ fakeCheck }

func (panicCheck) run(stopTurn, []transcript.Change) stopResult { panic("check blew up") }

// An unrecovered panic exits 2, which Claude Code reads as a block.
func TestAPanickingCheckFailsOpenAndKeepsTheOthers(t *testing.T) {
	var out bytes.Buffer

	code := runChecks(routerTurn(), []stopCheck{
		panicCheck{fakeCheck{label: "broken", always: true}},
		fakeCheck{label: "working", always: true, output: "kept"},
	}, &out)

	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if out.String() != "kept" {
		t.Errorf("output = %q, want the other check's", out.String())
	}
}

// fixTurnPanicReviewer panics on the fix turn's review only.
type fixTurnPanicReviewer struct{ *fakeReviewer }

func (fixTurnPanicReviewer) Review(string, []transcript.Change, wire.TurnMeta, string) (Result, error) {
	panic("fix-turn review blew up")
}

// The Stop waits for the fix turn's review on a channel, so a panic there must answer it too.
func TestAPanickingFixTurnReviewFailsOpenAndKeepsTheOutcome(t *testing.T) {
	r, stdin, x, _ := blockThenRewake(t, "engine-fixturn-panic")
	r.outcomeStillFiring = []wire.Finding{{Rule: "ssrf", Location: x + ":2"}}

	code, stdout, _ := runWith(claude.New(), fixTurnPanicReviewer{r}, stdin)

	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if !r.shipped || !strings.Contains(stdout, "ssrf") && !strings.Contains(stdout, "x.py") {
		t.Errorf("the fix check's own notice must still be shown, shipped=%v stdout=%q", r.shipped, stdout)
	}
	if !strings.Contains(stdout, "NOT reviewed") {
		t.Errorf("the notice must say the fix turn's code was not reviewed, stdout=%q", stdout)
	}
}
