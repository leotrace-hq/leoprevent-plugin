package main

import (
	"encoding/json"
	"io"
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

const disputeRepo = "github.com/acme/api"

type disputeHits struct {
	sweeps   []wire.SweepRequest
	outcomes []wire.OutcomeRequest
}

func disputeRepoDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", "https://" + disputeRepo + ".git"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	files := map[string]string{"app.py": "q = 'select ' + id\n", "ids.py": "def parse(v): return int(v)\n"}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "-C", dir, "add", "app.py", "ids.py").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}
	return dir
}

func runDisputeAgainst(t *testing.T,
	sweepReply wire.SweepResponse,
	args ...string) (int, string, disputeHits, sweep.State) {
	t.Helper()
	var hits disputeHits
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/aikido/sweep":
			var req wire.SweepRequest
			_ = json.Unmarshal(raw, &req)
			hits.sweeps = append(hits.sweeps, req)
			_ = json.NewEncoder(w).Encode(sweepReply)
		case "/outcome":
			var req wire.OutcomeRequest
			_ = json.Unmarshal(raw, &req)
			hits.outcomes = append(hits.outcomes, req)
			_ = json.NewEncoder(w).Encode(wire.OutcomeResponse{Scored: true})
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
	t.Chdir(disputeRepoDir(t))

	real := wire.Finding{Rule: "aikido:AIK_nosql", Location: "app.py:1", Issue: "user input reaches the query", SweepIssue: "41"}
	if err := sweep.Save(sweep.State{Tool: "aikido", Repo: disputeRepo,
		Open:      []sweep.Open{{ReviewID: "rev_1", Findings: []wire.Finding{real}, At: time.Now()}},
		Confirmed: []sweep.Open{{ReviewID: "rev_1", Findings: []wire.Finding{real}, At: time.Now()}},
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
	code := runSweepDispute(aikidoSweep, args, strings.NewReader("parse() in ids.py makes the id an int before the query\n"))
	os.Stdout = saved
	_ = f.Close()
	raw, _ := os.ReadFile(out)
	state, _ := sweep.Load("aikido", disputeRepo)
	return code, string(raw), hits, state
}

func TestADisputeTheJudgeAgreesWithIsAnsweredAndNoLongerTracked(t *testing.T) {
	// Arrange
	cleared := wire.SweepResponse{ReviewID: "rev_2", Checked: 1, Disputed: 1, DisputeOf: "41",
		Findings: []wire.Finding{{Rule: "aikido-fp:AIK_nosql", Location: "app.py:1", Issue: "the id is an int before the query"}}}

	// Act
	code, out, hits, state := runDisputeAgainst(t, cleared,
		"--review", "rev_1", "--location", "app.py:1", "--context", "ids.py", "--context", "missing.py", "--agent", "claude")

	// Assert
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(hits.sweeps) != 1 {
		t.Fatalf("want one re-judge, got %d", len(hits.sweeps))
	}
	req := hits.sweeps[0]
	if req.Dispute == nil || req.Dispute.Issue != "41" || !strings.Contains(req.Dispute.Reason, "parse() in ids.py") {
		t.Fatalf("the dispute must name the issue and carry the reason, got %+v", req.Dispute)
	}
	if req.Dispute.Rule != "aikido:AIK_nosql" || req.Dispute.Location != "app.py:1" {
		t.Fatalf("the dispute must carry the finding's rule and location so a re-minted issue id can still be matched, got %+v", req.Dispute)
	}
	if len(req.Files) != 1 || req.Files[0].Path != "app.py" || len(req.Context) != 1 || req.Context[0].Path != "ids.py" {
		t.Fatalf("the finding's file goes whole and the cited file as context, got files %+v context %+v", req.Files, req.Context)
	}
	if req.Meta.ReviewLane != wire.LaneAikidoSweep {
		t.Fatalf("lane = %q", req.Meta.ReviewLane)
	}
	if len(hits.outcomes) != 1 || hits.outcomes[0].ReviewID != "rev_2" || !strings.Contains(hits.outcomes[0].AgentResponse, "app.py:1: agree, false positive.") {
		t.Fatalf("an agreed dispute must be answered under the re-judge's review, got %+v", hits.outcomes)
	}
	var report disputeReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if report.Verdict != disputeFalsePositive || !report.Recorded || len(report.NotSent) != 1 || report.NotSent[0] != "missing.py" {
		t.Fatalf("report = %+v", report)
	}
	if len(state.Confirmed) != 0 || len(state.Open) != 0 {
		t.Fatalf("a dismissed finding must leave the saved sweep, got %+v", state)
	}
}

func TestADisputeTheJudgeRejectsStaysOpen(t *testing.T) {
	// Arrange
	held := wire.SweepResponse{ReviewID: "rev_2", Checked: 1, Real: 1, DisputeOf: "41",
		RealFindings: []wire.Finding{{Rule: "aikido:AIK_nosql", Location: "app.py:1", Issue: "int() runs after the query is built", Fix: "parse first"}}}

	// Act
	code, out, hits, state := runDisputeAgainst(t, held, "--review", "rev_1", "--location", "app.py:1")

	// Assert
	var report disputeReport
	_ = json.Unmarshal([]byte(out), &report)
	if code != 0 || report.Verdict != disputeReal || report.Reason != "int() runs after the query is built" || report.Fix != "parse first" {
		t.Fatalf("exit %d report %+v", code, report)
	}
	if len(hits.outcomes) != 0 {
		t.Fatal("a finding the judge still holds real must not be answered")
	}
	if len(state.Confirmed) != 1 || len(state.Open) != 1 {
		t.Fatalf("a held finding stays tracked, got %+v", state)
	}
}

func TestADisputeAgainstAServerWithoutDisputesRecordsNothing(t *testing.T) {
	// Arrange
	old := wire.SweepResponse{ReviewID: "rev_2", Checked: 2, Disputed: 1,
		Findings: []wire.Finding{{Rule: "aikido-fp:AIK_md5", Location: "app.py:1"}}}

	// Act
	code, _, hits, state := runDisputeAgainst(t, old, "--review", "rev_1", "--location", "app.py:1")

	// Assert
	if code != 1 || len(hits.outcomes) != 0 || len(state.Confirmed) != 1 {
		t.Fatalf("exit %d outcomes %d state %+v", code, len(hits.outcomes), state)
	}
}

func TestADisputeOfAFindingNotInTheSavedSweepSendsNothing(t *testing.T) {
	// Arrange
	any := wire.SweepResponse{DisputeOf: "41"}

	// Act
	code, _, hits, _ := runDisputeAgainst(t, any, "--review", "rev_9", "--location", "app.py:1")

	// Assert
	if code != 1 || len(hits.sweeps) != 0 {
		t.Fatalf("exit %d, sweeps %d", code, len(hits.sweeps))
	}
}
