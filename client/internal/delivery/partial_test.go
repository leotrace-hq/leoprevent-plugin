package delivery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/engine"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// threeBatches is a change set that needs one /review per file.
func threeBatches() []transcript.Change {
	big := strings.Repeat("x", limits.MaxReviewBytes/2+1024)
	return []transcript.Change{{FilePath: "a.py", AddedText: big}, {FilePath: "b.py", AddedText: big}, {FilePath: "c.py", AddedText: big}}
}

// batchServer answers /review with one finding per file; from request failFrom on it answers 400.
func batchServer(t *testing.T, calls *int, failFrom int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/review" {
			http.NotFound(w, r)
			return
		}
		*calls++
		if failFrom > 0 && *calls >= failFrom {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req wire.ReviewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := wire.ReviewResponse{Verdict: "violation", ReviewID: req.ReviewID}
		for _, c := range req.Changes {
			resp.Findings = append(resp.Findings, wire.Finding{Rule: "ssrf", Location: c.Path + ":1"})
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestReviewOutOfTimeKeepsFinishedBatches(t *testing.T) {
	calls := 0
	srv := batchServer(t, &calls, 0)
	cfg := &config.Config{ServerURL: srv.URL, Tier: config.TierCloud}

	// The hook has 50s left: the first batch runs, no further one starts.
	r, err := NewForHook(cfg, time.Now().Add(50*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Review("", threeBatches(), wire.TurnMeta{}, "")
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if calls != 1 || len(res.Findings) != 1 || res.Prompt == "" {
		t.Fatalf("calls=%d findings=%d prompt=%q: want the first batch's finding delivered", calls, len(res.Findings), res.Prompt)
	}
	if want := []string{"b.py", "c.py"}; !reflect.DeepEqual(res.Unreviewed, want) {
		t.Errorf("Unreviewed = %v, want %v", res.Unreviewed, want)
	}
	// /outcome needs every file in Before, or an unchanged turn reads as a fix; the check after
	// the agent's fix needs to know which of them were never reviewed.
	if res.Pending == nil || len(res.Pending.Before) != 3 || !reflect.DeepEqual(res.Pending.Unreviewed, res.Unreviewed) {
		t.Errorf("Pending must hold every file and name the unreviewed ones")
	}
}

func TestReviewWithTimeOrNoHookReviewsEveryBatch(t *testing.T) {
	calls := 0
	srv := batchServer(t, &calls, 0)
	cfg := &config.Config{ServerURL: srv.URL, Tier: config.TierCloud}
	hook, _ := NewForHook(cfg, time.Now().Add(limits.HookReviewDeadline))
	headless, _ := New(cfg)
	for _, r := range []engine.Reviewer{hook, headless} {
		calls = 0
		res, err := r.Review("", threeBatches(), wire.TurnMeta{}, "")
		if err != nil || calls != 3 || len(res.Unreviewed) != 0 || len(res.Findings) != 3 {
			t.Errorf("calls=%d unreviewed=%v findings=%d err=%v", calls, res.Unreviewed, len(res.Findings), err)
		}
	}
}

func TestLaterBatchFailureKeepsEarlierFindings(t *testing.T) {
	calls := 0
	srv := batchServer(t, &calls, 2)
	r, _ := New(&config.Config{ServerURL: srv.URL, Tier: config.TierCloud})
	res, err := r.Review("", threeBatches(), wire.TurnMeta{}, "")
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if want := []string{"b.py", "c.py"}; calls != 2 || len(res.Findings) != 1 || !reflect.DeepEqual(res.Unreviewed, want) {
		t.Errorf("calls=%d findings=%d unreviewed=%v", calls, len(res.Findings), res.Unreviewed)
	}
}

func TestOutcomeLeavesOutUntouchedUnreviewedFiles(t *testing.T) {
	var got wire.OutcomeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(wire.OutcomeResponse{Scored: true})
	}))
	t.Cleanup(srv.Close)
	r, _ := New(&config.Config{ServerURL: srv.URL, Tier: config.TierCloud})
	file := func(p, s string) wire.ChangedFile { return wire.ChangedFile{Path: p, AddedText: s} }
	p := outcome.Pending{ReviewID: "rid", Unreviewed: []string{"late.py", "fixed.py", "helper.py"},
		Findings: []wire.Finding{{Rule: "ssrf", Location: "helper.py:3"}},
		Before:   []wire.ChangedFile{file("a.py", "1"), file("late.py", "1"), file("fixed.py", "1"), file("helper.py", "1")}}
	after := []transcript.Change{{FilePath: "a.py", AddedText: "1"}, {FilePath: "late.py", AddedText: "1"}, {FilePath: "fixed.py", AddedText: "2"}, {FilePath: "helper.py", AddedText: "1"}}
	if _, _, err := r.ShipOutcome(p, after, "", wire.TurnMeta{}); err != nil {
		t.Fatal(err)
	}
	for side, files := range map[string][]wire.ChangedFile{"before": got.Before, "after": got.After} {
		if len(files) != 3 || files[0].Path != "a.py" || files[1].Path != "fixed.py" || files[2].Path != "helper.py" {
			t.Errorf("%s: want everything but late.py, got %+v", side, files)
		}
	}
	if len(p.Before) != 4 {
		t.Error("the pending record must stay whole")
	}
}
