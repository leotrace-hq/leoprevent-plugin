package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/scratch"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// TestMain shrinks the transient-retry backoffs so tests that exhaust the retry
// budget (persistent 500, unreachable server) don't sleep 4s each.
func TestMain(m *testing.M) {
	postBackoffs = []time.Duration{time.Millisecond, time.Millisecond}
	dir, err := os.MkdirTemp("", "apiclient-tests-")
	if err != nil {
		panic(err)
	}
	restore := scratch.SetUserCacheDirForTest(dir)
	code := m.Run()
	restore()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestReviewRoundTrip(t *testing.T) {
	var gotReview wire.ReviewRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		switch r.URL.Path {
		case "/review":
			_ = json.NewDecoder(r.Body).Decode(&gotReview)
			w.Write([]byte(`{"verdict":"triggered","findings":[{"rule":"ssrf","location":"a.py:1","issue":"x","fix":"y"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "")

	meta := wire.TurnMeta{AgentModel: "claude-opus-4-8", Repo: "github.com/acme/app", Developer: "Dev <d@acme.com>", Prompt: "add a fetch", InputTokens: 5, OutputTokens: 7, DurationMs: 1234}
	rev, err := c.Review([]wire.ChangedFile{{Path: "a.py", AddedText: "requests.get(u)"}}, nil, meta, "")
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if rev.Verdict != wire.VerdictTriggered || len(rev.Findings) != 1 || rev.Findings[0].Rule != "ssrf" {
		t.Errorf("unexpected review response: %+v", rev)
	}
	// The coding-agent turn metadata must ride along in the request body.
	if !reflect.DeepEqual(gotReview.Meta, meta) {
		t.Errorf("meta not transmitted: got %+v, want %+v", gotReview.Meta, meta)
	}
}

// Inventory POSTs one installation snapshot to /inventory, carrying the Bearer key, and accepts
// the 202 the server returns. The body holds the request's own fields and nothing else: a new
// key here is an egress change (docs/egress.md).
func TestInventoryRoundTrip(t *testing.T) {
	var raw map[string]json.RawMessage
	var gotAuth string
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/inventory" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		hit = true
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&raw)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "lp_live_k")
	req := wire.InventoryRequest{
		InstallID: "0123456789abcdef0123456789abcdef", Agent: "claude", AgentVersion: "2.1.317",
		Repo: "github.com/acme/app", Developer: "Dev <d@acme.com>", DeveloperSource: "git",
		OS: "darwin", Arch: "arm64", ClientVersion: "0.2.48", Environment: "terminal", EnvironmentRaw: "cli",
		Inventory: &wire.AgentInventory{Plugins: []wire.InventoryPlugin{{Name: "leoprevent", Enabled: true}}},
	}
	if err := c.Inventory(req); err != nil {
		t.Fatalf("Inventory: %v", err)
	}
	if !hit {
		t.Fatal("Inventory must POST /inventory")
	}
	if gotAuth != "Bearer lp_live_k" {
		t.Errorf("Authorization = %q, want Bearer lp_live_k", gotAuth)
	}
	want := []string{"agent", "agent_version", "arch", "client_version", "developer", "developer_source",
		"environment", "environment_raw", "install_id", "inventory", "os", "repo"}
	var got []string
	for k := range raw {
		got = append(got, k)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("request keys = %q, want exactly %q", got, want)
	}
}

// A server that refuses the snapshot is an error for the caller to log, never a panic or a retry.
func TestInventoryReturnsTheServersRefusal(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if err := New(srv.URL, "k").Inventory(wire.InventoryRequest{Agent: "claude"}); err == nil {
		t.Error("a 503 must be returned as an error")
	}
	if calls != 1 {
		t.Errorf("the request was sent %d times, want once (never retried)", calls)
	}
}

// Telemetry POSTs the turn metadata to /telemetry and accepts the 202 the server
// returns, carrying the Bearer key.
func TestTelemetryRoundTrip(t *testing.T) {
	var got wire.TelemetryRequest
	var gotAuth string
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/telemetry" {
			http.NotFound(w, r)
			return
		}
		hit = true
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "lp_live_k")
	req := wire.TelemetryRequest{
		Meta:         wire.TurnMeta{AgentModel: "claude-opus-4-8", Repo: "github.com/acme/app", Developer: "Dev <d@acme.com>", InputTokens: 5, DurationMs: 99},
		Reason:       wire.TelemetryNoChange,
		ChangedFiles: 0,
	}
	if err := c.Telemetry(req); err != nil {
		t.Fatalf("Telemetry: %v", err)
	}
	if !hit {
		t.Fatal("Telemetry must POST /telemetry")
	}
	if gotAuth != "Bearer lp_live_k" {
		t.Errorf("Authorization = %q, want Bearer lp_live_k", gotAuth)
	}
	if got.Reason != wire.TelemetryNoChange || got.Meta.AgentModel != "claude-opus-4-8" || got.Meta.Repo != "github.com/acme/app" {
		t.Errorf("telemetry request wrong: %+v", got)
	}
}

// Outcome distinguishes "re-judged and clean" from "never judged": a scored response
// returns nil error; an UNSCORED one — the 202 capacity skip, or a 200 without
// scored:true (re-judge failure / old server) — returns outcome.ErrUnscored so the
// engine keeps its ledger instead of crediting empty lists as "everything resolved".
func TestOutcomeUnscoredIsSentinelError(t *testing.T) {
	status, respBody := http.StatusOK, `{"accepted":true,"scored":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	// Scored 200 → nil error (a real verdict; empty lists mean genuinely clean).
	if _, err := c.Outcome(wire.OutcomeRequest{ReviewID: "rid-1"}); err != nil {
		t.Fatalf("scored response must not error: %v", err)
	}

	// 200 without scored (re-judge failure / nil model / old server) → ErrUnscored.
	respBody = `{"accepted":true}`
	if _, err := c.Outcome(wire.OutcomeRequest{ReviewID: "rid-1"}); !errors.Is(err, outcome.ErrUnscored) {
		t.Errorf("unscored 200 must surface outcome.ErrUnscored, got %v", err)
	}

	// 202 capacity skip → ErrUnscored too (no verdict either).
	status, respBody = http.StatusAccepted, `{"accepted":true}`
	if _, err := c.Outcome(wire.OutcomeRequest{ReviewID: "rid-1"}); !errors.Is(err, outcome.ErrUnscored) {
		t.Errorf("202 skip must surface outcome.ErrUnscored, got %v", err)
	}
}

// A fix check saved by an older version can hold a file that this version knows as secret.
func TestOutcomeNeverSendsASecretFile(t *testing.T) {
	// Arrange
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"accepted":true,"scored":true}`))
	}))
	defer srv.Close()
	files := []wire.ChangedFile{{Path: "app.py", FullContent: "APP"}, {Path: "src/.ENV", FullContent: "INVENTED_SECRET"}, {Path: "ID_RSA", Deleted: true}}

	// Act
	_, err := New(srv.URL, "").Outcome(wire.OutcomeRequest{ReviewID: "rid-1", Before: files, After: files})

	// Assert
	var sent wire.OutcomeRequest
	if err != nil || json.Unmarshal(body, &sent) != nil {
		t.Fatalf("outcome: %v, sent %s", err, body)
	}
	if len(sent.Before) != 1 || len(sent.After) != 1 || sent.Before[0].Path != "app.py" || sent.After[0].Path != "app.py" {
		t.Fatalf("sent %s", body)
	}
	if len(files) != 3 || files[1].Path != "src/.ENV" {
		t.Fatalf("the caller's list is left alone: %+v", files)
	}
}

func TestOutcomeAboutASecretFileIsNotSent(t *testing.T) {
	// Arrange
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"accepted":true,"scored":true}`))
	}))
	defer srv.Close()

	// Act
	_, err := New(srv.URL, "").Outcome(wire.OutcomeRequest{ReviewID: "rid-1", AgentResponse: "INVENTED_SECRET",
		Findings: []wire.Finding{{Rule: "ssrf", Location: "app.py:1"}, {Rule: "hardcoded-secrets", Location: "src/.ENV:1", Issue: "INVENTED_SECRET"}}})

	// Assert
	if calls.Load() != 0 || !errors.Is(err, outcome.ErrNotSent) || !errors.Is(err, outcome.ErrUnscored) || errors.Is(err, outcome.ErrTransient) {
		t.Fatalf("not sent, no verdict, no retry: calls=%d err=%v", calls.Load(), err)
	}
}

// TestRetryRecoversTransient500: two 5xx replies then a 200 — the client retries
// (with backoff) inside the same deadline and the caller sees SUCCESS, not a
// fail-open. This is the 20_-eval failure mode (network blips / 429 / 5xx were
// instant fail-opens = silently unreviewed turns).
func TestRetryRecoversTransient500(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"verdict":"clean"}`))
	}))
	defer srv.Close()

	resp, err := New(srv.URL, "").Review(nil, nil, wire.TurnMeta{}, "")
	if err != nil {
		t.Fatalf("Review after transient 500s: %v", err)
	}
	if resp.Verdict != "clean" {
		t.Errorf("verdict = %q, want clean", resp.Verdict)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("server calls = %d, want 3 (2 failures + 1 success)", got)
	}
}

// TestRetryRecoversDroppedConnection: the FIRST connection is severed mid-request
// (a transport error, not a status) — the retry recovers it.
func TestRetryRecoversDroppedConnection(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("no hijacker")
			}
			conn, _, _ := hj.Hijack()
			conn.(*net.TCPConn).SetLinger(0) // RST, not FIN — a real broken pipe
			conn.Close()
			return
		}
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"verdict":"clean"}`))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "").Review(nil, nil, wire.TurnMeta{}, ""); err != nil {
		t.Fatalf("Review after dropped connection: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("server calls = %d, want 2", got)
	}
}

// TestNoRetryOnAuthError: a 401 is NOT transient — retrying can't fix a bad
// license, so exactly one attempt is made and the StatusError surfaces.
func TestNoRetryOnAuthError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer srv.Close()

	_, err := New(srv.URL, "bad").Review(nil, nil, wire.TurnMeta{}, "")
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusUnauthorized {
		t.Fatalf("err = %v, want StatusError 401", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("server calls = %d, want 1 (no retry on auth errors)", got)
	}
}

// TestNoRetryOnSettled502 (LEO-418): a 502 the server marks "retryable": false (the judge
// cut off at max_tokens even after the server's condensed retry) is answered the same way
// for the same body, so it is not replayed. An unmarked or "retryable": true 502 (older
// servers, transient faults) keeps the retry.
func TestNoRetryOnSettled502(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		calls int32
	}{
		{"settled", `{"error":"judging failed","retryable":false}`, 1},
		{"unmarked", `{"error":"judging failed"}`, 3},
		{"marked retryable", `{"error":"judging failed","retryable":true}`, 3},
		{"not json", `bad gateway`, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("content-type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			_, err := New(srv.URL, "").Review(nil, nil, wire.TurnMeta{}, "")
			var se *StatusError
			if !errors.As(err, &se) || se.Status != http.StatusBadGateway {
				t.Fatalf("err = %v, want StatusError 502 (still a fail-open skip)", err)
			}
			if got := calls.Load(); got != tc.calls {
				t.Errorf("server calls = %d, want %d", got, tc.calls)
			}
		})
	}
}

func TestNon200IsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "").Review(nil, nil, wire.TurnMeta{}, ""); err == nil {
		t.Error("expected error on 500")
	}
}

func TestUnreachableIsError(t *testing.T) {
	// Nothing listening on this address → transport error → engine fails open.
	if _, err := New("http://127.0.0.1:0", "").Review(nil, nil, wire.TurnMeta{}, ""); err == nil {
		t.Error("expected error for unreachable server")
	}
}

// TestSendsBearerWhenKeySet: a non-empty license key rides as an Authorization
// Bearer header on every request; an empty key sends no Authorization header.
func TestSendsBearerWhenKeySet(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"verdict":"clean"}`))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "lp_live_secret123").Review(nil, nil, wire.TurnMeta{}, ""); err != nil {
		t.Fatalf("Review: %v", err)
	}
	if gotAuth != "Bearer lp_live_secret123" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer lp_live_secret123")
	}

	gotAuth = ""
	if _, err := New(srv.URL, "").Review(nil, nil, wire.TurnMeta{}, ""); err != nil {
		t.Fatalf("Review: %v", err)
	}
	if gotAuth != "" {
		t.Errorf("empty key must send no Authorization header, got %q", gotAuth)
	}
}

// /outcome retries what a moment's wait can cure, inside its deadline, and marks what
// is still failing as outcome.ErrTransient so the engine keeps it (LEO-496). A 4xx is
// the server's settled answer: one try, not transient.
func TestOutcomeRetriesTransientFailures(t *testing.T) {
	var calls atomic.Int32
	statuses := []int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1)) - 1
		status := http.StatusOK
		if n < len(statuses) {
			status = statuses[n]
		}
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"accepted":true,"scored":true}`))
		} else if status == http.StatusAccepted {
			_, _ = w.Write([]byte(`{"accepted":true}`))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "")
	try := func(s ...int) error {
		calls.Store(0)
		statuses = s
		_, err := c.Outcome(wire.OutcomeRequest{ReviewID: "rid-1"})
		return err
	}

	if err := try(http.StatusBadGateway, http.StatusAccepted); err != nil || calls.Load() != 3 {
		t.Errorf("a 502 then a capacity skip must be retried to the verdict: err=%v calls=%d", err, calls.Load())
	}
	err := try(http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable)
	if !errors.Is(err, outcome.ErrTransient) || calls.Load() != 3 {
		t.Errorf("a persistent 503 must surface ErrTransient after 3 tries: err=%v calls=%d", err, calls.Load())
	}
	err = try(http.StatusAccepted, http.StatusAccepted, http.StatusAccepted)
	if !errors.Is(err, outcome.ErrTransient) || !errors.Is(err, outcome.ErrUnscored) {
		t.Errorf("a persistent capacity skip is both unscored and transient, got %v", err)
	}
	err = try(http.StatusBadRequest)
	if err == nil || errors.Is(err, outcome.ErrTransient) || calls.Load() != 1 {
		t.Errorf("a 400 must fail once and not be transient: err=%v calls=%d", err, calls.Load())
	}

	if _, err := New("http://127.0.0.1:0", "").Outcome(wire.OutcomeRequest{ReviewID: "rid-1"}); !errors.Is(err, outcome.ErrTransient) {
		t.Errorf("an unreachable server is transient, got %v", err)
	}
}

// The hook's deadline cuts every review and re-check short, whatever its own timeout.
func TestDeadlineEndsReviewAndOutcome(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	c := New(srv.URL, "")
	c.SetDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	_, reviewErr := c.Review(nil, nil, wire.TurnMeta{}, "")
	_, outcomeErr := c.Outcome(wire.OutcomeRequest{})
	if !errors.Is(outcomeErr, outcome.ErrTransient) {
		t.Errorf("an outcome cut off by the hook must be kept for the next Stop, got %v", outcomeErr)
	}
	if !errors.Is(reviewErr, context.DeadlineExceeded) || !errors.Is(outcomeErr, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("review=%v outcome=%v after %s, want deadline errors at once", reviewErr, outcomeErr, time.Since(start))
	}
}
