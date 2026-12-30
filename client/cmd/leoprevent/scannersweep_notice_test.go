package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/apiclient"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func TestSweepNoticeIsTheServers(
	t *testing.T,
) {
	// Arrange
	var got wire.SweepNoticeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/aikido/sweep/notice" {
			t.Errorf("path %q", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&got)
		json.NewEncoder(w).Encode(wire.SweepNoticeResponse{Notice: "> server words\n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	notice := resolveNotice(aikidoSweep, client, resolveReport{Fixed: []string{"a.go:1"}, StillOpen: []string{}, Unchanged: 2})

	// Assert
	if notice != "> server words\n" {
		t.Errorf("notice %q", notice)
	}
	if got.Kind != wire.SweepNoticeResolve || got.Fixed != 1 || got.Unchanged != 2 {
		t.Errorf("request %+v", got)
	}
}

func TestSweepNoticeIsEmptyWhenTheServerHasNone(
	t *testing.T,
) {
	// Arrange
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	notice := sweepNotice(aikidoSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	if notice != "" {
		t.Errorf("notice %q, want none from an old server", notice)
	}
}

func TestSweepNoticeIsPrintedAsPlainMarkdownAboveTheJSON(
	t *testing.T,
) {
	// Arrange
	var out strings.Builder

	// Act
	writeNotice(&out, "> 🛡️ **LeoPrevent** · Aikido sweep\n> \n> Checked 3.\n", "sweep aikido")
	writeNotice(&out, "", "sweep aikido")

	// Assert
	want := "> 🛡️ **LeoPrevent** · Aikido sweep\n> \n> Checked 3.\n\n" + fmt.Sprintf(sweepRelay, "sweep aikido") + "\n\n"
	if out.String() != want {
		t.Errorf("output:\n%q\nwant:\n%q", out.String(), want)
	}
}

func TestSnykSweepUsesTheSnykRoutes(
	t *testing.T,
) {
	// Arrange
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		json.NewEncoder(w).Encode(map[string]any{"connected": true, "notice": "n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	_, _ = client.SweepPlan(snykSweep.route, wire.SweepPlanRequest{Repo: "r"})
	_, _ = client.Sweep(snykSweep.route, wire.SweepRequest{})
	_ = sweepNotice(snykSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	want := []string{"/snyk/sweep/plan", "/snyk/sweep", "/snyk/sweep/notice"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("paths %v, want %v", paths, want)
	}
	if snykSweep.lane != wire.LaneSnykSweep || snykSweep.cmd != "sweep snyk" {
		t.Errorf("snyk sweep = %+v", snykSweep)
	}
}

func TestGithubSweepUsesTheGithubRoutes(
	t *testing.T,
) {
	// Arrange
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		json.NewEncoder(w).Encode(map[string]any{"connected": true, "notice": "n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	_, _ = client.SweepPlan(githubSweep.route, wire.SweepPlanRequest{Repo: "r"})
	_, _ = client.Sweep(githubSweep.route, wire.SweepRequest{})
	_ = sweepNotice(githubSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	want := []string{"/github/sweep/plan", "/github/sweep", "/github/sweep/notice"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("paths %v, want %v", paths, want)
	}
	if githubSweep.lane != wire.LaneGithubSweep || githubSweep.cmd != "sweep github" {
		t.Errorf("github sweep = %+v", githubSweep)
	}
}

func TestSweepWithoutAKnownScannerIsAUsageError(
	t *testing.T,
) {
	// Arrange
	cases := [][]string{nil, {"--plan"}, {"xbow"}}

	for _, args := range cases {
		// Act
		code := runSweep(args)

		// Assert
		if code != 2 {
			t.Errorf("runSweep(%q) = %d, want the usage exit 2", args, code)
		}
	}
}

func TestVeracodeSweepUsesTheVeracodeRoutes(
	t *testing.T,
) {
	// Arrange
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		json.NewEncoder(w).Encode(map[string]any{"connected": true, "notice": "n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	_, _ = client.SweepPlan(veracodeSweep.route, wire.SweepPlanRequest{Repo: "r"})
	_, _ = client.Sweep(veracodeSweep.route, wire.SweepRequest{})
	_ = sweepNotice(veracodeSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	want := []string{"/veracode/sweep/plan", "/veracode/sweep", "/veracode/sweep/notice"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("paths %v, want %v", paths, want)
	}
	if veracodeSweep.lane != wire.LaneVeracodeSweep || veracodeSweep.cmd != "sweep veracode" || veracodeSweep.filters {
		t.Errorf("veracode sweep = %+v", veracodeSweep)
	}
}

func TestGitlabSweepUsesTheGitlabRoutes(
	t *testing.T,
) {
	// Arrange
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		json.NewEncoder(w).Encode(map[string]any{"connected": true, "notice": "n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	_, _ = client.SweepPlan(gitlabSweep.route, wire.SweepPlanRequest{Repo: "r"})
	_, _ = client.Sweep(gitlabSweep.route, wire.SweepRequest{})
	_ = sweepNotice(gitlabSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	want := []string{"/gitlab/sweep/plan", "/gitlab/sweep", "/gitlab/sweep/notice"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("paths %v, want %v", paths, want)
	}
	if gitlabSweep.lane != wire.LaneGitlabSweep || gitlabSweep.cmd != "sweep gitlab" || gitlabSweep.filters {
		t.Errorf("gitlab sweep = %+v", gitlabSweep)
	}
}

func TestSonarSweepUsesTheSonarRoutes(
	t *testing.T,
) {
	// Arrange
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		json.NewEncoder(w).Encode(map[string]any{"connected": true, "notice": "n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	_, _ = client.SweepPlan(sonarSweep.route, wire.SweepPlanRequest{Repo: "r"})
	_, _ = client.Sweep(sonarSweep.route, wire.SweepRequest{})
	_ = sweepNotice(sonarSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	want := []string{"/sonar/sweep/plan", "/sonar/sweep", "/sonar/sweep/notice"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("paths %v, want %v", paths, want)
	}
	if sonarSweep.lane != wire.LaneSonarSweep || sonarSweep.cmd != "sweep sonar" || sonarSweep.filters {
		t.Errorf("sonar sweep = %+v", sonarSweep)
	}
}

func TestSweepPlanIsRetriedOnceWhenTheScannerIsConnectedButUnreadable(
	t *testing.T,
) {
	// Arrange
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(wire.SweepPlanResponse{Connected: calls > 1, Unreadable: calls == 1})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")
	paused := 0

	// Act
	plan, err := sweepPlanRetrying(aikidoSweep, client, wire.SweepPlanRequest{Repo: "r"}, func() { paused++ })

	// Assert
	if err != nil || !plan.Connected || calls != 2 || paused != 1 {
		t.Fatalf("plan=%+v err=%v calls=%d paused=%d", plan, err, calls, paused)
	}
}

func TestSweepPlanIsNotRetriedWhenTheScannerIsNotConnected(
	t *testing.T,
) {
	// Arrange
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(wire.SweepPlanResponse{})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")
	paused := 0

	// Act
	plan, err := sweepPlanRetrying(aikidoSweep, client, wire.SweepPlanRequest{Repo: "r"}, func() { paused++ })

	// Assert
	if err != nil || plan.Connected || calls != 1 || paused != 0 {
		t.Fatalf("plan=%+v err=%v calls=%d paused=%d", plan, err, calls, paused)
	}
}

func TestFlawZeroSweepUsesTheFlawZeroRoutes(
	t *testing.T,
) {
	// Arrange
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		json.NewEncoder(w).Encode(map[string]any{"connected": true, "notice": "n"})
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "lp_test")

	// Act
	_, _ = client.SweepPlan(flawZeroSweep.route, wire.SweepPlanRequest{Repo: "r"})
	_, _ = client.Sweep(flawZeroSweep.route, wire.SweepRequest{})
	_ = sweepNotice(flawZeroSweep, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan})

	// Assert
	want := []string{"/flawzero/sweep/plan", "/flawzero/sweep", "/flawzero/sweep/notice"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("paths %v, want %v", paths, want)
	}
	if flawZeroSweep.lane != wire.LaneFlawZeroSweep || flawZeroSweep.cmd != "sweep flawzero" || flawZeroSweep.filters {
		t.Errorf("flaw zero sweep = %+v", flawZeroSweep)
	}
}

func TestFlawZeroIsAKnownSweepAndNamedInTheUsage(
	t *testing.T,
) {
	// Arrange
	known := false

	// Act
	for _, tool := range sweepTools {
		if tool.route == "flawzero" {
			known = true
		}
	}

	// Assert
	if !known {
		t.Error("flawzero is not in sweepTools")
	}
	if !strings.Contains(sweepPickUsage, "|flawzero ") {
		t.Errorf("usage %q does not name flawzero", sweepPickUsage)
	}
	if !strings.HasPrefix(flawZeroSweep.usageLine(), "usage: leoprevent sweep flawzero ") {
		t.Errorf("usage line %q", flawZeroSweep.usageLine())
	}
}

func TestOnlyFlawZeroSaysThereIsNoScanInsteadOfNotConnected(
	t *testing.T,
) {
	// Arrange
	flaw, gitlab := flawZeroSweep.notConnected(), gitlabSweep.notConnected()

	// Act
	flawNamesIntegrations := strings.Contains(flaw, "Integrations")

	// Assert
	if flawNamesIntegrations || !strings.Contains(flaw, "no finished Flaw Zero scan") {
		t.Errorf("flaw zero message %q", flaw)
	}
	if !strings.Contains(gitlab, "An admin connects it in the dashboard under Integrations.") {
		t.Errorf("gitlab message %q", gitlab)
	}
}

func TestPlanSummaryIsOneLinePerFile(t *testing.T) {
	// Arrange
	var out strings.Builder
	r := sweepReport{Files: 2, Issues: 3, Settled: 1, Plan: []wire.SweepFile{{Path: "a.ts", Issues: 2}, {Path: "b.ts", Issues: 1}}}

	// Act
	writePlanSummary(&out, flawZeroSweep, r)

	// Assert
	want := flawZeroSweep.name + " plan: 3 open findings in 2 files (already answered 1, withheld 0)\n    2  a.ts\n    1  b.ts\n"
	if out.String() != want {
		t.Fatalf("summary =\n%s\nwant\n%s", out.String(), want)
	}
}
