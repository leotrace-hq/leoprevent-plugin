package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/sweep"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

const resolveLock = `{"lockfileVersion": 3, "packages": {
	"": {"name": "api", "dependencies": {"minimatch": "3.0.5", "braces": "2.3.2", "@acme/tool": "1"}},
	"node_modules/minimatch": {"version": "3.0.5", "resolved": "https://registry.npmjs.org/minimatch/-/minimatch-3.0.5.tgz"},
	"node_modules/braces": {"version": "2.3.2", "resolved": "https://registry.npmjs.org/braces/-/braces-2.3.2.tgz"},
	"node_modules/@acme/tool": {"version": "1.0.0", "resolved": "https://artifactory.acme.com/api/npm/npm-virtual/@acme/tool/-/tool-1.0.0.tgz"}
}}`

var (
	upgraded = sweep.DependencyFinding{Rule: "flawzero:dependency-npm-minimatch-3-0-4", Location: "package-lock.json", Package: "minimatch", Name: "Vulnerable dependency: minimatch 3.0.4"}
	pinned   = sweep.DependencyFinding{Rule: "flawzero:dependency-npm-braces-2-3-2", Location: "package-lock.json", Package: "braces", Name: "Vulnerable dependency: braces 2.3.2"}
	private  = sweep.DependencyFinding{Rule: "flawzero:dependency-npm-acme-tool-1-0-0", Location: "package-lock.json", Package: "@acme/tool", Name: "Vulnerable dependency: @acme/tool 1.0.0"}
)

func runDependencyResolve(t *testing.T,
	handler http.HandlerFunc) (int, resolveReport, sweep.State) {
	t.Helper()
	srv := httptest.NewServer(handler)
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
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(resolveLock), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if err := sweep.Save(sweep.State{Tool: "flawzero", Repo: disputeRepo, Dependencies: []sweep.DependencyOpen{
		{ReviewID: "rev_deps", At: time.Now(), Findings: []sweep.DependencyFinding{upgraded, pinned, private}},
	}}); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(tmp, "stdout")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = f
	code := runSweepResolve(flawZeroSweep, []string{"--agent", "claude"})
	os.Stdout = saved
	_ = f.Close()
	raw, _ := os.ReadFile(out)
	var report resolveReport
	if err := json.Unmarshal(raw[strings.Index(string(raw), "{"):], &report); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	state, _ := sweep.Load("flawzero", disputeRepo)
	return code, report, state
}

func TestResolveRechecksDependencyFindingsAndKeepsAPrivatePackageBack(t *testing.T) {
	// Arrange
	var sent wire.SweepDependencyResolveRequest
	var notice wire.SweepNoticeRequest
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/flawzero/sweep/dependencies/resolve":
			_ = json.NewDecoder(r.Body).Decode(&sent)
			_ = json.NewEncoder(w).Encode(wire.SweepDependencyResolveResponse{
				Fixed:     []wire.SweepDependencyRef{{Rule: upgraded.Rule, Location: upgraded.Location}},
				StillOpen: []wire.SweepDependencyRef{{Rule: pinned.Rule, Location: pinned.Location}},
			})
		case "/flawzero/sweep/notice":
			_ = json.NewDecoder(r.Body).Decode(&notice)
			_ = json.NewEncoder(w).Encode(wire.SweepNoticeResponse{Notice: "> notice"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}

	// Act
	code, report, state := runDependencyResolve(t, handler)

	// Assert
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	wantSent := []wire.SweepDependencyRef{{Rule: upgraded.Rule, Location: upgraded.Location}, {Rule: pinned.Rule, Location: pinned.Location}}
	if sent.ReviewID != "rev_deps" || !reflect.DeepEqual(sent.Findings, wantSent) || sent.Meta.Agent != "claude" {
		t.Fatalf("sent %+v, want the two public findings under the sweep's review", sent)
	}
	for _, p := range sent.Files[0].Packages {
		if strings.Contains(p.Name, "acme") {
			t.Fatalf("a private package left the machine: %+v", sent.Files[0].Packages)
		}
	}
	if len(report.Fixed) != 1 || len(report.StillOpen) != 1 || report.Checked != 2 || report.NotChecked != 0 ||
		len(report.Unreadable) != 1 || report.Unreadable[0].Reason != sweep.SkipPrivate {
		t.Fatalf("report = %+v", report)
	}
	if notice.Fixed != 1 || notice.StillOpen != 1 || notice.NotChecked != 1 || notice.Unreadable != 1 {
		t.Fatalf("notice = %+v", notice)
	}
	if len(state.Dependencies) != 1 || !reflect.DeepEqual(state.Dependencies[0].Findings, []sweep.DependencyFinding{private, pinned}) {
		t.Fatalf("the still open and the private finding must stay tracked, got %+v", state.Dependencies)
	}
}

func TestResolveCountsDependencyFindingsNotCheckedWhenTheServerIsOld(t *testing.T) {
	// Arrange
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}

	// Act
	code, report, state := runDependencyResolve(t, handler)

	// Assert
	if code != 0 {
		t.Fatalf("exit %d, an old server must never fail resolve", code)
	}
	if len(report.Fixed) != 0 || len(report.StillOpen) != 0 || report.NotChecked != 2 || len(report.Unreadable) != 1 {
		t.Fatalf("report = %+v, want the two sent findings not checked", report)
	}
	if len(state.Dependencies) != 1 || len(state.Dependencies[0].Findings) != 3 {
		t.Fatalf("every finding must stay tracked, got %+v", state.Dependencies)
	}
}

func TestTrackedDependenciesFollowWhatTheServerNamed(t *testing.T) {
	// Arrange
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	raised := []wire.Finding{
		{Rule: upgraded.Rule, Location: upgraded.Location, Name: upgraded.Name},
		{Rule: "flawzero:dependency-actions-checkout", Location: ".github/workflows/release.yml", Name: "Vulnerable dependency: actions/checkout v2"},
	}
	current := wire.SweepResponse{ReviewID: "rev_deps", RealFindings: raised,
		RealDependencies: []wire.SweepDependencyRef{{Rule: upgraded.Rule, Location: upgraded.Location, Package: "minimatch"}}}
	old := wire.SweepResponse{ReviewID: "rev_deps", RealFindings: raised}

	// Act
	got := trackedDependencies(current, now)
	none := trackedDependencies(old, now)

	// Assert
	want := sweep.DependencyOpen{ReviewID: "rev_deps", At: now, Findings: []sweep.DependencyFinding{upgraded}}
	if !reflect.DeepEqual(got, want) || len(none.Findings) != 0 {
		t.Fatalf("tracked = %+v, old server = %+v", got, none)
	}
}
