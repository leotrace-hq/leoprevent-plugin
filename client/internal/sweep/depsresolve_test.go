package sweep

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func TestStateRoundTripsTrackedDependencyFindings(t *testing.T) {
	// Arrange
	defer SetUserConfigDirForTest(t.TempDir())()
	at := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	deps := []DependencyOpen{{ReviewID: "rev_deps", At: at, Findings: []DependencyFinding{
		{Rule: "flawzero:dependency-npm-minimatch-3-0-4", Location: "web/package-lock.json", Package: "minimatch", Name: "Vulnerable dependency: minimatch 3.0.4"},
	}}}

	// Act
	if err := Save(State{Tool: "flawzero", Repo: "github.com/acme/api", Dependencies: deps}); err != nil {
		t.Fatal(err)
	}
	got, err := Load("flawzero", "github.com/acme/api")

	// Assert
	if err != nil || !reflect.DeepEqual(got.Dependencies, deps) {
		t.Fatalf("dependencies = %+v err = %v, want %+v", got.Dependencies, err, deps)
	}
}

func TestStateSavedBeforeDependencyTrackingStillLoads(t *testing.T) {
	// Arrange
	dir := t.TempDir()
	defer SetUserConfigDirForTest(dir)()
	old := `{"repo":"github.com/acme/api","pending":[],"open":[{"review_id":"r1","commit":"abc","findings":[{"rule":"flawzero:x","location":"a.py:1"}],"at":"2026-12-10T09:00:00Z"}]}`
	if err := os.MkdirAll(filepath.Join(dir, "leoprevent", "flawzero-sweep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leoprevent", "flawzero-sweep", stateName("github.com/acme/api")), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}

	// Act
	got, err := Load("flawzero", "github.com/acme/api")

	// Assert
	if err != nil || len(got.Open) != 1 || len(got.Dependencies) != 0 {
		t.Fatalf("state = %+v err = %v", got, err)
	}
}

func TestDropExpiredDropsStaleAndEmptyDependencyFindings(t *testing.T) {
	// Arrange
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	f := []DependencyFinding{{Rule: "flawzero:x", Location: "package-lock.json"}}
	st := State{Dependencies: []DependencyOpen{
		{ReviewID: "fresh", At: now.Add(-time.Hour), Findings: f},
		{ReviewID: "stale", At: now.Add(-OpenTTL - time.Hour), Findings: f},
		{ReviewID: "empty", At: now},
	}}

	// Act
	st.DropExpired(now)

	// Assert
	if len(st.Dependencies) != 1 || st.Dependencies[0].ReviewID != "fresh" {
		t.Fatalf("dependencies = %+v", st.Dependencies)
	}
}

func TestRecheckDependenciesNeverSendsAWithheldOrUnreadablePackage(t *testing.T) {
	// Arrange
	public := DependencyFinding{Rule: "flawzero:a", Location: "web/package.json", Package: "minimatch"}
	private := DependencyFinding{Rule: "flawzero:b", Location: "web/package.json", Package: "@acme/tool"}
	unknown := DependencyFinding{Rule: "flawzero:c", Location: "web/package.json"}
	unread := DependencyFinding{Rule: "flawzero:d", Location: ".github/workflows/release.yml", Package: "actions/checkout"}
	capped := DependencyFinding{Rule: "flawzero:e", Location: "api/package.json", Package: "lodash"}
	files := []wire.SweepDependencyFile{
		{Path: "web/package-lock.json", Ecosystem: "npm"},
		{Path: ".github/workflows/release.yml", Unread: true},
	}
	withheld := Withheld{"web/package-lock.json": {"@acme/tool": true}}

	// Act
	got := RecheckDependencies(DependencyOpen{Findings: []DependencyFinding{public, private, unknown, unread, capped}}, files, withheld)

	// Assert
	wantUnreadable := []DependencyUnreadable{
		{Finding: private, Reason: SkipPrivate},
		{Finding: unknown, Reason: SkipPrivate},
		{Finding: unread, Reason: SkipNoDepsFile},
	}
	if !reflect.DeepEqual(got.Send, []DependencyFinding{public}) || !reflect.DeepEqual(got.Unreadable, wantUnreadable) || !reflect.DeepEqual(got.Later, []DependencyFinding{capped}) {
		t.Fatalf("recheck = %+v", got)
	}
}

func TestDependencyPlanListsEachTrackedFileOnce(t *testing.T) {
	// Arrange
	open := []DependencyOpen{
		{Findings: []DependencyFinding{{Location: "web/package.json"}, {Location: "web/package.json"}}},
		{Findings: []DependencyFinding{{Location: "go.mod"}}},
	}

	// Act
	got := DependencyPlan(open)

	// Assert
	want := []wire.SweepFile{{Path: "web/package.json", Issues: 1}, {Path: "go.mod", Issues: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %+v, want %+v", got, want)
	}
}
