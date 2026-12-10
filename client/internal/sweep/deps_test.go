package sweep

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

const sweepLock = `{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web", "dependencies": {"minimatch": "3.0.4"}, "devDependencies": {"braces": "2.3.2"}},
    "node_modules/minimatch": {"version": "3.0.4", "resolved": "https://registry.npmjs.org/minimatch/-/minimatch-3.0.4.tgz"},
    "node_modules/braces": {"version": "2.3.2", "dev": true, "resolved": "https://registry.npmjs.org/braces/-/braces-2.3.2.tgz"}
  }
}`

func TestDependencyFilesReadsTheLockfileBesideACitedManifest(t *testing.T) {
	// Arrange
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "web", "package-lock.json"), []byte(sweepLock), 0o644); err != nil {
		t.Fatal(err)
	}

	// Act
	got := DependencyFiles(root, []wire.SweepFile{{Path: "web/package.json", Issues: 2}}, nil)

	// Assert
	if len(got) != 1 || got[0].Path != "web/package-lock.json" || got[0].Unread || got[0].Ecosystem != "npm" {
		t.Fatalf("got %+v, want web/package-lock.json read", got)
	}
	dev := map[string]bool{}
	for _, p := range got[0].Packages {
		dev[p.Name+"@"+p.Version] = p.Dev
	}
	if len(dev) != 2 || dev["minimatch@3.0.4"] || !dev["braces@2.3.2"] {
		t.Fatalf("packages = %+v", got[0].Packages)
	}
}

func TestDependencyFilesMarksAFileWithNoReaderUnread(t *testing.T) {
	// Arrange
	root := t.TempDir()

	// Act
	got := DependencyFiles(root, []wire.SweepFile{{Path: ".github/workflows/release.yml", Issues: 1}}, nil)

	// Assert
	if len(got) != 1 || !got[0].Unread || got[0].Path != ".github/workflows/release.yml" || len(got[0].Packages) != 0 {
		t.Fatalf("got %+v, want it sent unread", got)
	}
}

func TestDependencyFilesNeverReadsAnExcludedPath(t *testing.T) {
	// Arrange
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(sweepLock), 0o644); err != nil {
		t.Fatal(err)
	}

	// Act
	got := DependencyFiles(root, []wire.SweepFile{{Path: "package-lock.json", Issues: 1}}, []string{"package-lock.json"})

	// Assert
	if len(got) != 1 || !got[0].Unread || len(got[0].Packages) != 0 {
		t.Fatalf("got %+v, want it unread", got)
	}
}
