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
	got, _ := DependencyFiles(root, []wire.SweepFile{{Path: "web/package.json", Issues: 2}}, nil)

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
	got, _ := DependencyFiles(root, []wire.SweepFile{{Path: ".github/workflows/release.yml", Issues: 1}}, nil)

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
	got, _ := DependencyFiles(root, []wire.SweepFile{{Path: "package-lock.json", Issues: 1}}, []string{"package-lock.json"})

	// Assert
	if len(got) != 1 || !got[0].Unread || len(got[0].Packages) != 0 {
		t.Fatalf("got %+v, want it unread", got)
	}
}

// A package bundled inside a public one is sent; a private package is kept back, and its name is
// remembered so an "absent" verdict on it can be taken back (LEO-1271).
func TestDependencyFilesSendsBundledPackagesAndRemembersWithheldOnes(t *testing.T) {
	// Arrange
	root := t.TempDir()
	lock := `{"lockfileVersion": 3, "packages": {
		"": {"name": "infra", "dependencies": {"aws-cdk-lib": "2", "@acme/tool": "1"}},
		"node_modules/aws-cdk-lib": {"version": "2.200.0", "resolved": "https://registry.npmjs.org/aws-cdk-lib/-/aws-cdk-lib-2.200.0.tgz"},
		"node_modules/aws-cdk-lib/node_modules/minimatch": {"version": "11.0.9", "inBundle": true},
		"node_modules/@acme/tool": {"version": "1.0.0", "resolved": "https://artifactory.acme.com/api/npm/npm-virtual/@acme/tool/-/tool-1.0.0.tgz"}
	}}`
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}

	// Act
	got, withheld := DependencyFiles(root, []wire.SweepFile{{Path: "package-lock.json", Issues: 2}}, nil)

	// Assert
	if len(got) != 1 || got[0].Unread {
		t.Fatalf("got %+v, want package-lock.json read", got)
	}
	sent := map[string]bool{}
	for _, p := range got[0].Packages {
		sent[p.Name+"@"+p.Version] = true
	}
	if !sent["minimatch@11.0.9"] || !sent["aws-cdk-lib@2.200.0"] || sent["@acme/tool@1.0.0"] {
		t.Fatalf("sent %+v, want the bundled minimatch and never the private @acme/tool", got[0].Packages)
	}
	if !withheld.Has("package-lock.json", "@Acme/Tool") || withheld.Has("package-lock.json", "minimatch") {
		t.Fatalf("withheld = %+v, want only @acme/tool", withheld)
	}
}
