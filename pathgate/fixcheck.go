package pathgate

import (
	"regexp"
	"strings"

	"github.com/go-enry/go-enry/v2"
)

// HoldsNoFix reports a changed file that a review skips for its name and that we take to hold no fix
// either: docs, a lockfile, a test, build output. The fix check (/outcome) leaves it out, unless
// wire.ForFixCheck has a reason to keep it (LEO-1381).
//
// ⚠️ THE NAME ONLY, not the text. A review also skips a file for its text, and that text can be the
// fix: a route that is commented out, or a check in a file with one very long line, which makes it
// look generated.
//
// Two kinds of file that a review skips do go:
//
//   - a migration: rarely wrong itself, but the constraint or policy it adds can be the whole fix. One
//     in vendor/ or .github/ stays out like the other files there, and so does one in build/ unless
//     it is Go, TypeScript or Ruby (sourceExts);
//   - code in a folder that Linguist calls vendored and that projects also have themselves, such as
//     env/. A review reads such a file as well when the changed code imports it.
func HoldsNoFix(p string) bool {
	p = ownCodeFolders.ReplaceAllString(strings.ReplaceAll(p, `\`, "/"), "$1")
	if _, reviewed := ReviewedConfig(p); reviewed {
		return false
	}
	switch InertReason(p) {
	case "database migration":
		return false
	case "":
		return IsToolArtifact(p) || IsAgentToolPage(p) || IsDocsData(p) || enry.IsGenerated(p, nil)
	}
	return true
}

// ownCodeFolders matches the folder names that Linguist takes for a library's and that projects
// give to their own code too. vendor/, dist/ and node_modules/ are not among them.
var ownCodeFolders = regexp.MustCompile(`(^|/)(?:(?:env|deps|vendors|[Dd]ependencies|[Ee]xtern(?:als?)?)/)+`)
