package pathgate

import (
	"path/filepath"
	"strings"

	"github.com/leotrace-hq/leoprevent-plugin/limits"
)

var dumpNameMarkers = []string{"dump", "baseline"}

var dumpArchiveSegments = map[string]bool{"archive": true, "archived": true, "backup": true, "backups": true}

func IsDatabaseDump(p string) bool {
	return isDatabaseDump(p, true)
}

// IsDatabaseDumpForReview keeps explicit dumps and archived SQL excluded, but
// treats a timestamped Supabase CLI baseline as a changed migration. Ordinary
// repository scans still use IsDatabaseDump.
func IsDatabaseDumpForReview(p string) bool {
	return isDatabaseDump(p, !(IsSupabaseCLIMigration(p) && strings.HasSuffix(BaseLower(p), "_baseline.sql")))
}

func isDatabaseDump(p string, includeBaselineName bool) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	base := BaseLower(q)
	if !strings.HasSuffix(base, ".sql") {
		return false
	}
	for _, m := range dumpNameMarkers {
		if m == "baseline" && !includeBaselineName {
			continue
		}
		if strings.Contains(base, m) {
			return true
		}
	}
	segs := strings.Split(q, "/")
	for _, seg := range segs[:len(segs)-1] {
		if dumpArchiveSegments[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

var apiSpecBasenames = map[string]bool{
	"openapi.json": true, "openapi.yaml": true, "openapi.yml": true,
	"swagger.json": true, "swagger.yaml": true, "swagger.yml": true,
}

var apiSpecSuffixes = []string{".openapi.json", ".openapi.yaml", ".openapi.yml", ".swagger.json", ".swagger.yaml", ".swagger.yml"}

var apiSpecSegments = map[string]bool{".api": true}

func IsAPISpec(p string) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	base := BaseLower(q)
	if apiSpecBasenames[base] {
		return true
	}
	for _, s := range apiSpecSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	segs := strings.Split(q, "/")
	for _, seg := range segs[:len(segs)-1] {
		if apiSpecSegments[seg] {
			return true
		}
	}
	return false
}

const LargeDataBytes = 256_000

var largeDataExts = map[string]bool{".json": true}

func IsLargeData(p string,
	size int) bool {
	return size > LargeDataBytes && largeDataExts[strings.ToLower(filepath.Ext(p))]
}

const TooLargeBytes = limits.MaxChangedFileBytes

func IsTooLarge(size int) bool {
	return size > TooLargeBytes
}

const (
	SizeLargeData = "large data"
	SizeTooLarge  = "too large"
)

func SizeReason(p string,
	size int) string {
	switch {
	case IsLargeData(p, size):
		return SizeLargeData
	case IsTooLarge(size):
		return SizeTooLarge
	}
	return ""
}

var toolArtifactBasenames = map[string]bool{
	".eslintcache":          true,
	".stylelintcache":       true,
	".coverage":             true,
	"lcov.info":             true,
	"coverage-final.json":   true,
	"coverage-summary.json": true,
}

// IsToolArtifact reports a linter's cache or a coverage report.
func IsToolArtifact(p string) bool { return toolArtifactBasenames[BaseLower(p)] }

// Measured in customer corpora over one month (2026-10-20 to 2026-11-19): HTML pages under
// .claude/ (agent skill pages, 1.9 MB) and JSON data dumps under docs/ (product data exports,
// 1.1 MB) were sent for review turn after turn. Neither is shipped application code, and the
// judge cannot act on them.

// agentConfigDirs are the agent configuration trees whose HTML is a tool page for the
// agent (a skill's report or template), not a page the product serves. Scripts in these
// trees (.sh, .py, .js) still run on developer machines and stay reviewable.
var agentConfigDirs = map[string]bool{".claude": true, ".agents": true}

// IsAgentToolPage reports an .html/.htm file inside an agent configuration tree.
func IsAgentToolPage(p string) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	ext := strings.ToLower(filepath.Ext(q))
	if ext != ".html" && ext != ".htm" {
		return false
	}
	segs := strings.Split(q, "/")
	for _, seg := range segs[:len(segs)-1] {
		if agentConfigDirs[seg] {
			return true
		}
	}
	return false
}

// IsDocsData reports a JSON file inside a docs/ or doc/ tree: exported data, examples or
// specs, never executed. package.json stays reviewable (a docs site's dependencies are a
// supply-chain surface). Trusted on a relative path only, like the ambiguous build
// segments: in the gitless fallback the path is absolute and an ancestor named docs/
// would otherwise drop every JSON file in the project.
func IsDocsData(p string) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(q, "/") || (len(q) >= 2 && q[1] == ':') {
		return false
	}
	if strings.ToLower(filepath.Ext(q)) != ".json" || BaseLower(q) == "package.json" {
		return false
	}
	segs := strings.Split(q, "/")
	for _, seg := range segs[:len(segs)-1] {
		if s := strings.ToLower(seg); s == "docs" || s == "doc" {
			return true
		}
	}
	return false
}
