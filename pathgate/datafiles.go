package pathgate

import (
	"path/filepath"
	"strings"

	"github.com/leotrace-hq/leoprevent-plugin/limits"
)

var dumpNameMarkers = []string{"dump", "baseline"}

var dumpArchiveSegments = map[string]bool{"archive": true, "archived": true, "backup": true, "backups": true}

func IsDatabaseDump(p string) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	base := BaseLower(q)
	if !strings.HasSuffix(base, ".sql") {
		return false
	}
	for _, m := range dumpNameMarkers {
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
