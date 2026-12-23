package pathgate

import (
	"path"
	"regexp"
	"strings"
	"unicode"
)

// migrationSegments are the directory names every migration tool writes into: Rails and
// Supabase `migrations/`, Flyway `migration/`, ActiveRecord `db/migrate/`, Prisma
// `prisma/migrations/<timestamp>_name/migration.sql`.
var migrationSegments = map[string]bool{"migrations": true, "migration": true, "migrate": true}

// migrationName is the versioned basename those tools emit: a timestamp or sequence prefix
// (`20261013130832_name.sql`, `001_init.sql`), Flyway's `V12__name.sql`, Doctrine's
// `Version20260813140000.php`, or Prisma's `migration.sql` inside a versioned folder (the
// folder is checked by the caller against prismaFolder, which also admits the `0_init`
// baseline Prisma writes).
var migrationName = regexp.MustCompile(`^(\d{8,14}[_-]|v\d+(\.\d+)*__|\d{3,5}_|version\d{8,})`)

var prismaFolder = regexp.MustCompile(`^\d+_`)

var supabaseCLIName = regexp.MustCompile(`^\d{14}_.+\.sql$`)

// IsSupabaseCLIMigration recognizes only the CLI's versioned SQL layout. The
// directory pair must be adjacent to the file, including in nested projects.
func IsSupabaseCLIMigration(p string) bool {
	// Gitless Stop changes retain an absolute tool-input path. The exact suffix
	// still identifies the CLI layout; Prisma opt-ins require a repository root.
	q := strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(q, "/") {
		q = strings.TrimPrefix(q, "/")
	} else if len(q) >= 3 && q[1] == ':' && q[2] == '/' {
		q = q[3:]
	}
	segs, ok := reviewPathSegments(q)
	if !ok || len(segs) < 3 {
		return false
	}
	n := len(segs)
	return strings.EqualFold(segs[n-3], "supabase") &&
		strings.EqualFold(segs[n-2], "migrations") &&
		supabaseCLIName.MatchString(strings.ToLower(segs[n-1]))
}

// NormalizePrismaMigrationDir accepts a repository-relative Prisma Migrate
// directory. A project may opt in to precisely this directory, never a parent
// package or every Prisma installation in the repository.
func NormalizePrismaMigrationDir(dir string) (string, bool) {
	dir = strings.TrimSuffix(strings.ReplaceAll(dir, `\`, "/"), "/")
	segs, ok := reviewPathSegments(dir)
	if !ok || len(segs) < 2 {
		return "", false
	}
	n := len(segs)
	if !strings.EqualFold(segs[n-2], "prisma") || !strings.EqualFold(segs[n-1], "migrations") {
		return "", false
	}
	return strings.ToLower(dir), true
}

// IsReviewableMigration is the changed-file exception to IsMigration. The
// latter remains the default for repository scans and context discovery.
func IsReviewableMigration(p string, prismaDirs []string) bool {
	if IsSupabaseCLIMigration(p) {
		return true
	}
	if !IsPrismaMigration(p) {
		return false
	}
	segs, ok := reviewPathSegments(p)
	if !ok {
		return false
	}
	n := len(segs)
	dir := strings.ToLower(strings.Join(segs[:n-2], "/"))
	for _, configured := range prismaDirs {
		if norm, valid := NormalizePrismaMigrationDir(configured); valid && norm == dir {
			return true
		}
	}
	return false
}

// IsPrismaMigration identifies the standard scoped layout, independent of
// whether this repository has opted it in for changed-file review.
func IsPrismaMigration(p string) bool {
	segs, ok := reviewPathSegments(p)
	if !ok || len(segs) < 4 {
		return false
	}
	n := len(segs)
	return strings.EqualFold(segs[n-4], "prisma") && strings.EqualFold(segs[n-3], "migrations") &&
		prismaFolder.MatchString(segs[n-2]) && strings.EqualFold(segs[n-1], "migration.sql")
}

func reviewPathSegments(p string) ([]string, bool) {
	p = strings.ReplaceAll(p, `\`, "/")
	if p == "" || len(p) > 4096 || strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.Contains(p, ":") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return nil, false
	}
	segs := strings.Split(p, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return nil, false
		}
	}
	return segs, true
}

// IsMigration reports a database migration file: a versioned file name INSIDE a migration
// directory. Both halves are required, so a `migrations/helpers.ts` (hand-written support
// code) and a timestamped report outside any migration tree stay reviewable. Measured on
// production (LEO-528): 32 findings on 1,086 migrations over all time, none a real
// vulnerability, for 2.6% of all bytes; the schema-change itself is reviewed once more
// wherever the application reads the data.
func IsMigration(p string) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	segs := strings.Split(q, "/")
	if len(segs) < 2 {
		return false
	}
	base := strings.ToLower(segs[len(segs)-1])
	inTree := false
	for _, s := range segs[:len(segs)-1] {
		if migrationSegments[strings.ToLower(s)] {
			inTree = true
			break
		}
	}
	if !inTree {
		return false
	}
	if migrationName.MatchString(base) {
		return true
	}
	// Prisma: prisma/migrations/20260921120000_polymorphic/migration.sql, and the
	// prisma/migrations/0_init/migration.sql baseline.
	return base == "migration.sql" && prismaFolder.MatchString(segs[len(segs)-2])
}
