package pathgate

import "testing"

func TestIsMigration_VersionedFilesInMigrationTrees(t *testing.T) {
	for _, p := range []string{
		"supabase/migrations/20261013130832_storage_principal_download_metadata.sql",
		"prisma/migrations/20260921120000_polymorphic_bookings/migration.sql",
		"db/migrate/20260101000000_add_riders.rb",
		"src/main/resources/db/migration/V12__init.sql",
		"db/migrations/001_init.sql",
		"apps/api/migrations/20260915110000_add_driver.ts",
		"migrations/Version20260813140000.php",
		"prisma/migrations/0_init/migration.sql",
		`supabase\migrations\20261013130832_windows.sql`,
	} {
		if !IsMigration(p) {
			t.Errorf("IsMigration(%q) = false", p)
		}
	}
}

func TestIsMigration_KeepsOtherSQLAndSupportCode(t *testing.T) {
	for _, p := range []string{
		"data/dbt/models/reporting/dim_rider.sql",
		"supabase/functions/private/research_claim.sql",
		"supabase/tests/access_codes.sql",
		"prisma/schema.prisma",
		"migrations/helpers.ts",
		"migrations/README.md",
		"src/migrationsService.ts",
		"src/app/features/migration/migration.component.ts",
		"reports/20261013_rider_survey.sql",
		"20261013130832_loose.sql",
		"migration.sql",
	} {
		if IsMigration(p) {
			t.Errorf("IsMigration(%q) = true, want reviewed", p)
		}
	}
}

func TestInertReason_NamesMigrations(t *testing.T) {
	if got := InertReason("supabase/migrations/20261013130832_x.sql"); got != "database migration" {
		t.Errorf("InertReason = %q", got)
	}
}

func TestReviewInertReason_SupabaseScope(t *testing.T) {
	const dir = "apps/shop/prisma/migrations"
	cases := map[string]string{
		"supabase/migrations/20261013130832_policy.sql":                      "",
		"apps/shop/SUPABASE\\MIGRATIONS\\20261013130832_POLICY.SQL":          "",
		"apps/shop/supabase/migrations/20261013130832_baseline.sql":          "",
		"apps/shop/supabase/migrations/20261013130832_dump.sql":              "database dump",
		"apps/shop/supabase/migrations/20261013130832_baseline_backup.sql":   "database dump",
		"apps/backup/supabase/migrations/20261013130832_baseline.sql":        "database dump",
		"apps/shop/supabase/migrations/20261013130832_policy.sql.bak":        "database migration",
		"apps/shop/supabase/migrations/20261013130832_policy.sql/nested.sql": "",
		"apps/shop/supabase/migrations/001_policy.sql":                       "database migration",
		"apps/shop/supabase/migration/20261013130832_policy.sql":             "database migration",
		"apps/shop/supabaseish/migrations/20261013130832_policy.sql":         "database migration",
		"apps/shop/prisma/migrations/20261013130832_policy/migration.sql":    "",
		"apps/billing/prisma/migrations/20261013130832_policy/migration.sql": "database migration",
		"db/migrations/20261013130832_policy.sql":                            "database migration",
		"db/migration/V12__policy.sql":                                       "database migration",
	}
	for p, want := range cases {
		got := ReviewInertReason(p, []string{dir})
		if got != want {
			t.Errorf("ReviewInertReason(%q) = %q, want %q", p, got, want)
		}
	}
	if got := ReviewInertReason("apps/shop/prisma/migrations/20261013130832_policy/migration.sql", nil); got != "database migration" {
		t.Errorf("unconfigured Prisma migration = %q", got)
	}
	if got := InertReason("supabase/migrations/20261013130832_policy.sql"); got != "database migration" {
		t.Errorf("default classification changed: %q", got)
	}
	if got := InertReason("supabase/migrations/20261013130832_baseline.sql"); got != "database migration" {
		t.Errorf("default baseline classification changed: %q", got)
	}
}

func TestNormalizePrismaMigrationDir(t *testing.T) {
	if got, ok := NormalizePrismaMigrationDir(`APPS\Shop\PRISMA\MIGRATIONS\`); !ok || got != "apps/shop/prisma/migrations" {
		t.Errorf("normalized = %q, %t", got, ok)
	}
	for _, dir := range []string{"prisma", "apps/shop/migrations", "../prisma/migrations", "/prisma/migrations", "apps/shop/prisma/migrations/other", "apps/shop/prisma/../prisma/migrations"} {
		if _, ok := NormalizePrismaMigrationDir(dir); ok {
			t.Errorf("accepted unsafe or broad scope %q", dir)
		}
	}
}
