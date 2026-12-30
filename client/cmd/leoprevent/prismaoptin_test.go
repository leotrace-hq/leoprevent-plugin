package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/projectconfig"
)

// TestPrismaOptInCountsForEveryReview runs the plugin against a fake server. A project that asks for
// a review of its Prisma migrations (LEO-1281) gets it for what the agent writes first and for what
// it writes while it fixes a finding, with hooks and in `leoprevent exec` (LEO-1382).
func TestPrismaOptInCountsForEveryReview(t *testing.T) {
	const (
		optedInDir = "apps/shop/prisma/migrations"
		shopOld    = optedInDir + "/20251201000000_init/migration.sql" // committed before the turn
		shop       = optedInDir + "/20260101000000_orders/migration.sql"
		shopFix    = optedInDir + "/20260102000000_orders_access/migration.sql"
		// Another project in the repository, which did not opt in.
		otherDir   = "apps/billing/prisma/migrations"
		billingOld = otherDir + "/20251201000000_init/migration.sql"
		billing    = otherDir + "/20260101000000_invoices/migration.sql"
		billingFix = otherDir + "/20260102000000_invoices_access/migration.sql"
	)
	sql := map[string]string{
		shopOld:    "ALTER TABLE \"Customer\" ENABLE ROW LEVEL SECURITY;\n",
		shop:       "ALTER TABLE \"Order\" ENABLE ROW LEVEL SECURITY;\n",
		shopFix:    "ALTER TABLE \"Order\" DISABLE ROW LEVEL SECURITY;\n",
		billingOld: "ALTER TABLE \"Account\" ENABLE ROW LEVEL SECURITY;\n",
		billing:    "ALTER TABLE \"Invoice\" ENABLE ROW LEVEL SECURITY;\n",
		billingFix: "ALTER TABLE \"Invoice\" DISABLE ROW LEVEL SECURITY;\n",
	}
	first := map[string]string{"app.py": fixCheckVulnerable["app.py"], shop: sql[shop], billing: sql[billing]}
	fix := map[string]string{"app.py": fixCheckFixed["app.py"], shopFix: sql[shopFix], billingFix: sql[billingFix]}
	deletion := map[string]string{"app.py": fixCheckFixed["app.py"], shopOld: deleted, billingOld: deleted}
	onlySQL := map[string]string{shop: sql[shop], billing: sql[billing]}

	fixTurn := func(t *testing.T, dir string, rounds ...map[string]string) {
		session := "prisma-opt-in-" + filepath.Base(dir)
		t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
		runFixTurn(t, session, dir, rounds[0], rounds[1])
	}

	// The opt-in is about reviews. A fix check gets every migration that is still there, because it can
	// be the whole fix (LEO-1381).
	const allAtTheEnd = "app.py " + billing + " " + billingFix + " " + shop + " " + shopFix
	type rounds = []map[string]string
	for _, tc := range []struct {
		name     string
		run      func(t *testing.T, dir string, rounds ...map[string]string)
		rounds   rounds // what the agent writes, each time it runs
		optedIn  bool
		reviews  []string // what each review gets
		fixCheck string
	}{
		{"fix turn, opted in", fixTurn, rounds{first, fix}, true, []string{"app.py " + shop, "app.py " + shopFix}, allAtTheEnd},
		{"fix turn, not opted in", fixTurn, rounds{first, fix}, false, []string{"app.py", "app.py"}, allAtTheEnd},
		{"fix turn that deletes, opted in", fixTurn, rounds{first, deletion}, true, []string{"app.py " + shop, "app.py " + shopOld}, "app.py " + billing + " " + shop},
		{"fix turn that deletes, not opted in", fixTurn, rounds{first, deletion}, false, []string{"app.py", "app.py"}, "app.py " + billing + " " + shop},
		// Every round of exec reviews all changes since the start.
		{"exec, opted in", loopExec, rounds{first, fix}, true, []string{"app.py " + shop, "app.py " + shop + " " + shopFix}, allAtTheEnd},
		{"exec, not opted in", loopExec, rounds{first, fix}, false, []string{"app.py", "app.py"}, allAtTheEnd},
		{"exec, only migrations, opted in", loopExec, rounds{onlySQL}, true, []string{shop}, billing + " " + shop},
		{"exec, only migrations, not opted in", loopExec, rounds{onlySQL}, false, []string{""}, billing + " " + shop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			got := fixCheckServer(t, nil)
			dir := t.TempDir()
			gitIn(t, dir, "init", "-q")
			writeFiles(t, dir, map[string]string{shopOld: sql[shopOld], billingOld: sql[billingOld]})
			var wantScopes []string
			if tc.optedIn {
				wantScopes = []string{optedInDir}
				writeFiles(t, dir, map[string]string{projectconfig.FileName: `{"supabase_prisma_migrations":["` + optedInDir + `"]}`})
			}
			gitIn(t, dir, "add", ".")
			gitIn(t, dir, "commit", "-q", "-m", "base")

			// Act
			tc.run(t, dir, tc.rounds...)

			// Assert
			reviews, outcomes := got()
			var files []string
			for _, r := range reviews {
				files = append(files, sentPaths(r.Changes))
				for _, c := range r.Changes {
					if want := sql[c.Path]; want != "" && strings.TrimSpace(c.AddedText+c.RemovedText) != strings.TrimSpace(want) {
						t.Errorf("%s: a review got the SQL %q, want %q", c.Path, c.AddedText+c.RemovedText, want)
					}
				}
				// The server drops a Prisma migration that comes without its folder.
				if !slices.Equal(r.SupabasePrismaMigrations, wantScopes) {
					t.Errorf("a review names the folders %q, want %q", r.SupabasePrismaMigrations, wantScopes)
				}
			}
			if !slices.Equal(files, tc.reviews) {
				t.Errorf("the reviews got\n%q, want\n%q", files, tc.reviews)
			}
			if len(outcomes) != 1 || sentPaths(outcomes[0].After) != tc.fixCheck {
				t.Errorf("the fix checks got %+v, want one with %q", outcomes, tc.fixCheck)
			}
		})
	}
}
