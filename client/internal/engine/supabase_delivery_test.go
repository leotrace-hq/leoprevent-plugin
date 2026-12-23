package engine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/claude"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/notify"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

type supabaseStopEdit struct {
	path   string
	before string
	after  string
}

// This uses the normal turn-start Git baseline. The older migration-only Stop
// tests exercise the transcript fallback instead.
func TestSupabaseGitBaselineDelivery(t *testing.T) {
	const table = "create table public.bookings (id bigint primary key, owner_id uuid);\n"
	const appBefore = "export const ready = true;\n"
	const appAfter = "export const ready = true;\nexport const rows = client.from('bookings').select();\n"
	const edgeBefore = "export const ready = true;\n"
	const edgeAfter = "export const ready = true;\nexport const handler = () => client.from('bookings').select();\n"
	const policy = "create policy owner_read on public.bookings for select using (owner_id = auth.uid());\n"
	const openPolicy = "create policy owner_read on public.bookings for select using (true);\n"
	const native = "apps/shop/supabase/migrations/20261216090500_baseline.sql"
	const app = "apps/shop/src/bookings.ts"
	const edge = "supabase/functions/orders/index.ts"
	const supabaseConfig = "supabase/config.toml"
	const prisma = "apps/shop/prisma/migrations/20261216090500_policy/migration.sql"
	const sibling = "apps/billing/prisma/migrations/20261216090500_policy/migration.sql"
	const config = `{"supabase_prisma_migrations":["apps/shop/prisma/migrations"]}` + "\n"
	tests := []struct {
		name   string
		config string
		edits  []supabaseStopEdit
		want   map[string]struct{ added, removed string }
	}{
		{"native migration only", "", []supabaseStopEdit{{native, table, table + openPolicy}}, map[string]struct{ added, removed string }{native: {openPolicy, ""}}},
		{"declarative schema only", "", []supabaseStopEdit{{"supabase/schemas/bookings.sql", table, table + policy}}, map[string]struct{ added, removed string }{"supabase/schemas/bookings.sql": {policy, ""}}},
		{"custom schema location only", "", []supabaseStopEdit{{"database/schema/bookings.sql", table, table + policy}}, map[string]struct{ added, removed string }{"database/schema/bookings.sql": {policy, ""}}},
		{"SDK only", "", []supabaseStopEdit{{app, appBefore, appAfter}}, map[string]struct{ added, removed string }{app: {"client.from", ""}}},
		{"Edge Function only", "", []supabaseStopEdit{{edge, edgeBefore, edgeAfter}}, map[string]struct{ added, removed string }{edge: {"client.from", ""}}},
		{"Supabase config only", "", []supabaseStopEdit{{supabaseConfig, "project_id = 'synthetic'\n", "project_id = 'synthetic-shop'\n"}}, map[string]struct{ added, removed string }{supabaseConfig: {"synthetic-shop", ""}}},
		{"mixed open policy", "", []supabaseStopEdit{{app, appBefore, appAfter}, {native, table, table + openPolicy}}, map[string]struct{ added, removed string }{app: {"client.from", ""}, native: {openPolicy, ""}}},
		{"mixed owner policy", "", []supabaseStopEdit{{app, appBefore, appAfter}, {native, table, table + policy}}, map[string]struct{ added, removed string }{app: {"client.from", ""}, native: {policy, ""}}},
		{"Edge and migration", "", []supabaseStopEdit{{edge, edgeBefore, edgeAfter}, {native, table, table + policy}}, map[string]struct{ added, removed string }{edge: {"client.from", ""}, native: {policy, ""}}},
		{"Prisma opt in and sibling", config, []supabaseStopEdit{{prisma, table, table + policy}, {sibling, table, table + openPolicy}}, map[string]struct{ added, removed string }{prisma: {policy, ""}}},
		{"Prisma opt out", "", []supabaseStopEdit{{prisma, table, table + policy}}, map[string]struct{ added, removed string }{}},
		{"declaration and generated migration", "", []supabaseStopEdit{{"supabase/schemas/bookings.sql", table, table + policy}, {native, table, table + policy}}, map[string]struct{ added, removed string }{"supabase/schemas/bookings.sql": {policy, ""}, native: {policy, ""}}},
		{"removed grant guard", "", []supabaseStopEdit{{native, table + "revoke select on public.bookings from anon;\n", table}}, map[string]struct{ added, removed string }{native: {"", "revoke select"}}},
		{"explicit dump stays excluded", "", []supabaseStopEdit{{"supabase/migrations/20261216090500_dump.sql", table, table + openPolicy}}, map[string]struct{ added, removed string }{}},
		{"unrelated migrations stay excluded", "", []supabaseStopEdit{{"db/migrations/20261216090500_policy.sql", table, table + openPolicy}, {"db/migration/V12__policy.sql", table, table + openPolicy}}, map[string]struct{ added, removed string }{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := runSupabaseGitStop(t, tc.config, tc.edits)
			if len(tc.want) == 0 {
				if got.called {
					t.Fatalf("excluded files reached reviewer: %+v", got.gotChanges)
				}
				if got.telemetryCalls != 1 || got.telemetryReason != wire.TelemetryInert ||
					!got.telemetryMeta.GitBaseline || got.telemetryChanged != len(tc.edits) {
					t.Fatalf("excluded files were not seen and filtered: calls=%d reason=%q git=%t changed=%d",
						got.telemetryCalls, got.telemetryReason, got.telemetryMeta.GitBaseline, got.telemetryChanged)
				}
				wantReason := "relevance:migration"
				if tc.name == "Prisma opt out" {
					wantReason = "relevance:prisma_scope_missing"
				} else if tc.name == "explicit dump stays excluded" {
					wantReason = "relevance:tool_data"
				}
				if d := got.telemetryMeta.FileDecisions; d == nil || d.Counts[wantReason] != len(tc.edits) {
					t.Fatalf("excluded files lack %s decisions: %+v", wantReason, d)
				}
				return
			}
			if !got.called || !got.gotMeta.GitBaseline || len(got.gotChanges) != len(tc.want) {
				t.Fatalf("review called=%t git baseline=%t changes=%+v", got.called, got.gotMeta.GitBaseline, got.gotChanges)
			}
			if tc.name == "Prisma opt in and sibling" {
				if d := got.gotMeta.FileDecisions; d == nil || d.Counts["relevance:prisma_scope_missing"] != 1 {
					t.Fatalf("sibling Prisma migration lacks scope-exclusion decision: %+v", d)
				}
			}
			for _, c := range got.gotChanges {
				want, ok := tc.want[c.FilePath]
				if !ok {
					t.Errorf("unexpected file reached reviewer: %q", c.FilePath)
					continue
				}
				if want.added != "" && !strings.Contains(c.AddedText, strings.TrimSpace(want.added)) {
					t.Errorf("%s added SQL/code missing: %q", c.FilePath, c.AddedText)
				}
				if want.added == "" && c.AddedText != "" {
					t.Errorf("%s removal invented added code: %q", c.FilePath, c.AddedText)
				}
				if want.removed != "" && !strings.Contains(c.RemovedText, want.removed) {
					t.Errorf("%s removed SQL missing: %q", c.FilePath, c.RemovedText)
				}
			}
		})
	}
}

func runSupabaseGitStop(t *testing.T, config string, edits []supabaseStopEdit) *fakeReviewer {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(path, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	paths := []string{"README.md"}
	write("README.md", "synthetic delivery test\n")
	if config != "" {
		write(".leoprevent.json", config)
		paths = append(paths, ".leoprevent.json")
	}
	for _, edit := range edits {
		write(edit.path, edit.before)
		paths = append(paths, edit.path)
	}
	sort.Strings(paths)
	git(append([]string{"add", "--"}, paths...)...)
	git("commit", "-q", "-m", "initial")
	session := fmt.Sprintf("supabase-delivery-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		vcs.ClearBaseline(dir, session)
		notify.Clear(session)
	})
	if err := vcs.CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	for _, edit := range edits {
		write(edit.path, edit.after)
	}
	input := fmt.Sprintf(`{"stop_hook_active":false,"hook_event_name":"Stop","cwd":%q,"session_id":%q}`, dir, session)
	r := &fakeReviewer{}
	if code, _, stderr := runWith(claude.New(), r, input); code != 0 {
		t.Fatalf("Stop code=%d stderr=%q", code, stderr)
	}
	return r
}
