package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/clirun"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/delivery"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/projectconfig"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/scratch"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// TestExclusionsCountForEveryReview runs the plugin against a fake server and looks at what leaves the
// machine when an organisation excludes something from review. The first Stop asks about the turn's
// repositories; these are the files it doesn't see: those of a repository that the agent first changes
// while it fixes a finding, and those of `leoprevent exec` (LEO-1382).
func TestExclusionsCountForEveryReview(t *testing.T) {
	const (
		portal = "github.com/acme/portal"
		other  = "github.com/acme/other"
		oldSQL = "apps/shop/prisma/migrations/20251201000000_init/migration.sql"
		newSQL = "apps/shop/prisma/migrations/20260101000000_orders/migration.sql"
		helper = "src/env/policy.py" // app.py imports it, so a review sends it along
	)
	first := map[string]string{"app.py": fixCheckVulnerable["app.py"], newSQL: "ALTER TABLE \"Order\" ENABLE ROW LEVEL SECURITY;\n"}
	fix := map[string]string{"app.py": fixCheckFixed["app.py"], oldSQL: deleted}

	// The agent works in portal, and only the fix also changes the other repository. The turn ends with
	// a Stop, or the developer cancels it and writes a new prompt.
	changeOther := func(t *testing.T, dir string, cancel bool) {
		session := "exclusions-" + filepath.Base(filepath.Dir(dir))
		t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
		cwd := filepath.Join(filepath.Dir(dir), "portal")
		exclusionRepo(t, cwd, portal, nil)
		claudeHook(t, "UserPromptSubmit", session, cwd, false)
		writeFiles(t, cwd, map[string]string{"app.py": first["app.py"]})
		claudeHook(t, "Stop", session, cwd, false)
		claudeWrites(t, session, cwd, dir, map[string]string{"app.py": "x = 1\n", newSQL: first[newSQL], oldSQL: deleted})
		writeFiles(t, cwd, map[string]string{"app.py": fix["app.py"]})
		if cancel {
			claudeHook(t, "UserPromptSubmit", session, cwd, false)
		}
		claudeHook(t, "Stop", session, cwd, !cancel)
	}
	fixTurn := func(t *testing.T, dir string) { changeOther(t, dir, false) }
	cancelled := func(t *testing.T, dir string) { changeOther(t, dir, true) }
	exec := func(t *testing.T, dir string) { loopExec(t, dir, first, fix) }

	type policy = map[string]string
	for _, tc := range []struct {
		name     string
		run      func(t *testing.T, dir string)
		policy   policy
		reviews  []string // what each review gets, with imported code in brackets
		fixCheck string
	}{
		{"fix turn, nothing excluded", fixTurn, nil,
			[]string{"app.py", "app.py other/app.py other/" + oldSQL + " other/" + newSQL}, "app.py other/app.py other/" + newSQL},
		{"fix turn, excluded files", fixTurn, policy{other: `{"excluded_paths":["apps/shop/**"]}`},
			[]string{"app.py", "app.py other/app.py"}, "app.py other/app.py"},
		{"fix turn, excluded repository", fixTurn, policy{other: `{"excluded":true}`},
			[]string{"app.py", "app.py"}, "app.py"},
		{"fix turn, no answer, something is excluded", fixTurn, policy{portal: `{"has_exclusions":true}`, other: ""},
			[]string{"app.py", "app.py"}, "app.py"},
		{"fix turn, no answer, nothing known to be excluded", fixTurn, policy{other: ""},
			[]string{"app.py", "app.py other/app.py other/" + oldSQL + " other/" + newSQL}, "app.py other/app.py other/" + newSQL},
		{"cancelled fix turn, nothing excluded", cancelled, nil,
			[]string{"app.py"}, "app.py other/app.py other/" + newSQL},
		{"cancelled fix turn, excluded files", cancelled, policy{other: `{"excluded_paths":["apps/shop/**"]}`},
			[]string{"app.py"}, "app.py other/app.py"},
		{"cancelled fix turn, excluded repository", cancelled, policy{other: `{"excluded":true}`},
			[]string{"app.py"}, "app.py"},
		{"cancelled fix turn, no answer, something is excluded", cancelled, policy{portal: `{"has_exclusions":true}`, other: ""},
			[]string{"app.py"}, "app.py"},
		{"cancelled fix turn, no answer, nothing known to be excluded", cancelled, policy{other: ""},
			[]string{"app.py"}, "app.py other/app.py other/" + newSQL},
		{"exec, nothing excluded", exec, nil,
			[]string{"app.py " + newSQL + " [" + helper + "]", "app.py " + oldSQL + " " + newSQL + " [" + helper + "]"}, "app.py " + oldSQL + " " + newSQL},
		{"exec, excluded files", exec, policy{other: `{"excluded_paths":["apps/shop/**","src/env/**"]}`},
			[]string{"app.py", "app.py"}, "app.py"},
		{"exec, excluded repository", exec, policy{other: `{"excluded":true}`}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			got := fixCheckServer(t, tc.policy)
			dir := filepath.Join(t.TempDir(), "other")
			exclusionRepo(t, dir, other, map[string]string{
				projectconfig.FileName: `{"supabase_prisma_migrations":["apps/shop/prisma/migrations"]}`,
				oldSQL:                 "ALTER TABLE \"Customer\" ENABLE ROW LEVEL SECURITY;\n",
				helper:                 fixCheckFixed[helper],
			})

			// Act
			tc.run(t, dir)

			// Assert
			reviews, outcomes := got()
			var files []string
			for _, r := range reviews {
				sent := sentPaths(r.Changes)
				for _, c := range r.Context {
					sent += " [" + c.Path + "]"
				}
				files = append(files, sent)
			}
			if !slices.Equal(files, tc.reviews) {
				t.Errorf("the reviews got\n%q, want\n%q", files, tc.reviews)
			}
			fixCheck := ""
			for _, o := range outcomes {
				fixCheck += sentPaths(o.After)
			}
			if fixCheck != tc.fixCheck {
				t.Errorf("the fix check got\n%q, want\n%q", fixCheck, tc.fixCheck)
			}
		})
	}
}

// TestExclusionsFollowTheRepositoryNotItsLabel: the plugin names a repository outside the session's
// folder after its own folder. Of two with the same name, the first in path order gets the bare name,
// also when the other one had it at the first Stop.
func TestExclusionsFollowTheRepositoryNotItsLabel(t *testing.T) {
	// Arrange
	got := fixCheckServer(t, map[string]string{"github.com/acme/secret": `{"excluded":true}`})
	root := t.TempDir()
	cwd, secret, api := filepath.Join(root, "portal"), filepath.Join(root, "a", "api"), filepath.Join(root, "z", "api")
	exclusionRepo(t, cwd, "github.com/acme/portal", nil)
	exclusionRepo(t, secret, "github.com/acme/secret", nil)
	exclusionRepo(t, api, "github.com/acme/api", nil)
	session := "exclusions-label-" + filepath.Base(root)
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })

	// Act
	claudeHook(t, "UserPromptSubmit", session, cwd, false)
	writeFiles(t, cwd, map[string]string{"app.py": fixCheckVulnerable["app.py"]})
	claudeWrites(t, session, cwd, api, map[string]string{"open.py": "x = 1\n"})
	claudeHook(t, "Stop", session, cwd, false)
	claudeWrites(t, session, cwd, secret, map[string]string{"excluded.py": "x = 1\n"})
	writeFiles(t, cwd, map[string]string{"app.py": fixCheckFixed["app.py"]})
	claudeHook(t, "Stop", session, cwd, true)

	// Assert
	reviews, outcomes := got()
	if len(reviews) != 2 || len(outcomes) != 1 || sentPaths(reviews[0].Changes) != "api/open.py app.py" {
		t.Fatalf("got %d reviews and %d fix checks: %+v", len(reviews), len(outcomes), reviews)
	}
	if sent := sentPaths(reviews[1].Changes) + " " + sentPaths(outcomes[0].After); strings.Contains(sent, "excluded.py") {
		t.Errorf("a file of the excluded repository was sent: %s", sent)
	}
}

// TestExclusionsFollowTheRepositoryNotTheFolder: the agent can end its fix in another repository's folder.
func TestExclusionsFollowTheRepositoryNotTheFolder(t *testing.T) {
	// Arrange
	got := fixCheckServer(t, map[string]string{"github.com/acme/portal": `{"excluded_paths":["secret/**"]}`})
	root := t.TempDir()
	cwd, other := filepath.Join(root, "portal"), filepath.Join(root, "other")
	exclusionRepo(t, cwd, "github.com/acme/portal", nil)
	exclusionRepo(t, other, "github.com/acme/other", nil)
	session := "exclusions-folder-" + filepath.Base(root)
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })

	// Act
	claudeHook(t, "UserPromptSubmit", session, cwd, false)
	writeFiles(t, cwd, map[string]string{"app.py": fixCheckVulnerable["app.py"]})
	claudeWrites(t, session, cwd, other, map[string]string{"open.py": "x = 1\n"})
	claudeHook(t, "Stop", session, cwd, false)
	writeFiles(t, cwd, map[string]string{"app.py": fixCheckFixed["app.py"], "secret/one.py": "x = 1\n"})
	claudeHook(t, "Stop", session, other, true)

	// Assert
	reviews, outcomes := got()
	if len(reviews) != 2 || len(outcomes) != 1 {
		t.Fatalf("got %d reviews and %d fix checks", len(reviews), len(outcomes))
	}
	sent := sentPaths(reviews[1].Changes) + " " + sentPaths(outcomes[0].After)
	if !strings.Contains(sent, "app.py") || strings.Contains(sent, "secret/one.py") {
		t.Errorf("sent: %s", sent)
	}
}

// TestExclusionsCoverWhatAMoveRemoves: a file that moves out of an excluded folder is sent as it is
// now, without the lines that it lost.
func TestExclusionsCoverWhatAMoveRemoves(t *testing.T) {
	const (
		from  = "archive/migration.sql"
		to    = "prisma/migrations/20260101000000_orders/migration.sql"
		lost  = "ALTER TABLE \"Hidden\" ENABLE ROW LEVEL SECURITY;\n"
		stays = "CREATE TABLE \"Order\" (id text primary key);\nCREATE TABLE \"Item\" (id text primary key);\nCREATE TABLE \"Shop\" (id text primary key);\n"
	)
	for answer, wantLost := range map[string]bool{`{}`: true, `{"excluded_paths":["archive/**"]}`: false} {
		// Arrange
		got := fixCheckServer(t, map[string]string{"github.com/acme/portal": answer})
		dir := filepath.Join(t.TempDir(), "portal")
		exclusionRepo(t, dir, "github.com/acme/portal", map[string]string{
			projectconfig.FileName: `{"supabase_prisma_migrations":["prisma/migrations"]}`, from: stays + lost})

		// Act
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		r, err := delivery.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		move := func(string, string, io.Writer) error {
			writeFiles(t, dir, map[string]string{from: deleted, to: stays + "-- moved\n"}) // only a comment is new
			gitIn(t, dir, "add", "-A")
			return nil
		}
		if _, err := clirun.Loop(r, clirun.Options{Cwd: dir, Prompt: "p", MaxRounds: 1, Run: move, Out: io.Discard}); err != nil {
			t.Fatal(err)
		}

		// Assert
		reviews, outcomes := got()
		if len(reviews) != 1 || len(outcomes) != 1 || sentPaths(reviews[0].Changes) != to {
			t.Fatalf("%s: reviews %+v, fix checks %+v", answer, reviews, outcomes)
		}
		for _, files := range [][]wire.ChangedFile{reviews[0].Changes, outcomes[0].Before, outcomes[0].After} {
			if sent := strings.Contains(fmt.Sprintf("%+v", files), "Hidden"); sent != wantLost {
				t.Errorf("%s: the lost line was sent: %v, want %v (%+v)", answer, sent, wantLost, files)
			}
		}
	}
}

// TestExclusionsAddedDuringExec: the fix check sends the first round's files again, and by then an
// admin may have excluded them, or the archive that one was moved from.
func TestExclusionsAddedDuringExec(t *testing.T) {
	const (
		sql   = "prisma/migrations/20260101000000_orders/migration.sql"
		stays = "CREATE TABLE \"Order\" (id text primary key);\nCREATE TABLE \"Item\" (id text primary key);\nCREATE TABLE \"Shop\" (id text primary key);\n"
	)
	for answer, want := range map[string]string{
		`{}`:                                      "app.py " + sql,
		`{"excluded_paths":["prisma/**"]}`:        "app.py",
		`{"excluded_paths":["archive/**"]}`:       "app.py " + sql,
		`{"excluded_paths":["*.py"]}`:             "",
		`{"excluded_paths":["*.py","prisma/**"]}`: "",
		`{"excluded":true}`:                       "",
	} {
		// Arrange
		policy := map[string]string{}
		got := fixCheckServer(t, policy)
		dir := filepath.Join(t.TempDir(), "portal")
		exclusionRepo(t, dir, "github.com/acme/portal", map[string]string{
			projectconfig.FileName: `{"supabase_prisma_migrations":["prisma/migrations"]}`, "archive/a.sql": stays + "DROP TABLE \"Hidden\";\n"})
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		r, err := delivery.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		round := 0
		agent := func(string, string, io.Writer) error {
			if round++; round == 1 {
				writeFiles(t, dir, map[string]string{"app.py": fixCheckVulnerable["app.py"], "archive/a.sql": deleted, sql: stays})
				gitIn(t, dir, "add", "-A")
				return nil
			}
			writeFiles(t, dir, map[string]string{"app.py": fixCheckFixed["app.py"]})
			policy["github.com/acme/portal"] = answer
			return os.RemoveAll(scratch.Dir("policy")) // the first answer has expired
		}

		// Act
		var out bytes.Buffer
		if _, err := clirun.Loop(r, clirun.Options{Cwd: dir, Prompt: "p", MaxRounds: 2, Run: agent, Out: &out}); err != nil {
			t.Fatal(err)
		}

		// Assert
		reviews, outcomes := got()
		if sentPaths(reviews[0].Changes) != "app.py "+sql {
			t.Fatalf("%s: the first review got %+v", answer, reviews[0].Changes)
		}
		if want == "" {
			if len(outcomes) != 0 || strings.Contains(out.String(), "re-verified clean") {
				t.Errorf("%s: got %d fix checks, and exec said %s", answer, len(outcomes), out.String())
			}
			continue
		}
		if len(outcomes) != 1 || sentPaths(outcomes[0].Before) != want || sentPaths(outcomes[0].After) != want {
			t.Fatalf("%s: the fix checks got %+v", answer, outcomes)
		}
		// The server's second finding is in a file that isn't one of the changes. It is only checked while
		// nothing is excluded, and exec says so.
		some := want == "app.py"
		if n := len(outcomes[0].Findings); (n == 1) != some || strings.Contains(out.String(), "1 not checked") != some {
			t.Errorf("%s: %d findings are checked, and exec said %s", answer, n, out.String())
		}
		if sent := strings.Contains(fmt.Sprintf("%+v", outcomes[0]), "Hidden"); sent != (strings.Contains(want, sql) && !strings.Contains(answer, "archive")) {
			t.Errorf("%s: the line lost in the move was sent: %v", answer, sent)
		}
	}
}

// TestExclusionsCheckMissesNoEdit: Copilot doesn't wait for the prompt hook, so the agent can already write
// while the hook asks about the repository that the cancelled fix changed.
func TestExclusionsCheckMissesNoEdit(t *testing.T) {
	// Arrange
	got := fixCheckServer(t, nil)
	root := t.TempDir()
	cwd, other := filepath.Join(root, "portal"), filepath.Join(root, "other")
	exclusionRepo(t, cwd, "github.com/acme/portal", nil)
	exclusionRepo(t, other, "github.com/acme/other", nil)
	target, err := url.Parse(os.Getenv(config.EnvServerURL))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/policy/check" && strings.Contains(string(body), "acme/other") && !asked {
			asked = true
			writeFiles(t, cwd, map[string]string{"routes.py": "run(input())\n"})
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(config.EnvServerURL, srv.URL)
	session := "exclusions-edit-" + filepath.Base(root)
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })

	// Act
	claudeHook(t, "UserPromptSubmit", session, cwd, false)
	writeFiles(t, cwd, map[string]string{"app.py": fixCheckVulnerable["app.py"]})
	claudeHook(t, "Stop", session, cwd, false)
	claudeWrites(t, session, cwd, other, map[string]string{"open.py": "x = 1\n"})
	claudeHook(t, "UserPromptSubmit", session, cwd, false)
	claudeHook(t, "Stop", session, cwd, false)

	// Assert
	reviews, _ := got()
	if !asked || len(reviews) != 2 || sentPaths(reviews[1].Changes) != "routes.py" {
		t.Errorf("asked %v, and the reviews got %+v, want routes.py in the second", asked, reviews)
	}
}

// TestExclusionsCoverASymlinkedFolder: a changed file imports a helper through a link to an excluded folder.
func TestExclusionsCoverASymlinkedFolder(t *testing.T) {
	// Arrange
	got := fixCheckServer(t, map[string]string{"github.com/acme/portal": `{"excluded_paths":["private/**"]}`})
	dir := filepath.Join(t.TempDir(), "portal")
	writeFiles(t, dir, map[string]string{"private/value.py": "def run(name): pass\n"})
	if err := os.Symlink("private", filepath.Join(dir, "shared")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	exclusionRepo(t, dir, "github.com/acme/portal", map[string]string{"open/value.py": "def walk(name): pass\n"})
	session := "exclusions-symlink-" + filepath.Base(filepath.Dir(dir))
	t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })

	// Act
	claudeHook(t, "UserPromptSubmit", session, dir, false)
	writeFiles(t, dir, map[string]string{"app.py": "from shared.value import run\nfrom open.value import walk\nrun(input())\nwalk(input())\n"})
	claudeHook(t, "Stop", session, dir, false)

	// Assert
	reviews, _ := got()
	if len(reviews) != 1 {
		t.Fatalf("got %d reviews, want 1", len(reviews))
	}
	if c := reviews[0].Context; len(c) != 1 || c[0].Path != "open/value.py" {
		t.Errorf("the review got the imported code %+v, want only open/value.py", c)
	}
}

// exclusionRepo makes dir a repository with this remote that holds files.
func exclusionRepo(t *testing.T, dir, repo string, files map[string]string) {
	t.Helper()
	writeFiles(t, dir, map[string]string{"README.md": "# Readme\n"})
	writeFiles(t, dir, files)
	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "remote", "add", "origin", "https://"+repo)
	gitIn(t, dir, "add", ".")
	gitIn(t, dir, "commit", "-q", "-m", "base")
}

// claudeWrites writes files in a repository outside cwd. The hook before the write is how the plugin
// gets to know such a repository.
func claudeWrites(t *testing.T, session, cwd, dir string, files map[string]string) {
	t.Helper()
	runWith(t, []string{"--agent=claude"}, fmt.Sprintf(
		`{"hook_event_name":"PreToolUse","session_id":%q,"cwd":%q,"tool_name":"Write","tool_input":{"file_path":%q}}`,
		session, cwd, filepath.Join(dir, "app.py")))
	writeFiles(t, dir, files)
}
