package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/clirun"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/delivery"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/scratch"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// fixCheckVulnerable is a turn's first half: the flagged code, and files a review skips. A review
// can raise the finding in tests/seed.py because it also reads what the changed code imports.
var fixCheckVulnerable = map[string]string{
	"app.py":              "import os\nfrom src.env.policy import run\nos.system(input('command'))\n",
	"routes.py":           "app.add_route('/run', run)\n",
	"tests/seed.py":       "os.system(name)\n",
	"src/env/policy.py":   "def run(name): pass\n",
	"docs/notes.md":       "# Notes\n",
	"package-lock.json":   "{}\n",
	"build/out.js":        "run()\n",
	".vscode/launch.json": "{}\n",
	"tests/app_test.py":   "def test_run(): pass\n",
}

const fixCheckMigration = "prisma/migrations/20261222090000_policy/migration.sql"

// fixCheckFixed is the second half. The fix is spread over files a review skips: the project's own
// helper in a folder named env/, a migration, a route that is now a comment. And the flagged line
// went to a file under tests/ as well.
var fixCheckFixed = map[string]string{
	"app.py":            "import os\nfrom src.env.policy import run\nrun(input('command'))\n",
	"routes.py":         "# app.add_route('/run', run)\n",
	"src/env/policy.py": "def run(name): subprocess.run(ALLOWED[name])\n",
	fixCheckMigration:   "create policy owner_read on bookings using (owner_id = auth.uid());\n",
	"tests/moved.py":    "import os\nos.system(input('command'))\n",
	"docs/notes.md":     "# Notes\nThe command is fixed now.\n",
}

// TestFixCheckSendsOnlyFilesAFixCanBeIn runs the plugin against a fake server, once per way a fix
// check goes out, and looks at what reaches /outcome (LEO-1381).
func TestFixCheckSendsOnlyFilesAFixCanBeIn(t *testing.T) {
	const (
		wantAfter   = "app.py " + fixCheckMigration + " routes.py src/env/policy.py tests/moved.py tests/seed.py"
		wantSkipped = 5
	)
	ways := map[string]func(t *testing.T, session, dir string){
		"second stop": func(t *testing.T, session, dir string) {
			runFixTurn(t, session, dir, fixCheckVulnerable, fixCheckFixed)
		},
		// The developer stops the fix turn and writes a new prompt. The next Stop sends what the
		// plugin saved, so files that an older plugin saved are filtered the same way.
		"after a cancelled turn": func(t *testing.T, session, dir string) {
			claudeHook(t, "UserPromptSubmit", session, dir, false)
			writeFiles(t, dir, fixCheckVulnerable)
			claudeHook(t, "Stop", session, dir, false)
			writeFiles(t, dir, fixCheckFixed)
			claudeHook(t, "UserPromptSubmit", session, dir, false)
			claudeHook(t, "Stop", session, dir, false)
		},
		"leoprevent exec": func(t *testing.T, _, dir string) {
			loopExec(t, dir, fixCheckVulnerable, fixCheckFixed)
		},
	}
	for name, send := range ways {
		t.Run(name, func(t *testing.T) {
			// Arrange
			got := fixCheckServer(t, nil)
			dir := t.TempDir()
			session := "fix-check-" + filepath.Base(dir)
			t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
			gitIn(t, dir, "init", "-q")
			gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "base")

			// Act
			send(t, session, dir)

			// Assert
			reviews, outcomes := got()
			if len(reviews) == 0 || sentPaths(reviews[0].Changes) != "app.py routes.py" {
				t.Errorf("the reviews got %+v", reviews)
			}
			if len(outcomes) != 1 {
				t.Fatalf("got %d fix checks, want 1", len(outcomes))
			}
			if after := sentPaths(outcomes[0].After); after != wantAfter {
				t.Errorf("the fix check got\n%s, want\n%s", after, wantAfter)
			}
			if n := outcomes[0].SkippedFiles; n == nil || *n != wantSkipped {
				t.Errorf("skipped_files = %v, want %d", n, wantSkipped)
			}
		})
	}
}

// TestFixCheckIdentifiesARenamedFile: the server recognises a flagged file under its new name by git's ids
// of its content (api.followRenames, LEO-1383). Without them the finding would read as fixed.
func TestFixCheckIdentifiesARenamedFile(t *testing.T) {
	const helpers = "\ndef first(): pass\n\ndef second(): pass\n\ndef third(): pass\n"
	start := map[string]string{"app.py": "import os\nname = input('name')\nos.system(name)\n" + helpers}
	turn := map[string]string{"app.py": start["app.py"] + "\ndef fourth(): pass\n"}
	ways := map[string]struct {
		fix  func(t *testing.T, dir string)
		same func(was, now wire.ChangedFile) bool
	}{
		"git mv": {
			func(t *testing.T, dir string) { gitIn(t, dir, "mv", "app.py", "main.py") },
			func(was, now wire.ChangedFile) bool { return was.BlobSHA == now.BlobSHA },
		},
		"git mv and an edit": {
			func(t *testing.T, dir string) {
				gitIn(t, dir, "mv", "app.py", "main.py")
				writeFiles(t, dir, map[string]string{"main.py": "# Entry point.\n" + turn["app.py"]})
			},
			func(was, now wire.ChangedFile) bool { return was.BaseBlobSHA == now.BaseBlobSHA },
		},
		"the turn's edit undone, then git mv": {
			func(t *testing.T, dir string) {
				writeFiles(t, dir, start)
				gitIn(t, dir, "mv", "app.py", "main.py")
			},
			func(was, now wire.ChangedFile) bool { return was.BaseBlobSHA == now.BlobSHA },
		},
		"a move without git": {
			func(t *testing.T, dir string) {
				if err := os.Rename(filepath.Join(dir, "app.py"), filepath.Join(dir, "main.py")); err != nil {
					t.Fatal(err)
				}
			},
			func(was, now wire.ChangedFile) bool { return was.BlobSHA == now.BlobSHA },
		},
	}
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			// Arrange
			got := fixCheckServer(t, nil)
			dir := t.TempDir()
			session := "renamed-" + filepath.Base(dir)
			t.Cleanup(func() { outcome.Clear(session); outcome.ClearLedger(session) })
			gitIn(t, dir, "init", "-q")
			writeFiles(t, dir, start)
			gitIn(t, dir, "add", "app.py")
			gitIn(t, dir, "commit", "-q", "-m", "base")
			hook := func(event string, active bool) {
				runWith(t, []string{"--agent=claude"}, fmt.Sprintf(`{"hook_event_name":%q,"session_id":%q,"cwd":%q,"stop_hook_active":%v}`, event, session, dir, active))
			}

			// Act
			hook("UserPromptSubmit", false)
			writeFiles(t, dir, turn)
			hook("Stop", false)
			way.fix(t, dir)
			hook("Stop", true)

			// Assert
			_, outcomes := got()
			if len(outcomes) != 1 {
				t.Fatalf("got %d fix checks, want 1", len(outcomes))
			}
			file := func(files []wire.ChangedFile, path string) wire.ChangedFile {
				i := slices.IndexFunc(files, func(c wire.ChangedFile) bool { return c.Path == path })
				if i < 0 {
					t.Fatalf("%s is not in %q", path, sentPaths(files))
				}
				return files[i]
			}
			was, gone, now := file(outcomes[0].Before, "app.py"), file(outcomes[0].After, "app.py"), file(outcomes[0].After, "main.py")
			if !gone.Deleted || was.BlobSHA == "" || was.BaseBlobSHA == "" || !way.same(was, now) {
				t.Errorf("the new file can't be recognised:\nwas  %s from %s\ngone %v\nnow  %s from %s", was.BlobSHA, was.BaseBlobSHA, gone.Deleted, now.BlobSHA, now.BaseBlobSHA)
			}
		})
	}
}

// runFixTurn is a turn that the first Stop blocks: the agent writes first, gets the findings, and
// writes fix.
func runFixTurn(t *testing.T, session, dir string, first, fix map[string]string) {
	t.Helper()
	claudeHook(t, "UserPromptSubmit", session, dir, false)
	writeFiles(t, dir, first)
	claudeHook(t, "Stop", session, dir, false)
	writeFiles(t, dir, fix)
	claudeHook(t, "Stop", session, dir, true)
}

func claudeHook(t *testing.T, event, session, dir string, active bool) {
	t.Helper()
	runWith(t, []string{"--agent=claude"}, fmt.Sprintf(
		`{"hook_event_name":%q,"session_id":%q,"cwd":%q,"stop_hook_active":%v}`, event, session, dir, active))
}

// loopExec is `leoprevent exec` with an agent that writes the next of rounds each time it runs.
func loopExec(t *testing.T, dir string, rounds ...map[string]string) {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	r, err := delivery.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	run := func(string, string, io.Writer) error {
		writeFiles(t, dir, rounds[0])
		rounds = rounds[1:]
		return nil
	}
	if _, err := clirun.Loop(r, clirun.Options{Cwd: dir, Prompt: "p", MaxRounds: len(rounds), Run: run, Out: io.Discard}); err != nil {
		t.Fatal(err)
	}
}

// deleted, as the text of a file, makes writeFiles delete it.
const deleted = "(deleted)"

// writeFiles writes each file, or deletes it.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for f, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(f))
		if body == deleted {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func sentPaths(files []wire.ChangedFile) string {
	var out []string
	for _, f := range files {
		out = append(out, f.Path)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// fixCheckServer points the plugin at a server that raises two findings on the first review and none
// later. policy is its answer to /policy/check per repository: "" is a server error, and a repository
// that isn't in it has nothing excluded. The result reports every /review and /outcome request.
func fixCheckServer(t *testing.T, policy map[string]string) func() (reviews []wire.ReviewRequest, outcomes []wire.OutcomeRequest) {
	t.Helper()
	var mu sync.Mutex
	var reviews []wire.ReviewRequest
	var outcomes []wire.OutcomeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/review":
			var req wire.ReviewRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			reviews = append(reviews, req)
			if len(reviews) > 1 {
				fmt.Fprint(w, `{"verdict":"clean"}`)
				return
			}
			fmt.Fprint(w, `{"verdict":"triggered","review_id":"original","findings":[`+
				`{"rule":"cmdi","name":"Command injection","location":"app.py:3","issue":"i","fix":"f"},`+
				`{"rule":"cmdi","name":"Command injection","location":"tests/seed.py:1","issue":"i","fix":"f"}]}`)
		case "/outcome":
			var req wire.OutcomeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			outcomes = append(outcomes, req)
			fmt.Fprint(w, `{"scored":true}`)
		case "/policy/check":
			var req wire.PolicyCheckRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			switch answer, ok := policy[req.Repo]; {
			case !ok:
				fmt.Fprint(w, `{}`)
			case answer == "":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				fmt.Fprint(w, answer)
			}
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv(config.EnvServerURL, srv.URL)
	t.Setenv(config.EnvTier, config.TierCloud)
	t.Setenv(config.EnvLicenseKey, "test-license")
	// Its own caches and configuration keep the test off this machine's real set-up.
	t.Cleanup(scratch.SetUserCacheDirForTest(t.TempDir()))
	t.Cleanup(config.SetUserConfigDirForTest(t.TempDir()))
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return func() ([]wire.ReviewRequest, []wire.OutcomeRequest) {
		mu.Lock()
		defer mu.Unlock()
		return reviews, outcomes
	}
}
