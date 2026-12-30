// Inert paths: the half of the review gate that needs only a file's NAME.
//
// It lives here for the reason IsSecretPath does: the full gate (client/internal/gate)
// also reads a file's CONTENT and is client-internal, while the server's /review drops
// the same paths a current plugin skips. So the PATH-ONLY predicates live here and both
// modules share them. Content heuristics (a comment-only diff, a minified blob detected
// by line length, an SVG with no active content) stay in the client's gate, because
// they need the body.

package pathgate

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/go-enry/go-enry/v2"
	"github.com/go-enry/go-enry/v2/data"
	"github.com/go-enry/go-enry/v2/regex"
)

// lockfileBasenames are machine-generated dependency locks whose names do NOT end in
// `.lock`, so the inertExtensions `.lock` rule misses them. (The `.lock`-named locks —
// yarn.lock, composer.lock, Cargo.lock, poetry.lock, Pipfile.lock, pdm.lock, uv.lock —
// are already caught by extension.) These are never hand-authored; the matching
// hand-authored MANIFEST (package.json, go.mod, *.csproj, build.gradle, …) is NOT
// listed — it stays reviewable, since deps/scripts are a supply-chain surface.
var lockfileBasenames = map[string]bool{
	"package-lock.json":   true, // npm
	"npm-shrinkwrap.json": true, // npm
	"pnpm-lock.yaml":      true, // pnpm
	"go.sum":              true, // Go (go.mod kept)
	"packages.lock.json":  true, // .NET / NuGet
	"gradle.lockfile":     true, // Gradle
	"conda-lock.yml":      true, // conda
}

// generatedSuffixes mark machine-generated source whose extension alone looks
// hand-authored (.js/.css/.go/.py/.cs/.dart). Matched as a suffix of the lowercased
// base name. Minified/bundled web output and codegen (protobuf, C#/Dart designers)
// are noise to review and often huge.
var generatedSuffixes = []string{
	".min.js", ".min.mjs", ".min.css", ".bundle.js", // minified / bundled web output
	".pb.go", "_pb2.py", "_pb2_grpc.py", ".pb.cc", ".pb.h", // protobuf codegen
	".g.cs", ".designer.cs", ".g.dart", // C# / Dart codegen
	// `.gen.<ext>` ANCHORED AT THE END of the base name — the convention emitted by
	// hey-api/openapi-ts, oapi-codegen, sqlc, mockgen and friends. Measured in a
	// customer corpus: one types.gen.ts accounted for 8.4% of all bytes egressed and
	// ~40% of the payload budget on the reviews that carried it. The judge cannot act
	// on it either: a corpus exemption already tells it not to conclude from "a
	// generated API client". NB this is a SUFFIX, not the `.gen.` infix — see
	// generated() for why the infix stays unmatched.
	".gen.ts", ".gen.tsx", ".gen.go", ".gen.py", ".gen.js", ".gen.mjs",
	".gen.dart", ".gen.rs", ".gen.kt", ".gen.cs", ".gen.rb", ".gen.php",
	"_pb.js", "_pb.d.ts", "_pb.ts", "_grpc_pb.js", "_grpc_pb.d.ts", "_pb2.pyi", "_pb2_grpc.pyi",
	".pb.swift", ".grpc.swift",
	".freezed.dart", ".mocks.dart", ".gr.dart",
}

// vendoredSegments are path SEGMENTS that mark a third-party / tool-cache tree
// which go-enry's IsVendor MISSES (measured): Python venvs & caches, several JS
// framework caches, VCS internals, and the IaC provider cache. enry.IsVendor is
// broad but not a superset — it lacks these — so the two are UNIONED in vendored()
// below (enry adds dist/, third_party/, Godeps/, minified libs, hundreds more that
// this list lacks; this list adds what enry misses + separator normalization for
// Windows paths, which enry does not handle). Whole-segment match, so a file named
// e.g. `vendor.go` is unaffected. Build folders (build/, out/, target/) are not here:
// ambiguousBuildSegments below drops them, except Go, TypeScript and Ruby. bin/ is in neither
// list and stays reviewable, since it often holds real scripts.
var vendoredSegments = map[string]bool{
	// JS framework caches enry.IsVendor misses
	"jspm_packages": true, ".next": true, ".nuxt": true, ".svelte-kit": true,
	".angular": true, ".parcel-cache": true, ".turbo": true,
	// Python venvs / tool caches
	"__pycache__": true, ".venv": true, "venv": true, "site-packages": true,
	".eggs": true, ".tox": true, ".nox": true, ".mypy_cache": true,
	".pytest_cache": true, ".ruff_cache": true, ".hypothesis": true,
	// JVM / iOS / IaC
	".gradle": true, "Pods": true, ".terraform": true, ".terragrunt-cache": true,
	// Deploy tool build output, each a default .gitignore entry of its tool: CDK synth
	// (cdk.out, and cdk.out.* named by --output, matched by prefix in VendoredReason),
	// SAM, Serverless, SST, Wrangler, Vercel, Netlify, Nitro, Docusaurus, Expo, Vite.
	"cdk.out": true, ".aws-sam": true, ".serverless": true, ".sst": true,
	".wrangler": true, ".vercel": true, ".netlify": true, ".output": true,
	".docusaurus": true, ".expo": true, ".vite": true,
	// VCS internals
	".git": true, ".svn": true, ".hg": true,
	".nyc_output": true, ".cache": true,
	"__snapshots__": true,
	// NB `coverage/` deliberately NOT here: it is a common first-party DOMAIN word
	// (insurance/health/fintech modules named coverage/) and enry.IsVendor does not
	// cover it, so skipping it would silently drop a real module — the exact
	// false-negative this gate exists to avoid. Coverage *reports* are mild noise we
	// accept. (.nyc_output stays: unambiguously a tool cache.)
}

// Whole directory sequences, bounded by separators. These identify tool output
// more precisely than a bare cache/. The .pnp/cache fixture remains supported for
// compatibility; modern Yarn's project cache is .yarn/cache.
var vendoredPathFragments = []string{
	"/.nx/cache/", "/.pnp/cache/", "/.yarn/cache/", "/tmp/cache/",
}

// ambiguousBuildSegments are build/compiler-output dir names we SKIP, unless the file is in a
// language that compilers read and do not write (sourceExts). enry.IsVendor does NOT cover these
// (dist/ is its only build-output dir). `bin/` is intentionally ABSENT: it commonly holds real
// deploy/utility scripts. cmake-build-* is matched by prefix in VendoredReason.
//
// Projects also give these names to folders of their own code (LEO-1410): an agent changed
// packages/astro/src/core/build/static-build.ts and nothing was reviewed. The language is no
// proof, since a code generator can write Go or TypeScript into build/. In a month of customer
// turns it would have let 141 changed files through, none with a path that looks like output. Other
// hand-written code here still goes unreviewed (accepted risk): build/webpack.config.js, or Java
// in a package named out/. A src/ folder above the build folder does not settle it, because a
// module there writes its own output (src/web/build/).
//
// These names double as common first-party PARENT-dir names, so they are trusted ONLY
// on a RELATIVE path. In the git path FilePath is repo-root-relative, so a match is
// genuinely inside the repo's build output; in the gitless transcript fallback FilePath
// is ABSOLUTE (the agent's tool-input path), where an ancestor dir like
// /home/me/out/proj/ would otherwise spuriously drop EVERY change (a review bypass).
//
// cjs/ and umd/ are the npm package build-output layouts (react-dom/cjs/*.js). Measured
// in a customer corpus: a web export copied React's cjs/ builds into an unignored dir,
// 75 files and 6.4 MB egressed in a month, none of it the developer's code.
var ambiguousBuildSegments = map[string]bool{
	"build": true, "out": true, "target": true, "obj": true,
	"Debug": true, "Release": true, "cjs": true, "umd": true,
}

// sourceExts are Go, TypeScript and Ruby. A TypeScript build does write declarations, which
// are skipped in any folder (declarationSuffixes).
var sourceExts = map[string]bool{
	".go": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true, ".rb": true,
}

// declarationSuffixes are TypeScript's declaration files, in any case. enry.IsVendor knows only
// .d.ts, and only in lower case.
var declarationSuffixes = []string{".d.cts", ".d.mts", ".d.ts"}

func isDeclaration(q string) bool {
	base := BaseLower(q)
	return slices.ContainsFunc(declarationSuffixes, func(suffix string) bool { return strings.HasSuffix(base, suffix) })
}

// reviewedConfig matches the files under .vscode/ and .github/ that a review includes although
// Linguist calls both folders vendored (LEO-1372). They decide what a coding agent or a CI job
// may run, and a rule looks at each of them. CVE-2025-53773 was one: a prompt injection made
// Copilot turn its own approvals off in .vscode/settings.json.
//
//   - .vscode/settings.json: VS Code's approval settings for Copilot (chat.permissions.default,
//     chat.tools.terminal.autoApprove), and extensions' settings, connection passwords included.
//   - .vscode/mcp.json, .github/mcp.json: the MCP servers an agent starts, often with a token.
//     The same file at the root, .mcp.json, was never dropped.
//   - .vscode/tasks.json: commands, such as one that starts an agent with its approvals off.
//   - .github/copilot/settings.json (and settings.local.json): Copilot CLI's shared settings,
//     which accept the same hooks as .github/hooks/.
//   - .github/hooks/*.json: Copilot hooks, which can approve every tool call.
//   - the rest of .github/hooks/, the second group: the JSON file often only names the script
//     that decides. Nothing here checks that a hook really names it.
//   - action.yml or action.yaml below .github/: what an action runs. A composite action's steps
//     are a workflow's in another file.
//
// Everything else in both folders stays out. Case is ignored because macOS and Windows open the
// file under any spelling. The dashboards use the same pattern, through testdata/policy.json.
var reviewedConfig = regexp.MustCompile(`(?is)^(|.*?/)(?:` +
	`\.vscode/(?:settings|mcp|tasks)\.json|` +
	`\.github/(?:mcp\.json|copilot/settings(?:\.local)?\.json|hooks/[^/]+\.json|(?:.+/)?action\.ya?ml|(hooks/.+)))$`)

// ReviewedConfig reports whether p is one of these files, and if it is, whether a review includes
// it. The second answer is final for a listed file: go-enry knows both folders in lower case only,
// so asking it next would let .GITHUB/hooks/.env through.
//
// The tool that reads one of these files finds it by name, so its own name and folder cannot rule
// it out: a hooks file may be called openapi.json, and an action build or test. The folder around
// .vscode/ or .github/ still can (node_modules/pkg/.vscode/settings.json, a tests/ folder). Any
// other file in .github/hooks/ is judged by its path below .github/, so hook tests and prose stay
// out. A secret file or anything in node_modules/ is never included.
//
// The review, Flaw Zero and the dashboards' coverage ask this. Whatever else reads a repository
// (the context scan, the architecture map, C headers) does not, so nothing changed for it.
func ReviewedConfig(p string) (listed, reviewed bool) {
	q := strings.ReplaceAll(p, `\`, "/")
	m := reviewedConfig.FindStringSubmatch(q)
	if m == nil {
		return false, false
	}
	return true, !IsSecretPath(q) && !strings.Contains("/"+strings.ToLower(q), "/node_modules/") &&
		ContextInertReason(m[1]+m[2]) == ""
}

// vendored reports whether a path is third-party / build output we skip. It UNIONS
// two sources: the hand list above (covers common trees enry.IsVendor misses, and
// normalizes Windows separators), and go-enry's IsVendor (Linguist's community-
// maintained vendor patterns: dist/, third_party/, Godeps/, minified libs, …),
// except its blanket cache/ rule: a cache implementation is first-party source.
// Content-based binary/generated detection is separate (inert() → IsGenerated/IsBinary).
//
// CARVE-OUT: CI pipeline definitions (.github/workflows/*, Jenkinsfile) are a real
// security surface — secrets, ${{ }} expression injection, supply-chain — and
// Linguist vendors them; leoprevent keeps them REVIEWABLE. (Other CI/IaC — GitLab/
// CircleCI/Azure, Terraform, k8s, Helm, Dockerfile — enry leaves un-vendored, no
// carve-out needed.) Separator-agnostic.
func IsVendored(p string) bool {
	v, _ := VendoredReason(p)
	return v
}

// VendoredReason reports whether p is vendored AND whether the decision came from the
// go-enry heuristic (byEnry) rather than the explicit hand-list. The caller logs the
// byEnry drops: enry's Linguist patterns match on ambiguous dir words (env/)
// and library-name basenames (controls.js), so a heuristic match on a first-party
// SOURCE file would drop it unreviewed — the exact silent false negative this gate
// exists to avoid. The hand-list matches (byEnry=false) are deterministic and quiet.
func VendoredReason(p string) (isVendored, byEnry bool) {
	q := strings.ReplaceAll(p, `\`, "/")
	// Ambiguous build-output segments are trusted only on a relative path — an absolute
	// path means the gitless fallback, where an ancestor dir would spuriously match.
	rel := !absAnyPlatform(q)
	mayBeOutput := rel && !sourceExts[strings.ToLower(path.Ext(q))]
	segs := strings.Split(q, "/")
	for i, seg := range segs {
		if vendoredSegments[seg] || strings.HasPrefix(seg, "cmake-build") || (i < len(segs)-1 && strings.HasPrefix(seg, "cdk.out.")) {
			return true, false
		}
		if mayBeOutput && ambiguousBuildSegments[seg] {
			return true, false
		}
	}
	for _, fragment := range vendoredPathFragments {
		if strings.HasPrefix(q, fragment[1:]) || strings.Contains(q, fragment) {
			return true, false
		}
	}
	// Pass the separator-normalized path: enry.IsVendor does not handle backslashes,
	// so a Windows-style node_modules\pkg\x.js would otherwise slip through.
	if !isEnryVendor(q) {
		return isDeclaration(q), false
	}
	base := q
	if i := strings.LastIndex(q, "/"); i >= 0 {
		base = q[i+1:]
	}
	if strings.Contains(q, ".github/workflows/") || base == "Jenkinsfile" {
		return false, false // CI config: review it despite Linguist vendoring it
	}
	return true, true
}

const enryCacheRule = `(^|/)cache/`

var enryVendorMatchers = func() []regex.EnryRegexp {
	var matchers []regex.EnryRegexp
	for _, matcher := range data.VendorMatchers {
		if matcher != nil && matcher.String() != enryCacheRule {
			matchers = append(matchers, matcher)
		}
	}
	return matchers
}()

// Compile the remaining public patterns once. Keep the upstream optimized matcher
// for paths without a cache/ component; only those paths need the adjusted policy.
var enryVendorWithoutCache = compileEnryVendorMatcher(enryVendorMatchers)

func compileEnryVendorMatcher(matchers []regex.EnryRegexp) regex.EnryRegexp {
	var atRoot, atComponent, patterns []string
	for _, matcher := range matchers {
		p := matcher.String()
		// Share the common anchors, as go-enry's generated fast matcher does.
		// Repeating (^|/) for every alternative prevents RE2 from sharing that
		// work and makes a negative match much more expensive.
		switch {
		case strings.HasPrefix(p, "(^|/)"):
			atComponent = append(atComponent, "(?:"+strings.TrimPrefix(p, "(^|/)")+")")
		case strings.HasPrefix(p, "^"):
			atRoot = append(atRoot, "(?:"+strings.TrimPrefix(p, "^")+")")
		default:
			patterns = append(patterns, "(?:"+p+")")
		}
	}
	if len(atRoot) > 0 {
		patterns = append(patterns, "(?:^(?:"+strings.Join(atRoot, "|")+"))")
	}
	if len(atComponent) > 0 {
		patterns = append(patterns, "(?:(?:^|/)(?:"+strings.Join(atComponent, "|")+"))")
	}
	if len(patterns) == 0 {
		// Compiling an empty expression would match every path, silently dropping
		// first-party code. An absent vendor rule set must fail toward review.
		return nil
	}
	return regex.MustCompile(strings.Join(patterns, "|"))
}

func isEnryVendor(p string) bool {
	if strings.HasPrefix(p, "cache/") || strings.Contains(p, "/cache/") {
		return enryVendorWithoutCache != nil && enryVendorWithoutCache.MatchString(p)
	}
	return enry.IsVendor(p)
}

// VendoredMatch preserves VendoredReason's decision and, for a go-enry match,
// reports the first matching enabled vendor regexp in upstream order. Explicit hand-list
// matches and reviewable paths have no enry rule. byEnry remains true even if an
// individual pattern is unavailable. Only heuristic matches pay for
// examining individual patterns; ordinary path checks keep go-enry's fast matcher.
func VendoredMatch(p string) (isVendored, byEnry bool, enryRule string) {
	v, byEnry := VendoredReason(p)
	if !byEnry {
		return v, byEnry, ""
	}
	q := strings.ReplaceAll(p, `\`, "/")
	for _, matcher := range enryVendorMatchers {
		if matcher.MatchString(q) {
			return v, byEnry, matcher.String()
		}
	}
	return v, byEnry, "" // Instrumentation must never change the vendor decision.
}

var enryVendorRules = func() map[string]struct{} {
	// Accept older plugins' aggregate counts too, including their cache/ rule.
	rules := make(map[string]struct{}, len(data.VendorMatchers))
	for _, matcher := range data.VendorMatchers {
		if matcher != nil {
			rules[matcher.String()] = struct{}{}
		}
	}
	return rules
}()

// IsEnryVendorRule accepts only public patterns compiled into this go-enry version,
// so the telemetry field cannot carry arbitrary text or fragments of a file path.
// The immutable allowlist is built once, rather than scanning regexps per decision.
func IsEnryVendorRule(rule string) bool {
	_, ok := enryVendorRules[rule]
	return ok
}

// absAnyPlatform reports whether a separator-normalized path is absolute on ANY
// platform, not merely on the one this binary was built for. filepath.IsAbs answers
// the host's question: on Windows it calls /home/me/out/proj/app.py RELATIVE (no drive
// letter), so the ambiguous `out` ancestor matched and the whole project was dropped
// UNREVIEWED — the exact review bypass the relative-only rule exists to prevent, just
// on the other OS. A path shape this cannot recognise falls through to filepath.IsAbs,
// and an unrecognised shape reads as relative, so the residual risk is unchanged.
// Erring toward absolute errs toward reviewing.
func absAnyPlatform(q string) bool {
	if strings.HasPrefix(q, "/") { // POSIX, and a normalized UNC //server/share
		return true
	}
	if len(q) >= 2 && q[1] == ':' && isDriveLetter(q[0]) { // C:/… and drive-relative C:…
		return true
	}
	return filepath.IsAbs(q)
}

func isDriveLetter(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

// baseLower returns the lowercased base name of a path, separator-agnostic.
func BaseLower(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

// generated reports whether a lowercased base name ends in a known codegen/minified
// suffix (see generatedSuffixes).
func IsGeneratedName(base string) bool {
	for _, s := range generatedSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	// `.generated.` codegen infix (e.g. types.generated.ts, api.generated.go) — an
	// unambiguous convention enry's suffix rules miss. NB the terser `.gen.` marker is
	// still deliberately NOT matched as an INFIX: `.gen.` mid-name is too easy to
	// false-hit a real source name (gen.service.ts, token.gen.helper.ts) → we would
	// blind the judge to actual code. Only the anchored `<name>.gen.<ext>` tail is
	// treated as generated, via generatedSuffixes above.
	return strings.Contains(base, ".generated.") || strings.HasPrefix(base, "zz_generated.")
}

// testSegments are path SEGMENTS that mark a browser/integration test tree whose
// SUPPORT files enry.IsTest misses. enry matches on the FILE name (login.spec.ts,
// UserTest.java), so a Playwright/Cypress suite's page objects, helpers, fixtures and
// setup files — login.page.ts, auth.helper.ts, base-test.ts, auth.setup.ts — sail
// through even though they are test-only by construction. Measured in a customer
// corpus: 41 such files, 636 KB egressed, including a totp.helper.ts and an
// auth.constants.ts whose whole content is throwaway test credentials — the
// false-positive bait the test rule exists to keep out.
//
// Whole-segment match, and unlike ambiguousBuildSegments these are trusted on an
// ABSOLUTE path too: `e2e` and `cypress` are not plausible ancestor-directory names on
// a developer's machine, so the gitless-fallback hazard (an ancestor dir silently
// dropping a whole project) does not arise.
var testSegments = map[string]bool{
	"e2e": true, "cypress": true, "playwright": true, "__tests__": true,
}

// ambiguousTestSegments are the bare `test`/`tests` DIRECTORIES. They used to be left in on
// purpose, as a first-party domain word (a `tests` table module, dbt data tests); measured
// on production (LEO-528, 2026-10-01 to 10-14) the omission let 3.6% of all reviewed files
// through from test trees that enry's file-name matchers do not see (998 of them from one
// customer's `tests/*.ts` suite), and every finding they produced was test-code noise: five
// SQL injections in integration tests. The trade is now the other way: a dbt data test under
// `tests/` goes unreviewed. Two guards keep the drop narrow: the segment must be a DIRECTORY
// (never the basename), and, like ambiguousBuildSegments, it is trusted only on a RELATIVE
// path, since `~/test/proj` is a plausible ancestor on a developer's machine and the gitless
// fallback would otherwise drop the whole project.
var ambiguousTestSegments = map[string]bool{"test": true, "tests": true}

// testBasenames are test-harness config/bootstrap files that carry no shipped logic.
var testBasenames = map[string]bool{
	"tsconfig.spec.json": true, "phpunit.xml": true, "phpunit.xml.dist": true,
	"jest.config.js": true, "jest.config.ts": true, "jest.setup.js": true, "jest.setup.ts": true,
	"vitest.config.js": true, "vitest.config.ts": true, "playwright.config.ts": true,
	"conftest.py": true, "karma.conf.js": true,
}

// testSupport reports whether a path is test-only by convention in a way enry.IsTest
// does not detect: a test-tree segment, a harness config file, or PHPUnit's
// `<Name>Test.php` / `<Name>TestCase.php` naming (enry covers *Test.java but not the
// PHP convention). Separator-agnostic, mirroring vendored().
func testSupport(p string) bool {
	q := strings.ReplaceAll(p, `\`, "/")
	rel := !absAnyPlatform(q)
	segs := strings.Split(q, "/")
	for i, seg := range segs {
		if testSegments[seg] {
			return true
		}
		if rel && i < len(segs)-1 && ambiguousTestSegments[seg] {
			return true
		}
	}
	if testBasenames[BaseLower(q)] {
		return true
	}
	// PHPUnit's `<Name>Test.php` / `<Name>TestCase.php`. Matched CASE-SENSITIVELY on the
	// raw base name, because PHPUnit's convention is PascalCase and a lowercased suffix
	// check drops real source: latest.php and Attest.php both end in "test.php".
	// (`_test.php` is accepted too — the snake_case variant some suites use.)
	raw := q
	if i := strings.LastIndex(q, "/"); i >= 0 {
		raw = q[i+1:]
	}
	for _, suf := range []string{"Test.php", "TestCase.php", "_test.php"} {
		if len(raw) > len(suf) && strings.HasSuffix(raw, suf) {
			return true
		}
	}
	return false
}

// IsEditorBackup reports an editor's backup or lock copy (emacs/gedit `file~`, `.#file`,
// `#file#`), or a numbered backup (`file.bak.2`, `.claude.json.backup.1791213689107`)
// whose trailing number hides the `.bak`/`.backup` extension from inertExtensions. The
// live file is reviewed instead, so these are redundant. Checked on the RAW base name,
// since a trailing `~` survives lowercasing.
func IsEditorBackup(p string) bool {
	base := BaseLower(p)
	if strings.HasSuffix(base, "~") || strings.HasPrefix(base, ".#") ||
		(strings.HasPrefix(base, "#") && strings.HasSuffix(base, "#")) {
		return true
	}
	if i := strings.LastIndexByte(base, '.'); i > 0 && allDigits(base[i+1:]) {
		return inertBackupExts[filepath.Ext(base[:i])]
	}
	return false
}

// inertBackupExts are the backup extensions a numbered copy may carry before its number.
var inertBackupExts = map[string]bool{".bak": true, ".backup": true, ".orig": true, ".old": true, ".bkp": true}

// IsLockfile reports a machine-generated dependency lock, by extension or by one of the
// names the extension misses. The hand-authored MANIFEST beside it (package.json, go.mod,
// *.csproj) is deliberately NOT matched: a new dependency or a postinstall script is real
// supply-chain surface.
func IsLockfile(p string) bool {
	if strings.EqualFold(filepath.Ext(p), ".lock") {
		return true
	}
	return lockfileBasenames[BaseLower(p)]
}

// IsTestPath reports a test file, by enry's Linguist matchers or by the conventions they
// miss. Test code is the developer's own but is not a shipped security surface, and it is
// dense with hardcoded credentials and localhost URLs that read as false-positive bait.
func IsTestPath(p string) bool {
	return enry.IsTest(p) || testSupport(p)
}

// dependencyFixtureDirs are folder names that hold fixtures rather than code, beside the test paths.
var dependencyFixtureDirs = map[string]bool{"testdata": true, "fixtures": true, "__fixtures__": true, "fixture": true}

// IsDependencyTestArea reports a dependency file in a test area (a fixture folder at any depth, or
// a test path), whose dependencies are reported only when they're malware. The client drops such
// a file's answer unless it has malware, and the server doesn't record it then either.
func IsDependencyTestArea(p string) bool {
	p = filepath.ToSlash(p)
	for _, seg := range strings.Split(path.Dir(p), "/") {
		if dependencyFixtureDirs[seg] {
			return true
		}
	}
	return IsTestPath(p)
}

// InertReason names why a path needs no review, or returns "" when it does.
//
// ⚠️ IT ANSWERS FROM THE NAME ALONE, WHICH IS WHAT MAKES IT USABLE BEFORE A FETCH — and
// it is therefore a STRICT SUBSET of the client gate's answer, never a replacement for it.
// A caller that has the body still has content checks to run; a caller that does not can
// at least decline to pay for one.
//
// ⚠️ AND IT NAMES THE REASON RATHER THAN RETURNING A BOOLEAN, because both callers have to
// say what they skipped: a silently absent file reads as a file with nothing wrong in it.
func InertReason(p string) string {
	switch listed, reviewed := ReviewedConfig(p); {
	case reviewed:
		return ""
	case listed:
		return "vendored or build output"
	}
	return ContextInertReason(p)
}

// ContextInertReason is InertReason without the agent settings files (LEO-1372). The
// repository-context scan asks it: those files say nothing about how the project is built.
func ContextInertReason(p string) string {
	switch {
	case IsVendored(p):
		return "vendored or build output"
	case IsDatabaseData(p):
		return "database data"
	case IsMigration(p):
		return "database migration"
	case IsDatabaseDump(p):
		return "database dump"
	case IsEditorBackup(p):
		return "editor backup"
	case IsLockfile(p):
		return "lockfile"
	case IsTestPath(p):
		return "test"
	case IsInertExtension(p), IsChecksumList(p):
		return "prose, stylesheet or asset"
	case IsGeneratedName(BaseLower(p)):
		return "generated"
	case IsAPISpec(p):
		return "API spec"
	}
	return ""
}

// ReviewInertReason applies the narrow Supabase changed-file exception. Other
// callers, Flaw Zero (InertReason) and repository context (ContextInertReason), keep
// their existing migration exclusion. No other path exclusion is bypassed.
func ReviewInertReason(p string, prismaDirs []string) string {
	reason := InertReason(p)
	if reason != "database migration" || !IsReviewableMigration(p, prismaDirs) {
		return reason
	}
	switch {
	case IsDatabaseDumpForReview(p):
		return "database dump"
	case IsEditorBackup(p):
		return "editor backup"
	case IsLockfile(p):
		return "lockfile"
	case IsTestPath(p):
		return "test"
	case IsInertExtension(p), IsChecksumList(p):
		return "prose, stylesheet or asset"
	case IsGeneratedName(BaseLower(p)):
		return "generated"
	case IsAPISpec(p):
		return "API spec"
	}
	return ""
}
