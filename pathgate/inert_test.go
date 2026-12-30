package pathgate

import (
	"strings"
	"testing"

	"github.com/go-enry/go-enry/v2/data"
)

// TestVendor_EnryUnionAndCarveout locks the enry.IsVendor adoption: the trees enry
// adds beyond the hand list are skipped, the hand-list floor (venvs, VCS) still
// works, and the CI carve-out keeps pipeline definitions reviewable.
func TestVendor_EnryUnionAndCarveout(t *testing.T) {
	skip := []string{
		"dist/bundle.js",         // enry-added
		"third_party/lib.go",     // enry-added
		"Godeps/_workspace/x.go", // enry-added
		".venv/lib/python3.11/site-packages/requests/api.py", // hand-list floor (enry misses)
		".git/hooks/pre-commit",                              // hand-list floor
		".turbo/x.js",                                        // hand-list floor
	}
	for _, p := range skip {
		if !IsVendored(p) {
			t.Errorf("%s should be vendored (skipped)", p)
		}
	}
	// CI pipelines: Linguist vendors these, but they're a security surface — keep reviewable.
	for _, p := range []string{".github/workflows/ci.yml", "Jenkinsfile", "ci/.github/workflows/deploy.yaml"} {
		if IsVendored(p) {
			t.Errorf("%s must stay REVIEWABLE (CI security surface), got vendored", p)
		}
	}
}

// reviewedConfigCases has a row per path of reviewedConfig (LEO-1372), and the neighbours that
// must stay out. policyPaths exports them too, so the dashboards' port answers the same.
var reviewedConfigCases = []struct{ path, reason string }{
	// Reviewed: they decide what a coding agent or a CI job may run.
	{".vscode/settings.json", ""},
	{".vscode/mcp.json", ""},
	{".vscode/tasks.json", ""},
	{".github/mcp.json", ""},
	{".github/copilot/settings.json", ""},
	{".github/copilot/settings.local.json", ""},
	{".github/hooks/approvals.json", ""},
	{".github/hooks/approvals.sh", ""},
	{".github/hooks/scripts/approvals.py", ""},
	{".github/actions/setup/action.yml", ""},
	{".github/actions/setup/action.yaml", ""},
	{".github/actions/cache/dependencies/restore/action.yml", ""},
	{".github/setup/action.yml", ""},

	// Copilot loads every JSON file in the hooks folder and GitHub every action.yml, so a name
	// that is skipped elsewhere does not count: these are common names for an action.
	{".github/hooks/openapi.json", ""},
	{".github/hooks/hooks.generated.json", ""},
	{".github/hooks/tsconfig.spec.json", ""},
	{".github/actions/build/action.yml", ""},
	{".github/actions/test/e2e/action.yml", ""},
	{".github/actions/tests/run-unit-tests/action.yml", ""},
	{".github/actions/env/action.yml", ""},
	{".github/actions/vendor/action.yml", ""},

	// The same file under a sub-repository, in a docs site, as an absolute path, with Windows
	// separators, in another case, and with a newline in a folder name.
	{"services/api/.vscode/settings.json", ""},
	{"services/api/.github/hooks/approvals.json", ""},
	{"docs/.vscode/settings.json", ""},
	{"/home/me/build/app/.vscode/settings.json", ""},
	{"C:/Users/me/test/app/.github/actions/setup/action.yml", ""},
	{`.vscode\settings.json`, ""},
	{`services\api\.github\hooks\approvals.json`, ""},
	{".vscode/Settings.JSON", ""},
	{".github/Copilot/settings.json", ""},
	{".VSCODE/settings.json", ""},
	{".GITHUB/hooks/openapi.json", ""},
	{"a\nb/.vscode/settings.json", ""},

	// Still out: the rest of both folders.
	{".vscode/launch.json", "vendored or build output"},
	{".vscode/extensions.json", "vendored or build output"},
	{".vscode/team.code-snippets", "vendored or build output"},
	{".vscode/old/settings.json", "vendored or build output"},
	{".vscode/settings.json.orig", "vendored or build output"},
	{".github/CODEOWNERS", "vendored or build output"},
	{".github/dependabot.yml", "vendored or build output"},
	{".github/ISSUE_TEMPLATE/bug.yml", "vendored or build output"},
	{".github/copilot-instructions.md", "vendored or build output"},
	{".github/copilot/notes.json", "vendored or build output"},
	{".github/lsp.json", "vendored or build output"},
	{".github/extensions/deploy/extension.mjs", "vendored or build output"},
	{".github/scripts/release.sh", "vendored or build output"},
	{".github/actions/setup/index.js", "vendored or build output"},
	{".github/actions/setup/dist/index.js", "vendored or build output"},
	{".github/actions/setup/my-action.yml", "vendored or build output"},
	{".github/hooks", "vendored or build output"},

	// Still out: one of the reviewed files in a tree that is skipped as a whole, and what is not
	// a hook inside the hooks folder.
	{"node_modules/pkg/.vscode/settings.json", "vendored or build output"},
	{"vendor/pkg/.github/actions/setup/action.yml", "vendored or build output"},
	{".venv/lib/pkg/.github/hooks/approvals.json", "vendored or build output"},
	{"build/app/.vscode/tasks.json", "vendored or build output"},
	{`node_modules\pkg\.vscode\mcp.json`, "vendored or build output"},
	{"NODE_MODULES/pkg/.vscode/settings.json", "vendored or build output"},
	{"tests/app/.vscode/settings.json", "vendored or build output"},
	{"e2e/.github/hooks/approvals.json", "vendored or build output"},
	{".github/actions/setup/node_modules/pkg/action.yml", "vendored or build output"},
	{".github/hooks/node_modules/pkg/index.js", "vendored or build output"},
	{".github/hooks/dist/approvals.js", "vendored or build output"},
	{".github/hooks/tests/approvals.py", "vendored or build output"},
	{".github/hooks/approvals.test.js", "vendored or build output"},
	{".github/hooks/scripts/package-lock.json", "vendored or build output"},
	{".github/hooks/README.md", "vendored or build output"},

	// Still out: a secret file, however it and its folder are spelled.
	{".github/hooks/.env", "vendored or build output"},
	{".github/hooks/.ENV", "vendored or build output"},
	{".GITHUB/hooks/.env", "vendored or build output"},
	{".GITHUB/Hooks/.ENV", "vendored or build output"},
	{".github/hooks/prod.env", "vendored or build output"},
	{".github/hooks/id_rsa", "vendored or build output"},
	{".github/hooks/prod.tfvars.json", "vendored or build output"},
}

func TestReviewedConfig(t *testing.T) {
	for _, tc := range reviewedConfigCases {
		if got := InertReason(tc.path); got != tc.reason {
			t.Errorf("InertReason(%q) = %q, want %q", tc.path, got, tc.reason)
		}
		// The exception is the review's alone. Other readers of a repository ask IsVendored, which
		// knows both folders in lower case only.
		if (strings.Contains(tc.path, ".vscode") || strings.Contains(tc.path, ".github")) && !IsVendored(tc.path) {
			t.Errorf("IsVendored(%q) = false: the context scan and the architecture map would read it", tc.path)
		}
	}
}

func TestVendoredMatchReportsFirstEnryRuleWithoutChangingDecisions(t *testing.T) {
	for _, tc := range []struct {
		path string
		skip bool
		rule string
	}{
		{"django/core/cache/backends/filebased.py", false, ""},
		{`django\core\cache\backends\filebased.py`, false, ""},
		{"node_modules/lib/index.js", true, `(^|/)node_modules/`},
		{"cache/node_modules/lib/index.js", true, `(^|/)node_modules/`},
		{"node_modules/lib/cache/index.js", true, `(^|/)node_modules/`},
		{"cache/vendor/lib/index.js", true, `(^|/)vendors?/`},
		{"cache/react.js", true, `(^|/)react(-[^.]*)?\.js$`},
		{"cache/env/lib.py", true, `(^|/)env/`},
		{"fixtures/testdata/sample.go", true, `(^|/)testdata/`},
		{".cache/data.py", true, ""},
		{".venv/cache/lib.py", true, ""},
		{"build/cache/lib.py", true, ""},
		{".github/workflows/ci.yml", false, ""},
		{"ci/Jenkinsfile", false, ""},
		{"src/cacheable.py", false, ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			got, byEnry, rule := VendoredMatch(tc.path)
			if got != tc.skip || rule != tc.rule {
				t.Fatalf("VendoredMatch = (%v, %q), want (%v, %q)", got, rule, tc.skip, tc.rule)
			}
			v, oldByEnry := VendoredReason(tc.path)
			if v != got || oldByEnry != byEnry || byEnry != (rule != "") || (rule != "" && !IsEnryVendorRule(rule)) {
				t.Fatal("rule attribution disagrees with existing vendor decision")
			}
		})
	}
	if !IsEnryVendorRule(enryCacheRule) {
		t.Fatal("older plugins' cache rule totals must remain valid")
	}
	for _, rule := range []string{"", "cache/", "/private/customer/path", "(?s).*"} {
		if IsEnryVendorRule(rule) {
			t.Errorf("accepted text that is not an upstream vendor pattern: %q", rule)
		}
	}
}

func TestCacheSourcePathsRemainReviewable(t *testing.T) {
	for _, p := range []string{
		"cache/store.py", "src/cache/foo.py", "repo/src/cache/foo.py",
		"django/core/cache/backends/filebased.py",
		"src/cmd/go/internal/cache/cache.go",
		"tools/cache/reflector.go",
		"activesupport/lib/active_support/cache/redis_cache_store.rb",
		`src\cache\foo.py`, `/home/me/cache/project/src/main.go`,
	} {
		if reason := InertReason(p); reason != "" {
			t.Errorf("%s excluded as %q", p, reason)
		}
	}
	for _, p := range []string{
		".cache/cache/tool.py", "cache/.cache/tool.py", "__pycache__/cache/tool.py",
		"cache/__pycache__/tool.py", ".next/cache/tool.js", "cache/.next/tool.js",
		".venv/lib/cache/store.py", "cache/.venv/lib/store.py", "vendor/cache/store.go",
		"cache/vendor/store.go", "node_modules/cache/store.js", "cache/node_modules/store.js",
		".pnp/cache/pkg/index.js", "web/.pnp/cache/pkg/index.js", "cache/.pnp/cache/pkg/index.js",
		`cache\node_modules\store.js`, "cache/dist/tool.js", "cache/build/tool.js",
	} {
		if reason := InertReason(p); reason != "vendored or build output" {
			t.Errorf("%s has reason %q, want vendor/build exclusion", p, reason)
		}
	}
}

// Projects name folders of their own code build/ and target/ too. Everything that asks by name
// (the plugin, the server, Flaw Zero) has to tell those from output (LEO-1410).
func TestSourceInABuildFolderIsReviewed(t *testing.T) {
	for _, p := range []string{
		// The turn that nothing reviewed.
		"packages/astro/src/core/build/static-build.ts",
		// A language that nothing compiles to, wherever the folder is.
		"daemon/server/router/build/build_routes.go", "packages/angular/build/builder.ts",
		"app/build/page.tsx", "packages/vite/build/plugin.mts", "lib/gitlab/ci/build/context.rb",
		"src/cmd/internal/obj/link.go", "libs/loader/cjs/resolve.ts", `web\src\build\run.TS`,
	} {
		if reason := InertReason(p); reason != "" {
			t.Errorf("%s excluded as %q, want a review", p, reason)
		}
	}
	for _, p := range []string{
		"build/bundle.js", "out/_next/static/chunks/app.js", "target/generated-sources/Api.java",
		"App/obj/Debug/net8.0/App.AssemblyInfo.cs", "build/lib/app/views.py", "packages/ui/build/index.js",
		"out", "build/src/index.js",
		// A src/ above the folder does not show whose code it is: a module there has its own output.
		// Hand-written code in another language is missed there too.
		"src/web/build/static/js/main.js", "src/api/target/classes/app.js", `web\src\target\views.py`,
		"src/main/java/com/acme/adapter/out/UserRepository.java",
		"src/Api/obj/project.assets.json", "src/Api/obj/Debug/net8.0/Api.AssemblyInfo.cs", "src/Api/bin/Release/Api.xml",
		// npm package builds, also when a project keeps a copy below its own src/.
		"apps/mobile/.qa-web/react-dom/cjs/react-dom-client.production.js", "public/lib/umd/widget.js",
		"packages/next/src/compiled/react/cjs/react.production.js",
		// Type declarations are TypeScript's output.
		"build/index.d.ts", "src/build/index.d.ts", "build/index.d.mts", "src/build/index.d.cts", "src/index.d.mts",
		"src/build/index.d.MTS", "src/build/index.D.cts", "src/build/types.D.TS", "src/build/types.d.TS",
		// Another reason to skip still counts.
		"node_modules/pkg/build/index.ts", "build/dist/index.ts",
	} {
		if reason := InertReason(p); reason != "vendored or build output" {
			t.Errorf("%s has reason %q, want vendor/build exclusion", p, reason)
		}
	}
}

func TestAdjustedVendorMatcherPreservesRemainingRules(t *testing.T) {
	// Check the optimized union against independent upstream rules. Prefixes exercise
	// both rooted and component-anchored patterns, including nested cache directories.
	for _, path := range policyPaths() {
		for _, prefix := range []string{"", "cache/", "src/cache/", "cache/cache/"} {
			p := prefix + strings.ReplaceAll(path, `\`, "/")
			want := false
			for _, m := range data.VendorMatchers {
				if m != nil && m.String() != enryCacheRule && m.MatchString(p) {
					want = true
					break
				}
			}
			if got := enryVendorWithoutCache.MatchString(p); got != want {
				t.Errorf("adjusted matcher(%q)=%v, individual rules=%v", p, got, want)
			}
			if got := isEnryVendor(p); got != want {
				t.Errorf("vendor check(%q)=%v, individual rules=%v", p, got, want)
			}
		}
	}
}

func TestSpecificCacheFragmentsAreBoundedDirectories(t *testing.T) {
	for _, fragment := range vendoredPathFragments {
		if len(fragment) < 3 || !strings.HasPrefix(fragment, "/") || !strings.HasSuffix(fragment, "/") {
			t.Fatalf("fragment %q must be bounded by directory separators", fragment)
		}
		for _, p := range []string{fragment[1:] + "store.py", "app" + fragment + "store.py", strings.ReplaceAll("app"+fragment+"store.py", "/", `\`)} {
			v, byEnry, rule := VendoredMatch(p)
			if !v || byEnry || rule != "" {
				t.Errorf("explicit cache %q: (%v, %v, %q)", p, v, byEnry, rule)
			}
		}
		lookalike := strings.TrimSuffix(fragment[1:], "/") + "able/store.py"
		if reason := InertReason(lookalike); reason != "" {
			t.Errorf("cache lookalike %q excluded as %q", lookalike, reason)
		}
	}
}

func TestEmptyVendorMatcherLeavesCacheSourceReviewable(t *testing.T) {
	previous := enryVendorWithoutCache
	enryVendorWithoutCache = compileEnryVendorMatcher(nil)
	t.Cleanup(func() { enryVendorWithoutCache = previous })
	if enryVendorWithoutCache != nil {
		t.Fatal("empty matcher set must not compile a match-all expression")
	}
	v, byEnry, rule := VendoredMatch("src/cache/store.py")
	if v || byEnry || rule != "" {
		t.Fatalf("empty rules excluded source: (%v, %v, %q)", v, byEnry, rule)
	}
}

// TestInertReason_ProdMeasuredTypes locks the file types LEO-748 found reaching /review
// in production with nothing a rule could find, and the neighbours that must stay
// reviewable because they execute or can hold a leaked secret.
func TestInertReason_ProdMeasuredTypes(t *testing.T) {
	for _, p := range []string{
		"docs/diagrams/flow.mmd", "docs/ai/diagrams/1-context.puml", "demo-video/captions.srt",
		"installer/EULA.rtf", ".cursor/rules/style.mdc", "scratchpad/body.part", "app.conf.backup",
		"scripts/ui/VectorBar.cs.uid", "sorbet/rbi/gems/tapioca@0.20.0.rbi",
		"assets/icon.png.import", "demo/captions.vtt", "models/ship.mtl",
		"SHA256SUMS", "dist/sha512sums",
		// backups: plain, and numbered so the extension check reads only the number
		"main.go.bak", "config.yaml.old", "app.ts.bkp",
		".claude.json.backup.1791213689107", "settings.py.bak.2", "nginx.conf.orig.1",
	} {
		if InertReason(p) == "" {
			t.Errorf("InertReason(%q) = \"\", want it dropped", p)
		}
	}
	for _, p := range []string{
		"views/index.njk", "modules/core/index.vt", "WEB-INF/views/tools.jsp", "shell.jspx",
		"exploit.xslt", ".env.example", ".gitleaksignore", "Dockerfile", "VERSION", "infra/main.tofu",
		// Godot resources and scenes can embed GDScript; shaders are GPU code
		"scenes/main.tscn", "themes/default.tres", "shaders/glow.frag", "shaders/glow.vert",
		// "copy" as in UI text, measured in prod as real source; and numbers that are not backups
		"lib/consent_copy.dart", "src/approval-copy.ts", "lib/v1.2", "migrations.0001",
	} {
		if r := InertReason(p); r != "" {
			t.Errorf("InertReason(%q) = %q, want it REVIEWABLE", p, r)
		}
	}
}

func TestDeployToolBuildOutputIsSkipped(t *testing.T) {
	// Arrange
	skip := []string{
		"infra/cdk.out/LeoPrevent-Prod-Server.template.json",
		"infra/cdk.out.dash/asset.4f2c/index.js",
		"infra/cdk.out.server/manifest.json",
		".aws-sam/build/Fn/app.py",
		".serverless/cloudformation-template-update-stack.json",
		".sst/platform/src/index.ts",
		"web/.vercel/output/functions/api.func/index.js",
		".netlify/functions-internal/handler.js",
		".output/server/index.mjs",
		".docusaurus/client-modules.js",
		".expo/types/router.d.ts",
		"node/.vite/deps/react.js",
		".wrangler/tmp/bundle/index.js",
		"live/.terragrunt-cache/abc/main.tf",
	}
	keep := []string{
		"infra/cdk/app.ts",
		"infra/lib/cdk.out.ts",
		"src/output/render.ts",
		"src/vercel/client.ts",
		"serverless/handler.py",
		"cdk.outline/notes.md",
	}

	// Act
	var wrongSkip, wrongKeep []string
	for _, p := range skip {
		if !IsVendored(p) {
			wrongSkip = append(wrongSkip, p)
		}
	}
	for _, p := range keep {
		if IsVendored(p) {
			wrongKeep = append(wrongKeep, p)
		}
	}

	// Assert
	if len(wrongSkip) > 0 || len(wrongKeep) > 0 {
		t.Fatalf("should skip but kept: %v; should keep but skipped: %v", wrongSkip, wrongKeep)
	}
}
