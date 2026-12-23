// Package gate is the always-on, tier-agnostic relevance gate that runs before
// any review. It is a DENYLIST, not an allowlist: it suppresses only changes it
// can prove are inert (pure prose, or diffs whose every non-blank added line is
// a comment) and lets EVERYTHING else through to the reviewer.
//
// This is a deliberate inversion of the old keyword pre-check. A keyword
// allowlist fails toward "skip" — a vocabulary miss silently drops a real diff,
// the vuln ships, and the developer sees a clean "done" with false assurance.
// That false negative is the dangerous failure for a security tool. The inert
// gate fails toward "review": the worst case is sending a harmless diff to the
// reviewer, which costs a little latency/egress and then comes back silent
// (selection ≠ detection — the judge only speaks on a real finding). We bias
// toward over-sending on purpose.
//
// Safety property: comment detection is START-ANCHORED (a line must START with
// the language's comment marker to count as inert), so a trailing comment on a
// real code line (`x = get(url)  # fetch`) is NOT inert and reaches the reviewer.
// Some lines start like a comment and still do something, such as a PHP attribute
// (`#[IsGranted('ROLE_ADMIN')]`). Those reach the reviewer too: see codeInComment.
package gate

import (
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-enry/go-enry/v2"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/projectconfig"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// maxHandAuthoredLineLen bounds the longest line we expect in human-written source.
// Minified bundles and committed generated/library blobs (e.g. a MathJax font-data
// file, whose payload sits on a single ~5.5k-char defineImageData(...) line) pack data
// onto pathologically long lines, where hand-authored code almost never exceeds a few
// hundred. One line at/over this length marks the file generated → dropped. The high
// threshold keeps it high-precision (fail toward review): real source never trips it.
const maxHandAuthoredLineLen = 2000

// commentMarkers maps a source extension to the line-comment prefixes for that
// language. A diff is inert only if EVERY non-blank added line starts with one
// of these and does nothing (codeInComment). Extensions absent from this map (and
// from pathgate.IsInertExtension) are always reviewed — including HTML/XML, where
// block comments (<!-- -->) make line-anchored detection unsafe, so we never treat
// them as inert.
var commentMarkers = map[string][]string{
	// '#' line comments
	".py":   {"#"},
	".rb":   {"#"},
	".sh":   {"#"},
	".bash": {"#"},
	".zsh":  {"#"},
	".yaml": {"#"},
	".yml":  {"#"},
	".tf":   {"#"},
	".toml": {"#"},
	".ini":  {"#"},
	// NOTE: .env is deliberately NOT here — it holds secrets/config (keys, debug and
	// auth flags), never "just comments", and is dropped from egress entirely upstream
	// (gate.IsSecretPath); listing it as comment-inert would be wrong on both counts.
	".pl":  {"#"},
	".ex":  {"#"},
	".exs": {"#"},
	".ps1": {"#"},
	// '//' line comments
	".js":     {"//"},
	".mjs":    {"//"},
	".cjs":    {"//"},
	".ts":     {"//"},
	".jsx":    {"//"},
	".tsx":    {"//"},
	".go":     {"//"},
	".java":   {"//"},
	".kt":     {"//"},
	".scala":  {"//"},
	".groovy": {"//"},
	".c":      {"//"},
	".cc":     {"//"},
	".cpp":    {"//"},
	".h":      {"//"},
	".hpp":    {"//"},
	".cxx":    {"//"},
	".c++":    {"//"},
	".hh":     {"//"},
	".hxx":    {"//"},
	".h++":    {"//"},
	".inl":    {"//"},
	".ipp":    {"//"},
	".tpp":    {"//"},
	".tcc":    {"//"},
	".cs":     {"//"},
	".fs":     {"//"},
	".rs":     {"//"},
	".swift":  {"//"},
	".m":      {"//"},
	".mm":     {"//"},
	".dart":   {"//"},
	".vue":    {"//"},
	".svelte": {"//"},
	// '--' line comments
	".sql": {"--"},
	".lua": {"--"},
	// PHP accepts both '//' and '#'
	".php": {"//", "#"},
}

// codeInComment matches a line that starts like a comment, while something that compiles, runs or
// builds the file acts on it (LEO-1386). One list for all file types: a wrong match costs one review,
// a missing entry leaves code unreviewed.
//
// The gate does not follow strings or JSX markup. A line in there that starts with the marker and a
// space is taken for a comment, unless the list below knows it. Telling them apart takes a parser per
// language (docs/known-limitations.md).
var codeInComment = regexp.MustCompile(strings.Join([]string{
	// No space after the marker. That is how most languages and tools tell a directive from a comment:
	//	PHP         #[IsGranted('ROLE_ADMIN')], which says who may open a page
	//	PowerShell  #Requires -RunAsAdministrator, without which the script does not run
	//	Go          //go:embed *, //go:build noauth, //export Login
	//	Lua         --[[, which switches off the code up to ]]
	//	Ruby        #{params[:filter]} and #$filter, a line of a multi-line string
	//	Scala       //> using dep, and //DEPS in JBang: what the script downloads
	//	YAML        #@ if data.values.auth:, code for the ytt template tool
	// A plain //todo is reviewed along with them.
	`^(?:#|//|--)[\w\[{@$>]`,
	// The program that runs the file and its options: Perl stops trusting input with -T.
	`^#!`,
	// Go // +build linux and // +kubebuilder:rbac, which sets the rights in the cluster. And
	// -- +goose Down in SQL: what follows runs only when the migration is undone. And Oracle's --+ hints.
	`^(?://|--)\s*\+[a-z]|^--\+`,
	// The same in Liquibase (-- rollback drop table audit;), which also has a header and settings, and
	// dbmate (-- migrate:down).
	`^--\s*(?i:liquibase\s*formatted|(?:changeset|rollback|preconditions?|validCheckSum)\b|property\s+\w+:|ignore(?:Lines)?:|migrate:)`,
	// What Rails puts in a JavaScript bundle or serves: //= require admin, // =link_tree ../images,
	// and //= stub admin, which takes it out.
	`^//\s*=\s*(?:require|link|stub|depend_on)`,
	// A Databricks notebook keeps its header, the cell borders and cells in another language in comments.
	`^(?:#|--|//) (?:Databricks notebook source|COMMAND -----|MAGIC\b)`,
	// JavaScript build tools: @jsxImportSource picks the package that draws the page, @__PURE__ lets
	// them drop the call below. TypeScript: /// <reference path="..." /> adds a file to the build.
	`^//\s*[@#](?:jsx|__)|^///\s*<(?:reference|amd-)`,
	// The version of the language: Dart // @dart = 3.0, Swift // swift-tools-version: 6.0.
	`^//\s*(?:@dart\b|swift-tools-version)`,
	// The first and last line of the list of packages that uv installs for a Python script.
	`^# ///`,
	// A template or a string fills these in first, also in a comment: GitHub in a run step
	// # ${{ github.event.comment.body }}, Helm # {{ .Values.name }}, Rails # <%= ENV["KEY"] %>, dbt
	// -- {% if false %}, Terraform # %{ if false }, and ${name} in JavaScript, shell and Terraform.
	`[$%{]\{|[{<]%`,
	// The end of a block comment, after which the code counts again: */, PowerShell #>, Lua --]].
	`\*/|#>|^--.*\]=*\]`,
	// Read inside a comment too: PHP stops at ?>, C takes the next line along after a final backslash,
	// Java ends the line at \u000a, and Python decodes the file as its coding line says.
	`\?>|^//.*\\(?:$|u)|^#.*coding\s*[:=]\s*[-\w.]`,
	// A line end for many languages, not for git: what follows it is code.
	`[\r\x{85}\x{2028}\x{2029}]`,
}, "|"))

// cgoImport matches a Go file that compiles the comment above import "C" as C code.
var cgoImport = regexp.MustCompile(`(?m)^\s*import\b.*"C"|^\s*"C"\s*(?:$|[/;)])`)

// commentsAreCode reports whether the rest of the file makes code of a changed comment.
//
// The place counts too. In one block with a line of codeInComment a comment can switch that line off:
// above #!/bin/sh, or below // +build. And a comment after a line that goes on (\, or ` in PowerShell)
// ends that line. An added line is found by its text too, since its number is not always known.
func commentsAreCode(c transcript.Change, ext string, markers []string) bool {
	text, first := c.WholeText, 1
	if text == "" {
		text, first = c.FullContent, c.StartLine()
	}
	if ext == ".go" && cgoImport.MatchString(text) {
		return true
	}
	touched := map[int]bool{}
	for _, n := range append(append([]int(nil), c.AddedLines...), c.RemovedAt...) {
		touched[n-first] = true
	}
	added := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(c.AddedText, "\n"), "\n") {
		added[strings.TrimSpace(line)] = true
	}
	if c.AddedLines != nil {
		delete(added, "") // an added blank line counts as well, but only its number tells it from the others
	}
	// A block is a run of comments and blank lines. It counts when it was changed and does something.
	changed, acts := false, false
	for i, line := range strings.Split(text, "\n") {
		changed = changed || touched[i]
		t := strings.TrimSpace(line)
		shebang := strings.HasPrefix(t, "#!") && !strings.HasPrefix(t, "#![") // JavaScript and Lua have it too
		if t != "" && !shebang && !hasAnyPrefix(t, markers) {
			if changed && acts {
				return true
			}
			changed, acts = false, strings.HasSuffix(t, `\`) || ext == ".ps1" && strings.HasSuffix(t, "`")
			continue
		}
		changed = changed || added[t]
		acts = acts || codeInComment.MatchString(t)
	}
	return changed && acts
}

// looksGenerated reports whether the change's CONTENT is machine-generated/minified
// independent of name or extension: a single pathologically long line (see
// maxHandAuthoredLineLen). It scans the full file when present — that is what the
// cloud judge + selector see and what bloats the prompt (a giant committed asset like
// a MathJax font blob) — else the added text. Allocation-free, early-returns on the
// first long line.
func looksGenerated(c transcript.Change) bool {
	body := changeBody(c)
	for len(body) > 0 {
		i := strings.IndexByte(body, '\n')
		if i < 0 {
			return len(body) >= maxHandAuthoredLineLen
		}
		if i >= maxHandAuthoredLineLen {
			return true
		}
		body = body[i+1:]
	}
	return false
}

// changeBody is the text the content checks look at: the whole file when it is known, else the
// added lines, else what was removed (a wholly deleted file: its former content is all there is).
func changeBody(c transcript.Change) string {
	if c.FullContent != "" {
		return c.FullContent
	}
	if c.AddedText != "" {
		return c.AddedText
	}
	return c.RemovedText
}

// kyselyGeneratedMarkers identify kysely-codegen output: its header, or the Generated<T>
// helper type it emits at the top of every file (some setups strip the header). Measured in
// customer corpora over one month (2026-10-20 to 2026-11-19): 1.8 MB of these database types was
// sent for review turn after turn, and the judge cannot act on them.
var kyselyGeneratedMarkers = []string{
	"This file was generated by kysely-codegen",
	"export type Generated<T> = T extends ColumnType<infer S, infer I, infer U>",
}

// isKyselyCodegen reports a TypeScript file generated by kysely-codegen: table types only,
// no runtime code. Needs the full content: a diff hunk alone does not carry the marker,
// and then the file is reviewed (fail toward review).
func isKyselyCodegen(c transcript.Change) bool {
	ext := strings.ToLower(filepath.Ext(c.FilePath))
	if ext != ".ts" && ext != ".mts" && ext != ".cts" {
		return false
	}
	head := c.FullContent
	if len(head) > 4096 {
		head = head[:4096]
	}
	for _, m := range kyselyGeneratedMarkers {
		if strings.Contains(head, m) {
			return true
		}
	}
	return false
}

// svgActiveMarkers are the substrings that make an SVG executable rather than
// decorative: an embedded script, an inline event handler, a javascript: or data:
// URL, an HTML island via <foreignObject>, or an external reference pulled in by
// <use>/<image>. Lowercased comparison; `on` handlers are matched as `on…=` below.
var svgActiveMarkers = []string{
	"<script", "<foreignobject", "<handler", "<set", "<animate",
	"javascript:", "data:text/html", "<!entity", "<use", "xlink:href", "href=",
}

// svgWithoutActiveContent reports whether an SVG provably carries no executable
// content and is therefore decoration, not a security surface.
//
// This REPLACES an assumption the gate used to make: that a giant generated SVG is
// caught by the long-line heuristic because its path data sits on one line. Measured
// against customer corpora, that holds for 2 of 10 large SVGs. Design tools pretty-
// print — a 196 KB leo-globe.svg has a longest line of 107 characters, and 48-85 KB
// icon exports run 900-1800 — so the size sailed through while the premise looked
// sound in the comment.
//
// Fails toward review in every direction: any marker, any doubt, and the file is sent.
// Only the added text is available on a diff, which mirrors how the comment-inert path
// already reasons — a change that introduces no active content is not a new surface.
func svgWithoutActiveContent(c transcript.Change) bool {
	body := c.FullContent
	if body == "" {
		body = c.AddedText
	}
	if body == "" {
		return false // nothing to prove inertness with
	}
	lower := strings.ToLower(body)
	for _, m := range svgActiveMarkers {
		if strings.Contains(lower, m) {
			return false
		}
	}
	// Inline event handlers: `on<name>=`, allowing whitespace before the `=`.
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] != 'o' || lower[i+1] != 'n' {
			continue
		}
		if i > 0 && isASCIILetter(lower[i-1]) {
			continue // inside a longer word (version=, button=)
		}
		j := i + 2
		for j < len(lower) && isASCIILetter(lower[j]) {
			j++
		}
		if j == i+2 {
			continue // bare "on", no handler name
		}
		for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\n' || lower[j] == '\r') {
			j++
		}
		if j < len(lower) && lower[j] == '=' {
			return false
		}
	}
	return true
}

func isASCIILetter(b byte) bool { return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') }

// exclusionReason says why a single change is provably harmless and can skip review.
// When in doubt it returns "" (review).
func exclusionReason(c transcript.Change, trackVendorRule bool) (reason, enryVendorRule string) {
	if c.Virtual {
		return "", ""
	}
	// An agent settings file or an action under .vscode/ or .github/ (LEO-1372). Only binary content
	// counts for it, because the other checks misread it: go-enry calls both folders vendored and
	// takes a hooks file written on one line, {"version":1,"hooks":{...}}, for a source map. A line
	// that starts with # is no sure comment either: a hook script can print it. And a large JSON file
	// is not just data here: with a size limit, padding would keep a setting from being reviewed.
	listed, reviewed := pathgate.ReviewedConfig(c.FilePath)
	if reviewed {
		if enry.IsBinary([]byte(changeBody(c))) {
			return "generated_or_binary", ""
		}
		return "", ""
	}
	// Dependency installs / build output are never the dev's own change — drop
	// regardless of extension or content (covers a tracked node_modules and the
	// gitignore-blind transcript fallback).
	// Finding the individual matching pattern is only needed for tracking totals.
	// Without tracking, retain go-enry's fast vendor check and the same warning.
	var v, byEnry bool
	if trackVendorRule {
		v, byEnry, enryVendorRule = pathgate.VendoredMatch(c.FilePath)
	} else {
		v, byEnry = pathgate.VendoredReason(c.FilePath)
	}
	if v || listed {
		if byEnry {
			// A go-enry heuristic drop (not the explicit hand-list). Usually correct
			// (real vendored tree), but it can misfire on a first-party source file in
			// an env-named dir or with a library-name basename — which would then
			// go UNREVIEWED. Leave a breadcrumb in the client log so such a false
			// negative is discoverable (behavior is unchanged: the file is still dropped).
			slog.Warn("gate: file dropped as vendored by go-enry heuristic (not the explicit hand-list) — if this is first-party source it goes UNREVIEWED", "path", c.FilePath)
		}
		return "vendored", enryVendorRule
	}

	base := pathgate.BaseLower(c.FilePath)
	// Editor backup copies (emacs/gedit `file~`, and `.#file` / `#file#` locks) — the
	// live file is reviewed instead, so these are redundant. Checked on the raw base
	// (a trailing `~` survives lowercasing).
	if pathgate.IsEditorBackup(c.FilePath) {
		return "editor_backup", ""
	}
	if pathgate.IsDatabaseData(c.FilePath) || pathgate.IsDatabaseDumpForReview(c.FilePath) || pathgate.IsToolArtifact(c.FilePath) ||
		pathgate.IsAgentToolPage(c.FilePath) || pathgate.IsDocsData(c.FilePath) || pathgate.IsLargeData(c.FilePath, len(c.FullContent)) {
		return "tool_data", ""
	}
	// Database migrations: a versioned file inside a migrations tree. Measured on
	// production (LEO-528): 32 findings in 1,086 migrations, none a real vulnerability,
	// for 2.6% of all bytes. Other SQL (dbt models, plpgsql functions) stays reviewable.
	if pathgate.IsMigration(c.FilePath) && !pathgate.IsReviewableMigration(c.FilePath, c.PrismaDirs) {
		if pathgate.IsPrismaMigration(c.FilePath) {
			return "prisma_scope_missing", ""
		}
		return "migration", ""
	}
	// Machine-generated dependency locks not caught by the .lock extension below.
	if pathgate.IsLockfile(c.FilePath) {
		return "lockfile", ""
	}

	// Test files (unit / integration / e2e) — the dev's own code, but NOT a shipped
	// security surface, and dense with hardcoded test creds + localhost URLs that read
	// as false-positive bait. Path-based, via go-enry's Linguist test matchers (same
	// source as IsVendor/IsGenerated below): *_test.go, *.test.tsx, *.e2e.test.ts,
	// test_*.py, *_spec.rb, *Test.java, … all match, plus pathgate.testSupport's trees:
	// e2e/, cypress/, __tests__/ and, since LEO-528, a relative tests/ or test/ directory.
	// NB this is coarse (all tests, no e2e-vs-unit split) and misses a few conventions
	// enry doesn't track (e.g. Cypress .cy.js) — those still get reviewed, which is the
	// safe direction.
	if pathgate.IsTestPath(c.FilePath) {
		return "test", ""
	}

	ext := strings.ToLower(filepath.Ext(c.FilePath))

	// A checksum list is matched by name (it has no extension) but is the same class of
	// file, so it reports under the same reason rather than widening wire.FileDecision.
	if pathgate.IsInertExtension(c.FilePath) || pathgate.IsChecksumList(c.FilePath) {
		return "inert_extension", ""
	}

	// Codegen / minified output (suffix), then a content signal for generated/minified
	// blobs whose name looks hand-authored (e.g. a committed library .js with a single
	// multi-kilobyte data line). Both run BEFORE the comment-marker logic so a minified
	// .js is dropped on content, not mis-scanned line-by-line.
	if pathgate.IsGeneratedName(base) || pathgate.IsAPISpec(c.FilePath) || looksGenerated(c) || isKyselyCodegen(c) {
		return "generated", ""
	}

	// An SVG with no active content. SVG stays reviewable because it can carry a
	// script; when it demonstrably carries none, there is nothing for the judge to
	// find and the file is a large asset like any other .png.
	if ext == ".svg" && svgWithoutActiveContent(c) {
		return "passive_svg", ""
	}

	// Content-based backstop via go-enry (GitHub Linguist's Go port): generated-code
	// and binary detection, so the hand suffix lists don't grow per codegen tool or
	// binary format. (Path-based third-party detection is handled by vendored() above
	// via enry.IsVendor.) Deliberately EXCLUDED here:
	//   - enry.IsImage: would skip .svg, kept reviewable for SVG-XSS.
	//   - enry.IsConfiguration: config is security-relevant (CORS/TLS/debug flags).
	content := []byte(changeBody(c))
	if enry.IsGenerated(c.FilePath, content) || enry.IsBinary(content) {
		return "generated_or_binary", ""
	}

	markers, known := commentMarkers[ext]
	if !known {
		// Unknown extension (or no extension, or HTML/XML) → never assume inert.
		return "", ""
	}

	// Inert iff there is at least one non-blank added line AND every one of them
	// starts with a comment marker. The "at least one" guard matters: an EMPTY
	// AddedText must NOT be deemed inert by vacuous truth — that would be a silent
	// skip of a file we couldn't read added lines for (e.g. a diff that resolved to
	// nothing because of a path/cwd mismatch upstream), which is exactly the
	// false-negative this denylist exists to avoid. No added lines → fail toward
	// review.
	//
	// The comment-only verdict holds only if nothing REAL was removed either: swapping a
	// guard for `// TODO: re-add auth` adds nothing but a comment, and is precisely the
	// removed protection the judge is shown the removed lines to catch.
	if c.RemovedHidden {
		return "", ""
	}
	for _, line := range strings.Split(c.RemovedText, "\n") {
		if t := strings.TrimSpace(line); t != "" && !isComment(t, markers) {
			return "", ""
		}
	}
	sawLine := false
	for _, line := range strings.Split(c.AddedText, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		sawLine = true
		if !isComment(t, markers) {
			return "", ""
		}
	}
	if sawLine && !commentsAreCode(c, ext, markers) {
		return "comments_only", ""
	}
	return "", ""
}

// isComment reports whether a trimmed line is a comment that nothing acts on.
func isComment(line string, markers []string) bool {
	return hasAnyPrefix(line, markers) && !codeInComment.MatchString(line)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// Run returns the subset of changed files that warrant review — i.e. everything
// not provably inert. The gate is a denylist: it fails toward review.
//
// It reads the project's opt-in for Prisma migrations itself (.leoprevent.json), so no
// caller can forget it (LEO-1382). A report passed as decisions gets the reason for
// every file.
func Run(changes []transcript.Change, decisions ...*wire.FileDecisions) []transcript.Change {
	var d *wire.FileDecisions // the report's methods accept nil
	if len(decisions) > 0 {
		d = decisions[0]
	}
	optIns := projectconfig.MigrationScopes(changes)
	var reviewable []transcript.Change
	for _, c := range changes {
		// Its own repository's folders only: the label of another checkout can spell the same path.
		c.PrismaDirs = optIns[c.RepoRoot]
		reason, rule := exclusionReason(c, d != nil)
		if reason == "" {
			reviewable = append(reviewable, c)
			reason = "sent"
		}
		if reason == "vendored" {
			d.AddVendored("relevance", c.FilePath, rule)
		} else {
			d.Add("relevance", c.FilePath, reason)
		}
	}
	return reviewable
}

// IsSecretPath is pathgate's, re-exported so every call site and test in this package is
// unchanged. It moved because the SERVER needs the same answer: the webhook lane reads a
// customer's changed files from the GitHub API with no checkout, and "never read a secret
// file" cannot be a property of the client alone. Two copies of this list is how a new
// secret shape comes to be refused on one path and egressed on the other.
var IsSecretPath = pathgate.IsSecretPath
