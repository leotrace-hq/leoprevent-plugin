// Package rulespec is the shared rule contract: the Rule struct and the corpus
// parsing helpers used by BOTH the client and
// the server (selection + judging). It lives once so the rule
// definition can never drift between the two deployables.
//
// It holds NO rule content and embeds nothing — it only knows the shape of a
// rule and how to parse the corpus YAML. The corpus bytes are supplied by the
// caller (the server reads corpus/ from disk; the client receives content over
// the /rules endpoint).
package rulespec

import (
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is a single model-judge criterion, fields verbatim from the corpus YAML.
// JSON tags are for the wire format (the /rules response); YAML tags are for
// parsing the corpus.
type Rule struct {
	ID               string `yaml:"id" json:"id"`
	Name             string `yaml:"name" json:"name"`
	Type             string `yaml:"type" json:"type"` // "pattern" | "hardening"
	Category         string `yaml:"category" json:"category,omitempty"`
	Description      string `yaml:"description" json:"description,omitempty"`
	Severity         string `yaml:"default_severity" json:"severity,omitempty"`
	LookFor          string `yaml:"look_for" json:"look_for"`
	DoesNotApplyWhen string `yaml:"does_not_apply_when" json:"does_not_apply_when,omitempty"`
	// SkipWhen is for the selector alone (LEO-1175): a surface condition, checkable on the code
	// the selector is shown, under which it leaves the rule out. The selector otherwise only
	// ever includes; does_not_apply_when is the judge's and is never shown to it. Empty: the
	// selector includes the rule on its look_for alone, as before.
	SkipWhen   string   `yaml:"selector_skip_when" json:"selector_skip_when,omitempty"`
	Suggestion string   `yaml:"suggestion" json:"suggestion,omitempty"`
	CWE        []int    `yaml:"cwe" json:"cwe,omitempty"`
	AppliesTo  []string `yaml:"applies_to" json:"applies_to,omitempty"`
	// LookForByLanguage holds look_for's language- and framework-specific signals (API
	// names, library calls, framework idioms), so a reader shows only the entries for the
	// languages a change touches (LEO-581). Read the two together through LookForFor:
	// look_for alone is the language-NEUTRAL property and misses every signal moved here.
	LookForByLanguage []LanguageLookFor `yaml:"look_for_by_language" json:"look_for_by_language,omitempty"`
	// AppliesToNonCode opts a rule with NO applies_to into changes made only of
	// non-code files (see LangNoCode), naming the classes it is relevant to: iac, ci,
	// config. Without it an unscoped rule is an application-code rule:
	// sql-injection has nothing to look at in a Terraform module or a tsconfig.json.
	// Cross-cutting rules such as hardcoded-secrets list the classes they cover. A rule
	// WITH applies_to names its languages or classes there instead, and this is ignored.
	AppliesToNonCode []string `yaml:"applies_to_non_code" json:"applies_to_non_code,omitempty"`
	// AutoFix gates whether findings for this rule may be FORCE-FIXED in-turn.
	// nil/absent ⇒ true (auto-fix allowed — the historical default for every rule).
	// Explicit `auto_fix: false` ⇒ suggest-only: findings are SURFACED to the
	// developer to fix-or-not, never silently rewritten in-turn — reserved for rules
	// whose fix carries high regression risk (e.g. reverse-proxy / web-server config
	// rewrites that can break routing). A pointer so an omitted flag is distinguishable
	// from an explicit false.
	AutoFix *bool `yaml:"auto_fix" json:"auto_fix,omitempty"`
	// TaintBased says this rule is a TAINT-FLOW rule: it fires because an untrusted
	// value reaches a security-sensitive sink. It gates the taint-source severity
	// adjustment (LEO-175) and nothing else.
	//
	// ⚠️ ROUGHLY HALF THE CORPUS IS NOT TAINT-FLOW SHAPED, AND FOR THOSE THE TAINT
	// SOURCE IS AN ANSWER TO A QUESTION NOBODY ASKED. A rule about a configuration, a
	// crypto choice or a missing check has no untrusted value to trace: the flaw is
	// `DEBUG = True`, or `MD5`, or the absent role gate. Grading such a finding by
	// "where the value came from" mis-states it, and the mis-statement is a DOWNGRADE,
	// which is the invisible direction. Live examples the flag exists to fix:
	// `hardcoded-secrets`, `debug-mode-enabled` and `cleartext-sensitive-transport` all
	// fire ONLY on a constant, so every finding of theirs would report
	// `taint_source: literal` and lose two severity steps — a checked-in credential
	// graded `low` for the crime of being a constant, which is the entire rule.
	//
	// ⚠️ nil/absent ⇒ FALSE, i.e. NO ADJUSTMENT, and that default is the safe one: a
	// rule nobody has classified keeps its corpus severity rather than being quietly
	// graded down. It is the opposite default to AutoFix above, which defaults true to
	// preserve historical behaviour — here the historical behaviour IS no adjustment.
	//
	// ⚠️ IT IS STILL A POINTER, EVEN THOUGH ABSENT AND FALSE BEHAVE IDENTICALLY. The
	// two mean different things to a READER: absent is "nobody has looked at this
	// rule", explicit false is "somebody looked and it is not taint-flow". Every rule
	// in the corpus therefore declares one, and the corpus test asserts that — so a
	// rule added later cannot silently skip the adjustment, which would present as a
	// grade that never moves rather than as anything failing.
	TaintBased *bool `yaml:"taint_based" json:"taint_based,omitempty"`
}

// LanguageLookFor is one look_for_by_language entry: signals that apply when a change
// touches one of Languages (tokens as LanguageOf produces them).
type LanguageLookFor struct {
	Languages []string `yaml:"languages" json:"languages"`
	LookFor   string   `yaml:"look_for" json:"look_for"`
}

// LookForFor returns look_for plus every look_for_by_language entry whose languages
// intersect langs (from LanguagesOfFiles), each entry on its own line prefixed with its
// languages. Three cases return EVERY entry, recall-preserving: an empty set or one
// holding LangUnknown (the same semantics as AppliesToLangs: App.mdx beside main.go must
// not lose the JavaScript entries because .mdx is unmapped, and a reader that does not
// know the change's languages passes nil), and a set that matches no entry at all (a Ruby
// change must not see less than the full look_for did before the entries were split out).
func (r Rule) LookForFor(langs map[string]bool) string {
	if len(r.LookForByLanguage) == 0 {
		return r.LookFor
	}
	anyMatch := false
	for _, e := range r.LookForByLanguage {
		anyMatch = anyMatch || e.matches(langs)
	}
	text := strings.TrimSpace(r.LookFor)
	for _, e := range r.LookForByLanguage {
		if anyMatch && !e.matches(langs) {
			continue
		}
		body := strings.TrimSpace(e.LookFor)
		if body == "" {
			continue
		}
		if text != "" {
			text += "\n"
		}
		text += strings.Join(e.Languages, ", ") + ": " + body
	}
	return text
}

func (e LanguageLookFor) matches(langs map[string]bool) bool {
	if len(langs) == 0 || langs[LangUnknown] {
		return true
	}
	for _, l := range e.Languages {
		if langs[strings.ToLower(l)] {
			return true
		}
	}
	return false
}

// ForLanguages returns a copy of the rule whose look_for is already narrowed to langs
// (LookForFor) and whose look_for_by_language is empty, so every later reader, including
// one that calls LookForFor(nil), sees exactly the signals for this change's languages.
func (r Rule) ForLanguages(langs map[string]bool) Rule {
	r.LookFor = r.LookForFor(langs)
	r.LookForByLanguage = nil
	return r
}

// TaintSeverityApplies reports whether the taint-source severity adjustment applies to
// findings of this rule. Absent (nil) is FALSE — see the field comment for why the
// unclassified default must be "do not adjust".
func (r Rule) TaintSeverityApplies() bool {
	return r.TaintBased != nil && *r.TaintBased
}

// TaintClassified reports whether the rule DECLARES a taint_based value at all. Only
// the corpus completeness test reads this: the adjustment itself cannot tell an absent
// flag from an explicit false, and must not, but a reader and a test can.
func (r Rule) TaintClassified() bool { return r.TaintBased != nil }

// AutoFixAllowed reports whether findings for this rule may be force-fixed in-turn.
// Absent (nil) defaults to true so existing rules keep their auto-fix behaviour;
// only an explicit `auto_fix: false` makes a rule suggest-only.
func (r Rule) AutoFixAllowed() bool {
	return r.AutoFix == nil || *r.AutoFix
}

// ParseRules parses the corpus patterns + hardening YAML into one rule list
// (patterns first, then hardening — the order the corpus has always used).
func ParseRules(patternsYAML, hardeningYAML []byte) ([]Rule, error) {
	var patterns, hardening []Rule
	if err := yaml.Unmarshal(patternsYAML, &patterns); err != nil {
		return nil, fmt.Errorf("rulespec: patterns: %w", err)
	}
	if err := yaml.Unmarshal(hardeningYAML, &hardening); err != nil {
		return nil, fmt.Errorf("rulespec: hardening: %w", err)
	}
	return append(patterns, hardening...), nil
}

// extLanguage maps a file extension (lowercase, leading dot) to the canonical
// language token used in a rule's applies_to list. For extensions absent here,
// LanguageOf returns LangUnknown, which preserves candidates (see AppliesToLangs).
var extLanguage = map[string]string{
	".py": "python",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript",
	// Components (LEO-244): this is the primary script language. LanguagesOfFile
	// also keeps JavaScript, TypeScript and HTML for their scripts and templates.
	".vue": "javascript", ".svelte": "javascript", ".astro": "typescript",
	".java": "java",
	".php":  "php",
	".rb":   "ruby",
	".html": "html", ".htm": "html",
	// CI pipelines (GitHub Actions, GitLab CI) and Spring Boot config live in
	// YAML; mapping it lets yaml-scoped rules ride only on yaml diffs AND drops
	// other-language-scoped rules from yaml-only diffs. NB: tagging a rule with a
	// language implicitly EXCLUDES it from yaml-only diffs once this mapping
	// exists — a rule whose sink appears in config files must list yaml too
	// (e.g. spring-boot-actuator-exposure is [java, yaml]). CloudFormation and
	// Kubernetes YAML also get an IaC token from their content (LanguagesOfFile).
	".yml": "yaml", ".yaml": "yaml",
	// Mapped so a language-scoped rule can be DROPPED for these files even though
	// no current rule lists them (e.g. an html/js-only rule won't apply to .go).
	".go": "go", ".cs": "csharp", ".rs": "rust", ".kt": "kotlin",
	".c": "c", ".cc": "cpp", ".cpp": "cpp", ".h": "c", ".hpp": "cpp",
	// The other C++ spellings (LEO-731). .inl/.ipp/.tpp/.tcc hold template and inline
	// bodies #included into a header, so they carry real code. Unmapped they were
	// LangUnknown, which keeps every rule: safe, but a .cxx beside a .py was offered the
	// whole catalogue instead of the C/C++ and Python rules. CUDA (.cu/.cuh) is left
	// unmapped until it is a supported language, so it stays LangUnknown.
	".cxx": "cpp", ".c++": "cpp", ".hh": "cpp", ".hxx": "cpp", ".h++": "cpp",
	".inl": "cpp", ".ipp": "cpp", ".tpp": "cpp", ".tcc": "cpp",
	".scala": "scala", ".swift": "swift", ".sql": "sql",
	// Container build and deploy files (LEO-397). `dockerfile` is also produced by
	// the basename match in LanguageOf, since a Dockerfile usually has no extension.
	// Without these a Dockerfile or deploy script changed alongside a .py or .go
	// file yields langs={python} and every [dockerfile, ...]-scoped rule is dropped
	// before selection.
	".dockerfile": "dockerfile",
	".sh":         "shell", ".bash": "shell",
	".lua": "lua",
	// Infrastructure as code (LEO-245). `.tf.json` is matched in LanguageOf, since
	// its final extension is the generic .json.
	".tf": "terraform", ".tofu": "terraform", ".tfvars": "terraform",
	".hcl":   "hcl",
	".bicep": "bicep", ".bicepparam": "bicep",
	// Non-code files (LEO-245): each also carries its class, see fileclass.go. JSON
	// that is CloudFormation or ARM is re-tagged from its content in LanguagesOfFile.
	".json": "json", ".jsonc": "json",
}

// LanguageOf returns the primary canonical language token for a file path, or LangUnknown
// if the file is unknown. Extension-less container build files are matched by
// basename (Dockerfile, Dockerfile.<variant>, Containerfile) before the extension
// lookup. It reads only the path: LanguagesOfFile adds the tokens that need the
// content or the directory (CloudFormation, ARM, Kubernetes, CI) and the file class.
func LanguageOf(path string) string {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))
	language, known := extLanguage[ext]
	if base == "dockerfile" || base == "containerfile" {
		return "dockerfile"
	}
	// Dockerfile.prod / Dockerfile.alpine: a variant suffix, not a file type. A
	// suffix that IS a file type (Dockerfile.md, dockerfile.yaml) is that type.
	if strings.HasPrefix(base, "dockerfile.") && !known && !proseExt[ext] {
		return "dockerfile"
	}
	if strings.HasSuffix(base, ".tf.json") || strings.HasSuffix(base, ".tofu.json") {
		return "terraform"
	}
	if known {
		return language
	}
	return LangUnknown
}

// proseExt are documentation extensions a Dockerfile.<variant> basename must not
// claim (the inert gate drops most of these before they get here, but the mapping
// should not depend on that).
var proseExt = map[string]bool{".md": true, ".markdown": true, ".txt": true, ".rst": true, ".adoc": true}

// LanguagesOf returns the languages across the given paths, judged by path alone.
// The server has file content and uses LanguagesOfFiles; this is for callers that
// only have paths, and for tests.
func LanguagesOf(paths []string) map[string]bool {
	files := make([]File, len(paths))
	for i, p := range paths {
		files[i] = File{Path: p}
	}
	return LanguagesOfFiles(files)
}

// AppliesToLangs reports whether the rule applies to the change whose languages
// are langs (from LanguagesOfFiles). Recall-preserving where it cannot be sure:
//
//   - An empty set or any unknown format (LangUnknown) keeps every rule, even
//     alongside recognized files (LEO-715): main.tf plus fly.toml must not lose the
//     rules fly.toml might need.
//   - A rule with no applies_to applies to every change that contains application
//     code. A change made only of non-code files (LangNoCode) keeps it only when
//     one of the change's classes is in the rule's applies_to_non_code.
//   - Otherwise the rule applies when one of its languages or classes is in the
//     change.
func (r Rule) AppliesToLangs(langs map[string]bool) bool {
	if len(langs) == 0 || langs[LangUnknown] {
		return true
	}
	if len(r.AppliesTo) == 0 {
		if !langs[LangNoCode] {
			return true
		}
		for _, c := range r.AppliesToNonCode {
			if langs[strings.ToLower(c)] {
				return true
			}
		}
		return false
	}
	for _, l := range r.AppliesTo {
		if langs[strings.ToLower(l)] {
			return true
		}
	}
	return false
}

// FilterByLangs keeps only rules that apply to a change with these languages.
// Order is preserved.
func FilterByLangs(rules []Rule, langs map[string]bool) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.AppliesToLangs(langs) {
			out = append(out, r)
		}
	}
	return out
}

// FilterByLanguages is FilterByLangs for a change known only by its paths.
func FilterByLanguages(rules []Rule, paths []string) []Rule {
	return FilterByLangs(rules, LanguagesOf(paths))
}
