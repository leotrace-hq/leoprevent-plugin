package review

import (
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/wire"
	"github.com/leotrace-hq/leoprevent-plugin/wire/fixvalidation"
)

// Validation is scoped to fix-now findings. Appending it to every review would
// accidentally ask agents to remediate suggest-only or virtual code.
func TestFunctionalValidationIsScopedToIntroducedFixes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		findings []wire.Finding
		want     bool
	}{
		{"introduced", []wire.Finding{introduced}, true},
		{"mixed", []wire.Finding{introduced, preexisting, suggestOnlyPre}, true},
		{"preexisting", []wire.Finding{preexisting}, false},
		{"suggest-only", []wire.Finding{suggestOnlyPre}, false},
		{"virtual", []wire.Finding{{Virtual: true, Location: "mcp:code"}}, false},
		{"clean", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildFindingsPrompt(tc.findings, "SERVER DIRECTIVE")
			if strings.Contains(got, "temporarily revert your fix") != tc.want {
				t.Fatalf("functional validation scope is wrong: %s", got)
			}
			if tc.want {
				// One list with the server's texts (LEO-830): this is the old-server fallback.
				for _, requirement := range append(append([]string{}, fixvalidation.Shared...), fixvalidation.FixNow...) {
					if !strings.Contains(got, requirement) {
						t.Errorf("missing validation boundary %q", requirement)
					}
				}
				// Introduced flaws are force-fixed: the pre-existing escape hatch (undo the
				// remediation, leave the flaw, report it unresolved) must never reach them.
				for _, banned := range fixvalidation.FixNowBanned {
					if strings.Contains(got, banned) {
						t.Errorf("introduced-finding prompt must not say %q", banned)
					}
				}
				// The developer reads this text too: the findings come first, the procedure after.
				if strings.Index(got, "After fixing, run") < strings.Index(got, introduced.Location) {
					t.Error("validation must follow the introduced findings")
				}
				// Tests run once, after the fix; a before-run only on a failure (LEO-693).
				for _, banned := range []string{"Before editing", "establish a baseline"} {
					if strings.Contains(got, banned) {
						t.Errorf("prompt must not ask for an up-front test run: found %q", banned)
					}
				}
			}
		})
	}
}

// The fix-now wording is the server's when it sends one (LEO-830), so a reword is a server
// deploy. An old server sends none and a rejected value is dropped; both keep the compiled
// copy, so the re-wake always carries a fix-now instruction and the compiled header.
func TestFixNowWordingComesFromTheServer(t *testing.T) {
	SetMessaging(nil)
	t.Cleanup(func() { SetMessaging(nil) })
	findings := []wire.Finding{introduced}

	// New server: its text replaces both paragraphs, around the findings, header unchanged.
	SetMessaging(&wire.Messaging{FixNowLead: "SERVER LEAD.", FixNowValidation: "SERVER VALIDATION."})
	got := BuildFindingsPrompt(findings, "")
	if !strings.Contains(got, "LeoPrevent: security review: fix before finishing this turn") {
		t.Fatalf("the compiled header must stay: %s", got)
	}
	lead, loc, val := strings.Index(got, "SERVER LEAD."), strings.Index(got, introduced.Location), strings.Index(got, "SERVER VALIDATION.")
	if lead < 0 || val < 0 || !(lead < loc && loc < val) {
		t.Fatalf("server lead must precede the findings and validation follow them: %s", got)
	}
	if strings.Contains(got, defaultFixNowLead) || strings.Contains(got, defaultFixNowValidation) {
		t.Fatalf("the server's text must replace the compiled copy, not join it: %s", got)
	}

	// Old server (no messaging, or messaging without these fields): the compiled copy.
	for name, m := range map[string]*wire.Messaging{"none": nil, "pre-830": {Mark: "🛡️"}} {
		SetMessaging(m)
		got = BuildFindingsPrompt(findings, "")
		if !strings.Contains(got, defaultFixNowLead) || !strings.Contains(got, defaultFixNowValidation) {
			t.Errorf("%s: an old server must get the compiled fix-now wording: %s", name, got)
		}
	}

	// A value the sanitiser rejects (over the limit) costs that field only.
	SetMessaging(&wire.Messaging{FixNowLead: "SERVER LEAD.", FixNowValidation: strings.Repeat("x", wire.MaxFixNowValidationRunes+1)})
	got = BuildFindingsPrompt(findings, "")
	if !strings.Contains(got, "SERVER LEAD.") || !strings.Contains(got, defaultFixNowValidation) {
		t.Errorf("a rejected validation must fall back alone: %s", got)
	}
}
