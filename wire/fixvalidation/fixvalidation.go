// Package fixvalidation is the one list of test-procedure requirements (LEO-693) that every
// remediation instruction must keep: the server's fix-now and pre-existing texts and the
// plugin's compiled fix-now fallback (LEO-830). It is imported only by tests on both sides
// of the module boundary, so it never reaches the shipped binary.
package fixvalidation

// Shared are phrases every remediation instruction must contain, whoever wrote the flaw.
var Shared = []string{
	"After fixing, run the existing tests covering the affected code",
	"temporarily revert your fix and rerun it",
	"only a test that passed before is a regression",
	"first try a narrower fix",
	"same untrusted input and exploit",
	"Do not modify tests",
	"exclude affected cases",
	"supply new configuration to make the fix pass",
	"Do not leave a known functional regression as a completed remediation",
	"do not claim functional validation",
}

// FixNow are the extra phrases for flaws the agent introduced this turn, which are
// force-fixed: it may never leave one in place.
var FixNow = []string{
	"Do not modify tests that existed before this turn",
	"a test you wrote this turn that asserts the vulnerable behaviour is part of the flaw",
	"do not finish with them in place",
	"take out or rework the change that introduced the flaw",
}

// FixNowBanned must never reach a fix-now instruction: the pre-existing escape hatch and the
// pre-LEO-693 imperative.
var FixNowBanned = []string{
	"undo only your remediation edits",
	"report the finding as unresolved",
	"Apply each directly",
}
