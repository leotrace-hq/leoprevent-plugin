// Command leoprevent is the Stop-hook binary for AI coding agents.
//
// One static binary serves every supported agent; the active one MUST be named
// explicitly with --agent (set in each agent's hooks file). There is no implicit
// default — a hook registration that doesn't say which agent it serves is a
// misconfiguration. It reads the hook event from stdin and routes on
// hook_event_name: UserPromptSubmit → snapshot the git baseline (silent); Stop →
// review and (maybe) write a re-wake decision to stdout; SessionEnd → send the agent
// inventory snapshot of a session that sent none (silent, never a review).
//
//	leoprevent --agent=claude
//	leoprevent --agent=codex
//
// Explicit CLI actions sit in front of the hook path: `set-license` (store the customer
// key), `login` (get one through the browser), `exec` (drive a headless agent through the
// review loop), `mcp` (serve the read tools over the Model Context Protocol on stdio —
// LEO-88, built but withheld from every release) and `stats` (print those same figures as
// JSON for a slash command to summarise — LEO-248).
//
// The client ships NO rules: leoprevent.json at the plugin root (one dir above the
// binary) sets the server URL and tier (cloud → /review), env-
// overridable via $LEOPREVENT_SERVER_URL/$LEOPREVENT_TIER. Reviewing therefore
// requires a reachable server.
//
// Contract: FAIL OPEN. Any error (missing/unknown --agent, missing/invalid
// config, server unreachable) → log to stderr, exit 0, never block the stop. The
// only thing it may write to stdout on a fail-open path is a NON-BLOCKING skip
// notice ({"systemMessage":…}, no decision) so the developer learns a Stop went
// unreviewed; that still yields. It never emits a blocking re-wake on an error.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/buildinfo"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/antigravity"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/claude"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/codex"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/copilot"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/cursor"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/devin"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/gemini"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/hermes"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/opencode"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/delivery"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/engine"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/enroll"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/notify"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/review"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/update"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/logx"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "login" {
		os.Exit(runLogin(os.Args[2:]))
	}
	// Fail open against ANY panic: the contract is "a hook error must never trap
	// the developer". This is the backstop so the guarantee doesn't
	// rest on "no code path panics" — recover, note it, exit 0 with no stdout.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "leoprevent: panic recovered, failing open: %v\n", r)
			os.Exit(0)
		}
	}()

	// NB there is deliberately NO `install`/`uninstall` subcommand: the ONLY install
	// path is the marketplace (`/plugin marketplace add` / `codex plugin marketplace
	// add`), whose hook manifests + bin/ launcher register everything. The binary-side
	// installer was removed so a second, drifting install path can't exist.

	// `set-license` stores the customer key in the per-user config file (survives
	// plugin auto-updates; read by config.Load). Explicit CLI action with human-facing
	// stdout — dispatch before run().
	if len(os.Args) > 1 && os.Args[1] == "set-license" {
		os.Exit(runSetLicense(os.Args[2:]))
	}

	// `exec` is an explicit CLI action too: drive a HEADLESS agent (codex exec /
	// claude -p) through the plugin's review loop, for testing / CI / the eval
	// harness (headless agents fire no Stop hooks). Human-facing output, not the
	// re-wake JSON — so dispatch before run().
	if len(os.Args) > 1 && os.Args[1] == "exec" {
		os.Exit(runExec(os.Args[2:]))
	}

	// `mcp` serves the READ tools over the Model Context Protocol on stdio (LEO-88). It is
	// the one LONG-LIVED path in this binary — the agent starts it from the plugin's
	// .mcp.json and keeps it for the session — and stdout is the JSON-RPC transport, not the
	// re-wake channel, so it must never reach run() below.
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		os.Exit(runMCP(os.Args[2:]))
	}

	// `stats` prints the developer's own figures as the dashboard's JSON (LEO-248) — the
	// SHIPPED route to the read API that `mcp` above serves but no release declares. A slash
	// command runs it through Bash, so it needs none of the MCP consent dialog that keeps
	// those tools withdrawn. Human/agent-facing stdout, not the re-wake channel, so like
	// every other explicit action it must never reach run().
	if len(os.Args) > 1 && os.Args[1] == "stats" {
		os.Exit(runStats(os.Args[2:]))
	}

	// `sca` shows the session's dependency scan on demand (LEO-819), the one the first Stop now
	// runs without showing. Agent-facing stdout, not the re-wake channel.
	if len(os.Args) > 1 && os.Args[1] == "findings" {
		os.Exit(runFindings(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "sca" {
		os.Exit(runSca(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "sweep" {
		os.Exit(runSweep(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "aikido-sweep" {
		os.Exit(runAikidoSweep(os.Args[2:]))
	}

	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is the hook path, factored out of main so the routing glue is unit-testable
// (main only adds the panic backstop + the install dispatch). ALWAYS returns 0 —
// every error path fails open (logs to stderr, returns 0; the only stdout it may
// emit is a NON-BLOCKING skip notice, never a blocking re-wake). It reads the hook
// event from stdin and routes on hook_event_name:
// UserPromptSubmit → snapshot the git baseline (silent); Stop → review.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	started := time.Now()                   // the agent's hook timeout counts from here
	closeLog := logx.Setup("client", false) // file only; stdout is the re-wake channel
	defer closeLog()

	failOpen := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "leoprevent: "+format+" (failing open)\n", a...)
		return 0
	}

	// ContinueOnError (not the global flag.CommandLine, which is ExitOnError): an
	// unexpected flag must fail OPEN, never exit non-zero past main's recover.
	fs := flag.NewFlagSet("leoprevent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agentName := fs.String("agent", "", "target agent (required): claude | codex | copilot | cursor | devin | gemini | hermes | opencode | antigravity")
	if err := fs.Parse(args); err != nil {
		slog.Error("flag parse failed; failing open", "err", err.Error())
		return failOpen("%v", err)
	}

	a := newAgent(*agentName)
	if a == nil {
		slog.Error("invalid --agent; failing open", "agent", *agentName)
		return failOpen("--agent must be one of claude|codex|copilot|cursor|devin|gemini|hermes|opencode|antigravity, got %q", *agentName)
	}

	// Read + parse the hook stdin once, then route by event. The same binary is
	// registered for two events: UserPromptSubmit (snapshot the git baseline) and
	// Stop (review). Capture needs no config/server, so route it before that.
	data, err := io.ReadAll(stdin)
	if err != nil {
		slog.Error("read stdin failed; failing open", "err", err.Error())
		return failOpen("read stdin: %v", err)
	}
	ev, err := a.ParseEvent(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if err != nil {
		slog.Error("parse stdin failed; failing open", "err", err.Error())
		return failOpen("parse stdin: %v", err)
	}
	// ⚠️ ROUTED BEFORE THE STOP BRANCH, AND THE ORDER IS THE WHOLE SAFETY PROPERTY.
	// Everything that is not UserPromptSubmit falls through to the review path, so an
	// unhandled PreToolUse would run a selector, a judge and a possible BLOCK on EVERY
	// tool call the agent makes, mid-turn. The manifests register the event, so this
	// branch must exist for as long as they do.
	//
	// It decides nothing and prints nothing: this is repo DISCOVERY, not the PreToolUse
	// hard gate the non-negotiables forbid. Exit 0, no decision, no stdout.
	if ev.IsAgentResponse() {
		return 0
	}
	if ev.IsPreToolUse() {
		// Recording is best-effort by design; a failure costs one repo's baseline and
		// the Stop path still reviews everything it did capture.
		// Every candidate, not the first: a Bash command names its target inside a
		// string, so the paths are a best-effort scavenge in which most entries name
		// nothing (see agent.BashPathCandidates). Recording is idempotent per repo
		// root and returns early for a path outside any repository, so the loop costs
		// one RepoRoot walk per candidate and records at most one section each.
		vcs.RecordTouchedPaths(append(append([]string(nil), ev.EditPaths...), ev.TouchedPaths...), ev.Cwd, ev.SessionID)
		for _, p := range ev.EditPaths {
			if err := vcs.RecordEditedRepo(p, ev.Cwd, ev.SessionID); err != nil {
				// INFO, not Debug: the client logs at INFO, so a Debug line here made
				// a failed capture indistinguishable from a hook that never ran — the
				// ambiguity that made this event's first live failure unreadable.
				slog.Info("pre-tool-use repo capture failed (continuing)", "err", err.Error(), "path", p)
			}
		}
		return 0
	}
	// ⚠️ ALSO ROUTED BEFORE THE STOP BRANCH, FOR THE SAME REASON AS PreToolUse. The Claude
	// manifest registers SessionEnd, and an unrouted one would fall through to the review and
	// judge the session's last turn a second time. This sends the agent inventory snapshot of a
	// session that ended before it sent one (engine.SessionEnd, LEO-822) and nothing else: no
	// review, no notice, no stdout, and always exit 0. A client with no key or a config it
	// cannot load does nothing here; the Stop path is what reports those.
	if ev.IsSessionEnd() {
		cfg, err := config.Load()
		if err != nil || cfg.LicenseKey == "" {
			return 0
		}
		reviewer, err := delivery.New(cfg)
		if err != nil {
			return 0
		}
		engine.SessionEnd(a, reviewer, ev)
		return 0
	}
	if ev.IsUserPromptSubmit() {
		// ⚠️ NOT EVERY UserPromptSubmit OPENS A TURN. Claude Code fires one when a
		// background task's <task-notification> is delivered while the agent is still
		// working, and re-capturing there moves the baseline past the edits the turn has
		// already made, so the Stop diff comes back empty and the turn goes unreviewed
		// (measured 2026-10-02: 5 of 16 Claude benchmark cells). Recovery is skipped
		// with it: it exists to run before the NEXT prompt, which this is not.
		if reason := keepBaselineReason(ev); reason != "" {
			slog.Info("git baseline kept: not a new turn", "session", ev.SessionID, "prompt_id", ev.PromptID, "reason", reason)
		} else if vcs.BackgroundWorkPending(ev.Cwd, ev.SessionID) {
			captureRecovery(a, ev)()
			vcs.RecordBaselinePrompt(ev.Cwd, ev.SessionID, ev.PromptID)
			slog.Info("git baseline kept: background work still running", "session", ev.SessionID, "prompt_id", ev.PromptID)
		} else {
			saveRecovery := captureRecovery(a, ev)
			if err := vcs.CaptureBaseline(ev.Cwd, ev.SessionID); err != nil {
				// No prompt id on a failed capture, so the next prompt retries it.
				vcs.RecordBaselinePrompt(ev.Cwd, ev.SessionID, "")
				// INFO, matching "git baseline captured", and NEVER that line: a failed
				// snapshot used to log it anyway, so a turn that went unreviewed read
				// as a healthy one. The Stop reports SkipCaptureFailed for it.
				slog.Info("git baseline NOT captured", "session", ev.SessionID, "prompt_id", ev.PromptID, "reason", err.Error())
			} else {
				vcs.RecordBaselinePrompt(ev.Cwd, ev.SessionID, ev.PromptID)
				// INFO, not Debug: a baseline that moved mid-turn was invisible in an
				// INFO client.log, which is what made the empty Stop diffs unreadable.
				slog.Info("git baseline captured", "session", ev.SessionID, "prompt_id", ev.PromptID)
			}
			saveRecovery()
		}
		// UserPromptSubmit is the single-writer, no-decision channel (the Stop path is
		// reserved for the re-wake/notice), so it's where we surface the once-per-day
		// update nag: a prior Stop learned from the server that a newer client is out
		// (see internal/update). Best-effort — a delivery failure just means no nag.
		//
		// Delivered on BOTH channels (DeliverPromptNotice): the systemMessage half is
		// verbatim but terminal-only — it is not forwarded over stream-json, so the
		// desktop app and web UI never see it — while the injected-context half gets
		// the agent to restate the nag in its reply, which every surface renders.
		if latest, ok := update.PendingNag(*agentName, buildinfo.Version); ok {
			slog.Info("newer leoprevent available", "current", buildinfo.Version, "latest", latest)
			environment := a.Environment(ev).Name
			msg := update.Message(*agentName, environment, buildinfo.Version, latest)
			ctx := update.ContextMessage(*agentName, environment, buildinfo.Version, latest)
			if out, derr := a.DeliverPromptNotice(msg, ctx); derr == nil {
				fmt.Fprint(stdout, string(out))
			}
			return 0 // one notice per prompt: don't stack the license nag on top
		}
		// No license key ⇒ every /review 401s ⇒ the client fails open and NOTHING is
		// ever reviewed — silently. That is the same false-assurance the Stop-path skip
		// notice exists to prevent, but it never fires on the desktop app (systemMessage
		// is not forwarded over stream-json), and an unlicensed install has no Stop
		// notice to render anyway. Surface it here, on the same two-channel prompt path
		// as the update nag. The throttle differs by whether this machine can enrol
		// itself — see the comment on the branch below.
		//
		// Deliberately NOT fatal and NOT a block: a missing license must never trap the
		// developer (the fail-open non-negotiable). Config-load failure is also ignored
		// here — the Stop path already classifies that as SkipMisconfigured.
		if cfg, cerr := config.Load(); cerr == nil && cfg.LicenseKey == "" {
			emitLicenseNag := func() {
				msg := update.LicenseMessage(*agentName)
				ctx := update.LicenseContextMessage(*agentName)
				if out, derr := a.DeliverPromptNotice(msg, ctx); derr == nil {
					fmt.Fprint(stdout, string(out))
				}
			}
			// A machine eligible for enrolment (enroll.Ensure's own gate: a token AND
			// cloud tier, mirrored here exactly rather than re-derived) gets ONE FREE
			// PROMPT before any nag, then at most ONE PER SESSION rather than the
			// once-per-day throttle below.
			//
			// enroll.Ensure runs on THIS SAME turn's Stop hook, seconds later, so on
			// the session's first prompt "no key yet" is not a fact about anything
			// being broken, it just hasn't been tried yet. Nagging there is exactly
			// what produced the confusion this guards against: a developer reading
			// "no license key set, set it by hand" moments before the plugin sets it
			// for them (see the 2026-08-26 session that surfaced this).
			//
			// From the SECOND prompt on, enrolment has already had its one shot: its
			// own attempt-throttle is the same once-per-session shape. So a key that
			// is STILL empty means this session's enrolment is genuinely stuck, worth
			// saying once. Scoped to the SESSION rather than the day: the fact being
			// reported is "this session's attempt failed", which does not change with
			// the wall clock, so re-nagging mid-session once a day boundary passes
			// would repeat the same information for no new reason. A token-less
			// install has no such attempt to wait on or tie the nag to, so it keeps
			// the existing once-per-day-per-install cadence unchanged below.
			if cfg.EnrollToken != "" {
				if !notify.FirstThisSession(ev.SessionID, "license_nag_seen_prompt") {
					// Not the first prompt: enrolment already had its shot this session.
					if notify.FirstThisSession(ev.SessionID, "license_nag_shown") {
						slog.Info("no license key configured after this session's enrolment attempt")
						emitLicenseNag()
					}
				}
				// else: first prompt this session, enrolment hasn't run yet, say nothing.
			} else if update.PendingLicenseNag(*agentName) {
				slog.Info("no license key configured — turns are NOT being reviewed")
				emitLicenseNag()
			}
		}
		return 0 // capture is silent apart from the (rare) nags: never a re-wake
	}

	// A misconfigured client (unreadable/invalid leoprevent.json, reviewer init
	// failure) silently disables review for EVERY turn — the developer sees a normal
	// "done" and never learns the gate didn't run. Surface a NON-BLOCKING notice on
	// these Stop-path fail-opens (we're past the UserPromptSubmit return, so this is
	// a Stop), so the miss is detectable. Still fail-open, throttled once per session
	// per reason; a notice failure is itself ignored.
	notifyMisconfigured := func() {
		if !notify.FirstThisSession(ev.SessionID, review.SkipMisconfigured.String()) {
			return
		}
		if out, derr := a.DeliverNotice(review.SkipNotice(review.SkipMisconfigured)); derr == nil {
			fmt.Fprint(stdout, string(out))
		}
	}

	backgroundPending := noteBackgroundWork(ev)

	cfg, err := config.Load()
	if err != nil {
		slog.Error("config load failed; failing open", "err", err.Error())
		notifyMisconfigured()
		return failOpen("%v", err)
	}
	// ENROLMENT, before the reviewer is built so the very first turn is reviewed rather than the
	// second. A no-op unless an admin pushed an enrolment token and this machine has no key yet;
	// fail-open and at most one attempt per session (see internal/enroll).
	enroll.Ensure(cfg, ev.Cwd, ev.SessionID)

	reviewer, err := delivery.NewForHook(cfg, started.Add(hookReviewDeadline(*agentName)))
	if err != nil {
		slog.Error("reviewer init failed; failing open", "err", err.Error())
		notifyMisconfigured()
		return failOpen("%v", err)
	}
	ev.MCPTools = cfg.MCPToolRules()
	// The event and session say which hook fired and for whom: an event this binary does
	// not route falls through to review (see agent.EventPreToolUse), and several sessions
	// share one client.log.
	slog.Info("hook invoked", "agent", *agentName, "event", ev.Name, "session", ev.SessionID, "tier", cfg.Tier, "server_url", cfg.ServerURL)
	var out bytes.Buffer
	code := engine.Run(a, reviewer, ev, io.MultiWriter(stdout, &out), stderr)
	if backgroundPending {
		rebaselineAfterStop(ev, out.Bytes())
	}
	return code
}

// hookReviewDeadline is how long after the hook started its last review request must be done.
func hookReviewDeadline(agentName string) time.Duration {
	if agentName == "hermes" {
		return limits.HermesHookReviewDeadline
	}
	return limits.HookReviewDeadline
}

func noteBackgroundWork(
	ev agent.Event,
) bool {
	var ids, kinds []string
	for _, t := range ev.BackgroundTasks {
		ids, kinds = append(ids, t.ID), append(kinds, t.Type+":"+t.Status)
	}
	pending := vcs.BackgroundWorkPending(ev.Cwd, ev.SessionID)
	if len(kinds) > 0 {
		slog.Info("background tasks at stop", "session", ev.SessionID, "tasks", kinds, "agent_work", ev.BackgroundWork, "pending", pending)
	}
	if !ev.BackgroundWork && (!pending || onlyKnownTasks(ids, vcs.KnownBackgroundTasks(ev.Cwd, ev.SessionID))) {
		if pending {
			vcs.ClearBackgroundWork(ev.Cwd, ev.SessionID)
			slog.Info("background work finished", "session", ev.SessionID)
		}
		vcs.RecordKnownBackgroundTasks(ev.Cwd, ev.SessionID, ids)
		return false
	}
	vcs.MarkBackgroundWork(ev.Cwd, ev.SessionID)
	if err := vcs.StageBaseline(ev.Cwd, ev.SessionID); err != nil {
		slog.Info("background work still running, next baseline NOT staged", "session", ev.SessionID, "reason", err.Error())
	}
	return true
}

func rebaselineAfterStop(
	ev agent.Event,
	out []byte,
) {
	if blocksStop(out) {
		vcs.DiscardStagedBaseline(ev.Cwd, ev.SessionID)
		slog.Info("background work still running, stop blocked: baseline unchanged", "session", ev.SessionID)
		return
	}
	if err := vcs.PromoteStagedBaseline(ev.Cwd, ev.SessionID); err != nil {
		slog.Info("background work still running, baseline NOT captured at stop", "session", ev.SessionID, "reason", err.Error())
		return
	}
	slog.Info("background work still running, baseline captured at stop", "session", ev.SessionID)
}

func onlyKnownTasks(
	ids []string,
	known map[string]bool,
) bool {
	for _, id := range ids {
		if !known[id] {
			return false
		}
	}
	return true
}

func blocksStop(
	out []byte,
) bool {
	if len(bytes.TrimSpace(out)) == 0 {
		return false
	}
	var hook struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(out, &hook); err != nil {
		return true
	}
	return hook.Decision == "block"
}

// keepBaselineReason reports why a UserPromptSubmit must leave the turn-start baseline
// where it is, or "" for a new turn, which re-baselines as before.
//
// The prompt id decides when the agent sends one: a mid-turn delivery carries the id
// of the prompt that opened the turn, and a genuine new prompt a fresh one. That also
// re-baselines a notification that arrives once the turn is over and opens a new turn,
// whose predecessor's Stop has already reviewed everything before it. Without an id
// the task-notification prefix is the only signal, and keeping the baseline is the
// safe direction: at worst the next Stop re-reviews edits, never misses them.
func keepBaselineReason(
	ev agent.Event,
) string {
	if ev.ReviewContinuation {
		return "LeoPrevent review continuation"
	}
	if ev.PromptID != "" {
		if ev.PromptID == vcs.BaselinePromptID(ev.Cwd, ev.SessionID) {
			return "same prompt_id as the baseline (mid-turn delivery)"
		}
		return ""
	}
	if ev.TaskNotification {
		return "task notification without a prompt_id"
	}
	return ""
}

// newAgent maps an --agent value to its adapter, or nil if missing/unknown.
func newAgent(name string) agent.Agent {
	switch name {
	case "claude":
		return claude.New()
	case "codex":
		return codex.New()
	case "copilot":
		return copilot.New()
	case "cursor":
		return cursor.New()
	case "devin":
		return devin.New()
	case "gemini":
		return gemini.New()
	case "hermes":
		return hermes.New()
	case "opencode":
		return opencode.New()
	case "antigravity":
		return antigravity.New()
	default:
		return nil
	}
}

// captureRecovery is engine.CaptureRecovery with a reviewer, which asks what the organisation excludes.
func captureRecovery(a agent.Agent, ev agent.Event) (save func()) {
	if cfg, err := config.Load(); err == nil {
		if r, err := delivery.New(cfg); err == nil {
			return engine.CaptureRecovery(a, r, ev)
		}
	}
	return func() {}
}
