package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/buildinfo"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/apiclient"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/imports"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/policycheck"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/sweep"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/logx"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// sweepTool is one scanner the backlog sweep runs against (LEO-685 Aikido, Snyk since), named
// as `leoprevent sweep <route>`. Each has its own server routes, review lane and saved state;
// the flow is the same.
type sweepTool struct {
	cmd     string // the command as the developer types it, "sweep aikido"
	name    string // the scanner as the developer knows it, "Aikido"
	route   string // its argument, server routes' prefix and state key, "aikido"
	lane    string
	filters bool
	settles bool
	missing string
}

var (
	aikidoSweep   = sweepTool{cmd: "sweep aikido", name: "Aikido", route: "aikido", lane: wire.LaneAikidoSweep}
	snykSweep     = sweepTool{cmd: "sweep snyk", name: "Snyk", route: "snyk", lane: wire.LaneSnykSweep}
	sonarSweep    = sweepTool{cmd: "sweep sonar", name: "Sonar", route: "sonar", lane: wire.LaneSonarSweep}
	githubSweep   = sweepTool{cmd: "sweep github", name: "GitHub code scanning", route: "github", lane: wire.LaneGithubSweep}
	issuesSweep   = sweepTool{cmd: "sweep github-issues", name: "GitHub issues", route: "github-issues", lane: wire.LaneGithubIssuesSweep, filters: true}
	veracodeSweep = sweepTool{cmd: "sweep veracode", name: "Veracode", route: "veracode", lane: wire.LaneVeracodeSweep}
	gitlabSweep   = sweepTool{cmd: "sweep gitlab", name: "GitLab", route: "gitlab", lane: wire.LaneGitlabSweep}
	flawZeroSweep = sweepTool{cmd: "sweep flawzero", name: "Flaw Zero", route: "flawzero", lane: wire.LaneFlawZeroSweep, settles: true,
		missing: "there is no finished Flaw Zero scan of this repository for this account. Flaw Zero scans are run by LeoTrace; ask your LeoTrace contact for one."}
	sweepTools = []sweepTool{aikidoSweep, snykSweep, sonarSweep, githubSweep, issuesSweep, veracodeSweep, gitlabSweep, flawZeroSweep}
)

const sweepPickUsage = "usage: leoprevent sweep aikido|snyk|sonar|github|github-issues|veracode|gitlab|flawzero [--plan | --next] [--all] [--agent NAME]"

// runSweep is `leoprevent sweep <scanner> ...`. The scanner comes first; the slash command asks
// the developer for one when they did not name it, so a missing one here is a usage error.
func runSweep(args []string) int {
	if len(args) > 0 {
		for _, t := range sweepTools {
			if strings.EqualFold(args[0], t.route) {
				return runScannerSweep(t, args[1:])
			}
		}
	}
	fmt.Fprintln(os.Stderr, "leoprevent sweep: name the scanner to sweep, aikido, snyk, sonar, github, github-issues, veracode, gitlab or flawzero")
	fmt.Fprintln(os.Stderr, sweepPickUsage)
	return 2
}

func (t sweepTool) notConnected() string {
	if t.missing != "" {
		return t.missing
	}
	return t.name + " is not connected for this account, or could not be read. An admin connects it in the dashboard under Integrations."
}

func (t sweepTool) usageLine() string {
	filters := ""
	if t.filters {
		filters = " [--label NAME] [--author LOGIN]"
	}
	return "usage: leoprevent " + t.cmd + " [--plan | --next] [--all]" + filters + " [--agent NAME]\n" +
		"       leoprevent " + t.cmd + " answer --review ID < reply.txt\n" +
		"       leoprevent " + t.cmd + " dispute --review ID --location FILE:LINE [--rule RULE] [--context PATH]... < reason.txt\n" +
		"       leoprevent " + t.cmd + " resolve [--agent NAME]"
}

// fail prints one line to stderr, prefixed with the subcommand.
const sweepRetryAfter = 70 * time.Second

func sweepPlanRetrying(t sweepTool,
	client *apiclient.Client,
	req wire.SweepPlanRequest,
	pause func()) (wire.SweepPlanResponse, error) {
	plan, err := client.SweepPlan(t.route, req)
	if err != nil || !plan.Unreadable {
		return plan, err
	}
	pause()
	return client.SweepPlan(t.route, req)
}

func (t sweepTool) fail(format string,
	args ...any) {
	fmt.Fprintf(os.Stderr, "leoprevent "+t.cmd+": "+format+"\n", args...)
}

type sweepFinding struct {
	ReviewID string `json:"review_id,omitempty"`
	Rule     string `json:"rule"`
	Name     string `json:"name"`
	Location string `json:"location"`
	Severity string `json:"severity,omitempty"`
	Issue    string `json:"issue"`
	Fix      string `json:"fix,omitempty"`
}

type sweepBatch struct {
	ReviewID string         `json:"review_id"`
	Findings []sweepFinding `json:"findings"`
}

type untrackedFinding struct {
	Location string `json:"location"`
	Reason   string `json:"reason"`
}

const (
	untrackedEdited     = "the file differs from the last commit, so resolve cannot tell a fix from an earlier edit; commit or stash, then sweep again"
	untrackedDependency = "a dependency finding resolve cannot recheck; the next sweep rechecks it"
)

type sweepReport struct {
	Notice     string             `json:"notice,omitempty"`
	Repo       string             `json:"repo"`
	Complete   bool               `json:"complete"`
	Files      int                `json:"files"`
	Issues     int                `json:"issues"`
	Planned    bool               `json:"plan_only,omitempty"`
	Settled    int                `json:"already_answered"`
	Withheld   int                `json:"withheld"`
	Unplaced   int                `json:"unplaced,omitempty"`
	Checked    int                `json:"checked"`
	Disputed   int                `json:"disputed"`
	Real       int                `json:"real"`
	Absent     int                `json:"absent"`
	Unjudged   int                `json:"unjudged"`
	Failed     int                `json:"failed_batches"`
	Untracked  int                `json:"real_not_tracked"`
	NotTracked []untrackedFinding `json:"not_tracked,omitempty"`
	Skipped    []sweep.Skipped    `json:"skipped"`
	Batches    []sweepBatch       `json:"batches"`
	RealList   []sweepFinding     `json:"real_findings"`
	Plan       []wire.SweepFile   `json:"plan,omitempty"`
	MoreFiles  int                `json:"remaining_files"`
	More       int                `json:"remaining_findings"`
}

// runAikidoSweep keeps the old `aikido-sweep` subcommand working for an agent session that
// loaded the old /leoprevent:aikido-sweep command before the plugin updated under it.
func runAikidoSweep(args []string) int { return runScannerSweep(aikidoSweep, args) }

func runScannerSweep(t sweepTool,
	args []string) int {
	if len(args) > 0 && args[0] == "answer" {
		return runSweepAnswer(t, args[1:], os.Stdin)
	}
	if len(args) > 0 && args[0] == "resolve" {
		return runSweepResolve(t, args[1:])
	}
	if len(args) > 0 && args[0] == "dispute" {
		return runSweepDispute(t, args[1:], os.Stdin)
	}
	fs := flag.NewFlagSet(t.cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	planOnly := fs.Bool("plan", false, "list the files holding open scanner issues and send no code")
	summary := fs.Bool("summary", false, "with --plan, print one line per file instead of JSON")
	next := fs.Bool("next", false, "sweep the next findings the last run left")
	all := fs.Bool("all", false, "sweep every open finding in one run instead of one batch")
	agent := fs.String("agent", "", "the coding agent running the sweep")
	label := fs.String("label", "", "only issues with this label")
	author := fs.String("author", "", "only issues opened by this login")
	if err := fs.Parse(args); err != nil {
		return sweepUsage(t, err.Error())
	}
	if fs.NArg() > 0 {
		return sweepUsage(t, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	if !t.filters && (*label != "" || *author != "") {
		return sweepUsage(t, "--label and --author only go with github-issues")
	}
	if *planOnly && *next {
		return sweepUsage(t, "--plan and --next do not go together")
	}
	if *planOnly && *all {
		return sweepUsage(t, "--plan and --all do not go together")
	}
	if *summary && !*planOnly {
		return sweepUsage(t, "--summary only goes with --plan")
	}

	closeLog := logx.Setup("client", false)
	defer closeLog()

	client, ok := sweepClient(t)
	if !ok {
		return 1
	}
	cwd, _ := os.Getwd()
	root, repo := vcs.RepoRoot(cwd), vcs.RepoOrigin(cwd)
	if root == "" || repo == "" {
		t.fail("run this inside a git repository with an origin remote, which is how %s's repository is matched", t.name)
		return 1
	}

	excludedPaths, skip := sweepPolicy(t, client, repo)
	if skip {
		return 1
	}
	read := sweep.ReadExcept(excludedPaths)
	plan, err := sweepPlanRetrying(t, client, wire.SweepPlanRequest{Repo: repo, Masking: true, IssueLabel: *label, IssueAuthor: *author}, func() {
		t.fail("%s is connected but did not answer. Trying again in %s.", t.name, sweepRetryAfter)
		time.Sleep(sweepRetryAfter)
	})
	if err != nil {
		t.fail("%v", err)
		return 1
	}
	if plan.Unreadable {
		t.fail("%s is connected, but LeoPrevent could not read its findings just now. Try again in a few minutes.", t.name)
		return 1
	}
	if !plan.Connected {
		t.fail("%s", t.notConnected())
		return 1
	}
	report := sweepReport{Repo: repo, Complete: plan.Complete, Files: len(plan.Files), Settled: plan.Settled, Withheld: plan.Withheld, Unplaced: plan.Unplaced, Skipped: []sweep.Skipped{}, Batches: []sweepBatch{}, RealList: []sweepFinding{}}
	for _, f := range plan.Files {
		report.Issues += f.Issues
	}
	for _, f := range plan.Dependencies {
		report.Files++
		report.Issues += f.Issues
	}
	if *planOnly {
		report.Planned, report.Plan = true, append(plan.Files, plan.Dependencies...)
		report.Notice = sweepNotice(t, client, wire.SweepNoticeRequest{Kind: wire.SweepNoticePlan, Complete: report.Complete, Files: report.Files, Issues: report.Issues, Settled: report.Settled, Withheld: report.Withheld, Unplaced: report.Unplaced})
		if *summary {
			writeNotice(os.Stdout, report.Notice, t.cmd+" --plan")
			writePlanSummary(os.Stdout, t, report)
			return 0
		}
		return printSweep(t, report)
	}

	state := sweep.State{Tool: t.route, Repo: repo}
	if *next {
		if state, err = sweep.Load(t.route, repo); err != nil {
			t.fail("could not read the last sweep: %v", err)
			return 1
		}
		state.DropExpired(time.Now())
	}
	limit := sweep.PageFindings
	if *all {
		limit = math.MaxInt
	}
	page, rest := sweep.Page(plan.Files, state.Swept, limit)
	report.Files, report.Issues, report.MoreFiles = len(page), 0, len(rest)
	for _, f := range page {
		report.Issues += f.Issues
		state.Swept = append(state.Swept, f.Path)
	}
	for _, f := range rest {
		report.More += f.Issues
	}

	var files []sweep.File
	for _, f := range page {
		if f.Issues > wire.MaxSweepIssues {
			report.Skipped = append(report.Skipped, sweep.Skipped{Path: f.Path, Reason: sweep.SkipTooMany})
			continue
		}
		content, skip := read(root, f.Path)
		if skip != "" {
			report.Skipped = append(report.Skipped, sweep.Skipped{Path: f.Path, Reason: skip})
			continue
		}
		if len(f.Secrets) == 0 {
			files = append(files, sweep.File{Path: f.Path, Issues: f.Issues, Content: content})
			continue
		}
		excerpt, start := sweep.Excerpt(content, f.Secrets)
		if excerpt == "" {
			report.Skipped = append(report.Skipped, sweep.Skipped{Path: f.Path, Reason: sweep.SkipNoLines})
			continue
		}
		files = append(files, sweep.File{Path: f.Path, Issues: f.Issues, Content: excerpt, Start: start, Masked: true})
	}

	dev, devSource := vcs.DeveloperFrom(cwd)
	meta := wire.TurnMeta{
		Agent: *agent, Repo: repo, Developer: dev, DeveloperSource: devSource,
		OS: runtime.GOOS, Arch: runtime.GOARCH, ClientVersion: buildinfo.Version,
		ReviewLane: t.lane,
	}
	head := vcs.Head(root)
	batches := sweep.Batches(files, limits.MaxReviewBytes, wire.MaxSweepFiles, wire.MaxSweepIssues)
	judged := judgeBatches(t, client, root, batches, wire.SweepRequest{IssueLabel: *label, IssueAuthor: *author, Meta: meta}, read)
	for i, batch := range batches {
		res := judged[i]
		if res.err != nil {
			report.Failed++
			t.fail("a batch of %d files failed: %v", len(batch), res.err)
			continue
		}
		if res.guardErr != nil {
			t.fail("a batch of %d files could not be checked again with the files its verdicts rely on: %v", len(batch), res.guardErr)
		}
		resp := res.resp
		for _, e := range res.earlier {
			addPending(&report, &state, e)
		}
		report.Checked += resp.Checked
		report.Disputed += resp.Disputed
		report.Real += resp.Real
		report.Absent += resp.Absent
		report.Unjudged += resp.Unjudged
		sent := map[string]string{}
		excerpts := map[string]bool{}
		for _, f := range batch {
			sent[f.Path] = f.Content
			excerpts[f.Path] = f.Masked
		}
		open := sweep.Open{ReviewID: resp.ReviewID, Commit: head, At: time.Now()}
		confirmed := sweep.Open{ReviewID: resp.ReviewID, Commit: head, At: open.At}
		for _, f := range resp.RealFindings {
			path := wire.ParseLocation(f.Location).Path
			listed := sweepFinding{Rule: f.Rule, Name: f.Name, Location: f.Location, Severity: f.Severity, Issue: f.Issue, Fix: f.Fix}
			if f.SweepIssue != "" && !excerpts[path] {
				listed.ReviewID = resp.ReviewID
				confirmed.Findings = append(confirmed.Findings, f)
			}
			report.RealList = append(report.RealList, listed)
			if excerpts[path] {
				continue
			}
			if committed, ok := vcs.FileAt(root, head, path); ok && sweep.SameText(committed, sent[path]) {
				open.Findings = append(open.Findings, f)
			} else {
				report.Untracked++
				report.NotTracked = append(report.NotTracked, untrackedFinding{Location: f.Location, Reason: untrackedEdited})
			}
		}
		if len(open.Findings) > 0 {
			state.Open = append(state.Open, open)
		}
		if len(confirmed.Findings) > 0 {
			state.Confirmed = append(state.Confirmed, confirmed)
		}
		addPending(&report, &state, resp)
	}
	if len(plan.Dependencies) > 0 && !dependenciesSwept(state, plan.Dependencies) {
		sweepDependencies(t, client, root, plan.Dependencies, excludedPaths, meta, &report, &state)
	}
	if err := sweep.Save(state); err != nil {
		t.fail("could not save the sweep to answer later: %v", err)
		return 1
	}
	report.Notice = sweepNotice(t, client, wire.SweepNoticeRequest{
		Kind: wire.SweepNoticeSweep, Complete: report.Complete, Files: report.Files, Issues: report.Issues,
		Checked: report.Checked, Disputed: report.Disputed, Real: report.Real, Absent: report.Absent,
		Skipped: len(report.Skipped), Unjudged: report.Unjudged, Failed: report.Failed,
		Continued: *next, RemainingFiles: report.MoreFiles, RemainingFindings: report.More,
		Settled: report.Settled, Withheld: report.Withheld, Unplaced: report.Unplaced,
	})
	return printSweep(t, report)
}

func runSweepAnswer(t sweepTool,
	args []string,
	stdin io.Reader) int {
	fs := flag.NewFlagSet(t.cmd+" answer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reviewID := fs.String("review", "", "the review_id of the batch being answered")
	agent := fs.String("agent", "", "the coding agent running the sweep")
	if err := fs.Parse(args); err != nil {
		return sweepUsage(t, err.Error())
	}
	if *reviewID == "" || fs.NArg() > 0 {
		return sweepUsage(t, "answer needs --review ID and the reply on stdin")
	}

	closeLog := logx.Setup("client", false)
	defer closeLog()

	reply, err := io.ReadAll(io.LimitReader(stdin, limits.MaxAgentReplyBytes+1))
	if err != nil || strings.TrimSpace(string(reply)) == "" {
		t.fail("the answer is read from stdin and was empty")
		return 1
	}
	if len(reply) > limits.MaxAgentReplyBytes {
		t.fail("the answer is over %d bytes; keep it to one short line per finding", limits.MaxAgentReplyBytes)
		return 1
	}
	cwd, _ := os.Getwd()
	state, err := sweep.Load(t.route, vcs.RepoOrigin(cwd))
	if err != nil {
		t.fail("could not read the saved sweep: %v", err)
		return 1
	}
	pending, ok := state.Take(*reviewID)
	if !ok {
		t.fail("no unanswered batch %q; run the sweep again", *reviewID)
		return 1
	}
	client, ok := sweepClient(t)
	if !ok {
		return 1
	}
	_, err = client.Outcome(wire.OutcomeRequest{
		ReviewID:      pending.ReviewID,
		Repo:          state.Repo,
		Developer:     vcs.Developer(cwd),
		Agent:         *agent,
		Findings:      pending.Findings,
		AgentResponse: string(reply),
	})
	if errors.Is(err, outcome.ErrNotSent) {
		t.fail("the answer was not recorded, because a finding of this batch is in a secret file; run the sweep again")
		return 1
	}
	if err != nil && (!errors.Is(err, outcome.ErrUnscored) || errors.Is(err, outcome.ErrTransient)) {
		t.fail("the answer was not recorded, try again: %v", err)
		return 1
	}
	if err := sweep.Save(state); err != nil {
		t.fail("the answer was recorded but the saved sweep was not updated: %v", err)
	}
	return printSweep(t, map[string]any{"review_id": pending.ReviewID, "recorded": true, "remaining_batches": len(state.Pending)})
}

// addPending lists one round's disputed findings for the agent to answer under that round's review id.
func addPending(report *sweepReport,
	state *sweep.State,
	resp wire.SweepResponse) {
	if len(resp.Findings) == 0 {
		return
	}
	b := sweepBatch{ReviewID: resp.ReviewID}
	for _, f := range resp.Findings {
		b.Findings = append(b.Findings, sweepFinding{Rule: f.Rule, Name: f.Name, Location: f.Location, Severity: f.Severity, Issue: f.Issue})
	}
	report.Batches = append(report.Batches, b)
	state.Pending = append(state.Pending, sweep.Pending{ReviewID: resp.ReviewID, Findings: resp.Findings})
}

type judgedBatch struct {
	resp     wire.SweepResponse
	earlier  []wire.SweepResponse
	err      error
	guardErr error
}

const sweepParallelBatches = 3

func judgeBatches(t sweepTool,
	client *apiclient.Client,
	root string,
	batches [][]sweep.File,
	shape wire.SweepRequest,
	read func(string, string) (string, string)) []judgedBatch {
	out := make([]judgedBatch, len(batches))
	slots := make(chan struct{}, sweepParallelBatches)
	var mu sync.Mutex
	var wg sync.WaitGroup
	done := 0
	for i, batch := range batches {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			out[i] = judgeBatch(t, client, root, batch, shape, read)
			mu.Lock()
			done++
			if len(batches) > 1 {
				fmt.Fprintf(os.Stderr, "leoprevent %s: batch %d of %d judged (%d files, %d findings checked)\n", t.cmd, done, len(batches), len(batch), out[i].resp.Checked)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func judgeBatch(t sweepTool,
	client *apiclient.Client,
	root string,
	batch []sweep.File,
	shape wire.SweepRequest,
	read func(string, string) (string, string)) judgedBatch {
	req := shape
	req.Files = make([]wire.ChangedFile, len(batch))
	for i, f := range batch {
		req.Files[i] = wire.ChangedFile{Path: f.Path, FullContent: f.Content, BodyStartLine: f.Start}
		if f.Masked {
			req.Masked = append(req.Masked, f.Path)
		}
	}
	resp, err := client.Sweep(t.route, req)
	if err != nil {
		return judgedBatch{err: err}
	}
	if len(resp.NeedsContext) == 0 {
		return judgedBatch{resp: resp}
	}
	decided, earlier, err := withGuardRounds(t, client, root, resp, req, read)
	return judgedBatch{resp: decided, earlier: earlier, guardErr: err}
}

func withGuardRounds(t sweepTool,
	client *apiclient.Client,
	root string,
	first wire.SweepResponse,
	base wire.SweepRequest,
	read func(string, string) (string, string)) (wire.SweepResponse, []wire.SweepResponse, error) {
	tracked, _ := vcs.TrackedFiles(root)
	fetch := func(need []wire.SweepGuard, have []wire.ContextFile) []wire.ContextFile {
		skip := map[string]bool{}
		for _, f := range base.Files {
			skip[f.Path] = true
		}
		for _, c := range have {
			skip[c.Path] = true
		}
		return sweep.GuardContext(root, need, skip, tracked, read, limits.MaxReviewBytes-sweep.ContextBytes(have))
	}
	send := func(r wire.SweepRequest) (wire.SweepResponse, error) { return client.Sweep(t.route, r) }
	return sweep.WithGuards(first, base, send, fetch, t.settles)
}

const (
	disputeFalsePositive = "false_positive"
	disputeReal          = "real"
	disputeAbsent        = "absent"
	disputeUnjudged      = "unjudged"
)

type disputeReport struct {
	ReviewID   string   `json:"review_id"`
	Location   string   `json:"location"`
	Verdict    string   `json:"verdict"`
	Reason     string   `json:"reason,omitempty"`
	Fix        string   `json:"fix,omitempty"`
	Recorded   bool     `json:"recorded"`
	NotSent    []string `json:"context_not_sent"`
	Unanswered string   `json:"unanswered,omitempty"`
}

type pathList []string

func (p *pathList) String() string { return strings.Join(*p, ",") }

func (p *pathList) Set(v string) error {
	*p = append(*p, v)
	return nil
}

func runSweepDispute(t sweepTool,
	args []string,
	stdin io.Reader) int {
	fs := flag.NewFlagSet(t.cmd+" dispute", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reviewID := fs.String("review", "", "the review_id of the real finding being disputed")
	location := fs.String("location", "", "the real finding's location")
	rule := fs.String("rule", "", "the real finding's rule, when two share a location")
	agent := fs.String("agent", "", "the coding agent running the sweep")
	var cited pathList
	fs.Var(&cited, "context", "a file the reason rests on, sent with the finding's file")
	if err := fs.Parse(args); err != nil {
		return sweepUsage(t, err.Error())
	}
	if *reviewID == "" || *location == "" || fs.NArg() > 0 {
		return sweepUsage(t, "dispute needs --review ID, --location FILE:LINE and the reason on stdin")
	}
	if len(cited) > wire.MaxSweepContextFiles {
		return sweepUsage(t, fmt.Sprintf("name at most %d --context files", wire.MaxSweepContextFiles))
	}

	closeLog := logx.Setup("client", false)
	defer closeLog()

	raw, err := io.ReadAll(io.LimitReader(stdin, wire.MaxSweepDisputeBytes+1))
	reason := strings.TrimSpace(string(raw))
	if err != nil || reason == "" {
		t.fail("the reason is read from stdin and was empty")
		return 1
	}
	if len(reason) > wire.MaxSweepDisputeBytes {
		t.fail("the reason is over %d bytes; keep it to the few sentences that show why the finding is a false positive", wire.MaxSweepDisputeBytes)
		return 1
	}
	cwd, _ := os.Getwd()
	root, repo := vcs.RepoRoot(cwd), vcs.RepoOrigin(cwd)
	if root == "" || repo == "" {
		t.fail("run this inside the repository that was swept")
		return 1
	}
	state, err := sweep.Load(t.route, repo)
	if err != nil {
		t.fail("could not read the saved sweep: %v", err)
		return 1
	}
	state.DropExpired(time.Now())
	finding, err := state.FindConfirmed(*reviewID, *location, *rule)
	switch {
	case errors.Is(err, sweep.ErrAmbiguous):
		t.fail("more than one real finding of sweep %s is at %s; name the one you dispute with --rule", *reviewID, *location)
		return 1
	case err != nil:
		t.fail("no real finding at %s in sweep %s that can be disputed. Only a finding listed under real_findings with a review_id can be, from this repository's latest sweep series", *location, *reviewID)
		return 1
	}
	client, ok := sweepClient(t)
	if !ok {
		return 1
	}
	excludedPaths, skip := sweepPolicy(t, client, repo)
	if skip {
		return 1
	}
	read := sweep.ReadExcept(excludedPaths)
	path := wire.ParseLocation(finding.Location).Path
	content, why := read(root, path)
	if why != "" {
		t.fail("%s cannot be sent (%s), so the finding cannot be judged again", path, why)
		return 1
	}
	tracked, _ := vcs.TrackedFiles(root)
	guards := make([]wire.SweepGuard, len(cited))
	for i, p := range cited {
		guards[i] = wire.SweepGuard{Path: p}
	}
	context := sweep.GuardContext(root, guards, map[string]bool{path: true}, tracked, read, limits.MaxReviewBytes-len(content))
	report := disputeReport{Location: finding.Location, NotSent: notSent(cited, context, path)}

	dev, devSource := vcs.DeveloperFrom(cwd)
	meta := wire.TurnMeta{
		Agent: *agent, Repo: repo, Developer: dev, DeveloperSource: devSource,
		OS: runtime.GOOS, Arch: runtime.GOARCH, ClientVersion: buildinfo.Version,
		ReviewLane: t.lane,
	}
	req := wire.SweepRequest{
		Files:   []wire.ChangedFile{{Path: path, FullContent: content}},
		Context: context,
		Dispute: &wire.SweepDispute{Issue: finding.SweepIssue, Reason: reason, Rule: finding.Rule, Location: finding.Location},
		Meta:    meta,
	}
	resp, err := client.Sweep(t.route, req)
	if err != nil {
		t.fail("the dispute was not judged: %v", err)
		return 1
	}
	if resp.DisputeOf != finding.SweepIssue {
		t.fail("the LeoPrevent server does not take disputes yet; nothing was recorded")
		return 1
	}
	if len(resp.NeedsContext) > 0 {
		var earlier []wire.SweepResponse
		if resp, earlier, err = withGuardRounds(t, client, root, resp, req, read); err != nil {
			t.fail("the dispute could not be checked again with the files its verdict relies on: %v", err)
		}
		// A dispute settled in an earlier round is not judged again; its verdict is that round's.
		if len(resp.Findings) == 0 && len(earlier) > 0 {
			last := earlier[len(earlier)-1]
			resp.ReviewID, resp.Findings = last.ReviewID, last.Findings
		}
	}
	report.ReviewID = resp.ReviewID
	switch {
	case len(resp.Findings) > 0:
		report.Verdict, report.Reason = disputeFalsePositive, resp.Findings[0].Issue
		report.Recorded, report.Unanswered = answerDispute(client, repo, cwd, *agent, resp, reason)
		state.Settle(finding)
		if !report.Recorded {
			state.Pending = append(state.Pending, sweep.Pending{ReviewID: resp.ReviewID, Findings: resp.Findings})
		}
	case len(resp.RealFindings) > 0:
		report.Verdict, report.Reason, report.Fix = disputeReal, resp.RealFindings[0].Issue, resp.RealFindings[0].Fix
	case resp.Absent > 0:
		report.Verdict = disputeAbsent
	default:
		report.Verdict = disputeUnjudged
	}
	if err := sweep.Save(state); err != nil {
		t.fail("the dispute was judged but the saved sweep was not updated: %v", err)
	}
	return printSweep(t, report)
}

func notSent(cited []string,
	sent []wire.ContextFile,
	flagged string) []string {
	out := []string{}
	for _, p := range cited {
		clean := strings.TrimPrefix(strings.TrimSpace(p), "./")
		if clean == flagged || slices.ContainsFunc(sent, func(c wire.ContextFile) bool { return c.Path == clean }) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func answerDispute(client *apiclient.Client,
	repo string,
	cwd string,
	agent string,
	resp wire.SweepResponse,
	reason string) (bool, string) {
	var reply strings.Builder
	for _, f := range resp.Findings {
		fmt.Fprintf(&reply, "%s: agree, false positive. %s\n", f.Location, strings.Join(strings.Fields(reason), " "))
	}
	_, err := client.Outcome(wire.OutcomeRequest{
		ReviewID:      resp.ReviewID,
		Repo:          repo,
		Developer:     vcs.Developer(cwd),
		Agent:         agent,
		Findings:      resp.Findings,
		AgentResponse: reply.String(),
	})
	if err != nil && (!errors.Is(err, outcome.ErrUnscored) || errors.Is(err, outcome.ErrTransient) || errors.Is(err, outcome.ErrNotSent)) {
		return false, err.Error()
	}
	return true, ""
}

type unreadableFinding struct {
	Location string `json:"location"`
	Reason   string `json:"reason"`
}

type resolveReport struct {
	Notice     string              `json:"notice,omitempty"`
	Checked    int                 `json:"checked"`
	Fixed      []string            `json:"fixed"`
	StillOpen  []string            `json:"still_open"`
	Unchanged  int                 `json:"unchanged"`
	NotChecked int                 `json:"not_checked"`
	Unreadable []unreadableFinding `json:"unreadable"`
	Context    []string            `json:"context_sent,omitempty"`
	JudgedFrom string              `json:"judged_from"`
}

const judgedFromSource = "source only: each fix was read by the judge, never built, run or tested"

func runSweepResolve(t sweepTool,
	args []string) int {
	fs := flag.NewFlagSet(t.cmd+" resolve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agent := fs.String("agent", "", "the coding agent running the fixes")
	var cited pathList
	fs.Var(&cited, "context", "an unchanged file a fix relies on, sent with the fixed files")
	if err := fs.Parse(args); err != nil {
		return sweepUsage(t, err.Error())
	}
	if fs.NArg() > 0 {
		return sweepUsage(t, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	if len(cited) > wire.MaxSweepContextFiles {
		return sweepUsage(t, fmt.Sprintf("name at most %d --context files", wire.MaxSweepContextFiles))
	}

	closeLog := logx.Setup("client", false)
	defer closeLog()

	cwd, _ := os.Getwd()
	root, repo := vcs.RepoRoot(cwd), vcs.RepoOrigin(cwd)
	if root == "" || repo == "" {
		t.fail("run this inside the repository that was swept")
		return 1
	}
	state, err := sweep.Load(t.route, repo)
	if err != nil {
		t.fail("could not read the saved sweep: %v", err)
		return 1
	}
	state.DropExpired(time.Now())
	report := resolveReport{Fixed: []string{}, StillOpen: []string{}, Unreadable: []unreadableFinding{}, JudgedFrom: judgedFromSource}
	client, ok := sweepClient(t)
	if !ok {
		return 1
	}
	if len(state.Open) == 0 && len(state.Dependencies) == 0 {
		report.Notice = resolveNotice(t, client, report)
		return printSweep(t, report)
	}
	excludedPaths, skip := sweepPolicy(t, client, repo)
	if skip {
		return 1
	}
	read := sweep.ReadExcept(excludedPaths)
	dev := vcs.Developer(cwd)
	depMeta := wire.TurnMeta{Agent: *agent, Repo: repo, Developer: dev, ClientVersion: buildinfo.Version}
	resolveDependencies(t, client, root, excludedPaths, depMeta, &state, &report)
	tracked, _ := vcs.TrackedFiles(root)
	var kept []sweep.Open
	for _, o := range state.Open {
		others, leftOut := sweep.WithoutSkipped(root, o, vcs.ChangesSince(root, o.Commit), cited, tracked, vcs.FileAt, read)
		r := sweep.Changed(root, o, others, vcs.FileAt, read)
		report.Unchanged += len(r.Unchanged)
		waiting := slices.Clone(r.Unchanged)
		for _, u := range r.Unreadable {
			report.Unreadable = append(report.Unreadable, unreadableFinding{Location: u.Finding.Location, Reason: u.Reason})
			waiting = append(waiting, u.Finding)
		}
		if len(r.Touched) == 0 {
			kept = append(kept, o)
			continue
		}
		imported := func(root string, after []wire.ChangedFile) []wire.ContextFile {
			// Context is for unchanged files, so a changed file that was left out can't be in it.
			return slices.DeleteFunc(importedContext(root, after), func(c wire.ContextFile) bool { return leftOut[c.Path] })
		}
		context := sweep.FixContext(root, r.After, cited, tracked, read, imported)
		report.Context = append(report.Context, contextPaths(context)...)
		skipped := len(leftOut)
		resp, err := client.Outcome(wire.OutcomeRequest{
			ReviewID: o.ReviewID, Resolution: true, Findings: r.Touched, Before: r.Before, After: r.After,
			SkippedFiles: &skipped, Context: context, Repo: repo, Developer: dev, Agent: *agent,
		})
		if err != nil || !resp.Scored {
			report.NotChecked += len(r.Touched)
			kept = append(kept, o)
			continue
		}
		report.Checked += len(r.Touched)
		still := map[string]bool{}
		for _, f := range resp.PreexistingStillFiring {
			still[f.Rule+"\x00"+f.Location] = true
		}
		o.Findings = waiting
		for _, f := range r.Touched {
			if still[f.Rule+"\x00"+f.Location] {
				o.Findings = append(o.Findings, f)
				report.StillOpen = append(report.StillOpen, f.Location)
			} else {
				report.Fixed = append(report.Fixed, f.Location)
			}
		}
		kept = append(kept, o)
	}
	state.Open = kept
	state.DropExpired(time.Now())
	if err := sweep.Save(state); err != nil {
		t.fail("the fixes were recorded but the saved sweep was not updated: %v", err)
	}
	report.Notice = resolveNotice(t, client, report)
	return printSweep(t, report)
}

func importedContext(root string,
	after []wire.ChangedFile) []wire.ContextFile {
	changes := make([]imports.Change, 0, len(after))
	for _, c := range after {
		if c.FullContent == "" {
			continue
		}
		changes = append(changes, imports.Change{FilePath: c.Path, AddedText: c.FullContent, FullContent: c.FullContent})
	}
	return imports.Resolve(root, changes)
}

func contextPaths(context []wire.ContextFile) []string {
	out := make([]string, len(context))
	for i, c := range context {
		out[i] = c.Path
	}
	return out
}

func sweepNotice(t sweepTool,
	client *apiclient.Client,
	req wire.SweepNoticeRequest) string {
	resp, err := client.SweepNotice(t.route, req)
	if err != nil {
		return ""
	}
	return resp.Notice
}

func resolveNotice(t sweepTool,
	client *apiclient.Client,
	r resolveReport) string {
	return sweepNotice(t, client, wire.SweepNoticeRequest{
		Kind: wire.SweepNoticeResolve, Fixed: len(r.Fixed), StillOpen: len(r.StillOpen),
		Unchanged: r.Unchanged, NotChecked: r.NotChecked + len(r.Unreadable), Unreadable: len(r.Unreadable),
	})
}

// sweepPolicy runs the organisation's exclusion check before the sweep sends anything
// (docs/enterprise.md § Policies on reviews): an excluded repository, or one the check couldn't
// answer for when the license is known to exclude something, is not swept. It says why on stderr.
func sweepPolicy(t sweepTool,
	client *apiclient.Client,
	repo string) ([]string, bool) {
	key := ""
	if cfg, err := config.Load(); err == nil {
		key = cfg.LicenseKey
	}
	res := policycheck.Check(policycheck.API{Client: client}, key, []string{repo}, time.Now())
	if !res.Skip {
		return res.ExcludedPaths[repo], false
	}
	slog.Warn("scanner sweep not sent: organisation review policy", "scanner", t.route, "notice", res.NoticeID, "repo", res.Repo, "reason", res.Reason)
	t.fail("%s", res.Notice)
	return nil, true
}

func sweepClient(t sweepTool) (*apiclient.Client, bool) {
	cfg, err := config.Load()
	if err != nil {
		t.fail("%v", err)
		return nil, false
	}
	if cfg.Tier != config.TierCloud {
		t.fail("the sweep needs the cloud tier")
		return nil, false
	}
	if cfg.LicenseKey == "" {
		t.fail("no license key. Generate one in the dashboard under Plugin setup, then run: leoprevent set-license <key>")
		return nil, false
	}
	return apiclient.New(cfg.ServerURL, cfg.LicenseKey), true
}

const sweepRelay = "[For the agent: this block is the result of `leoprevent %s` and of no other command. The user cannot see this output. Print the LeoPrevent block above to the user now, in your next message, exactly as it is, every \"> \" line as markdown. Never summarise or reword it.]"

func writeNotice(out io.Writer,
	notice string,
	source string) {
	if notice == "" {
		return
	}
	fmt.Fprintf(out, "%s\n\n%s\n\n", strings.TrimRight(notice, "\n"), fmt.Sprintf(sweepRelay, source))
}

func writePlanSummary(out io.Writer,
	t sweepTool,
	r sweepReport) {
	fmt.Fprintf(out, "%s plan: %d open findings in %d files (already answered %d, withheld %d)\n", t.name, r.Issues, r.Files, r.Settled, r.Withheld)
	for _, f := range r.Plan {
		fmt.Fprintf(out, "  %3d  %s\n", f.Issues, f.Path)
	}
}

func printSweep(t sweepTool,
	v any) int {
	switch r := v.(type) {
	case sweepReport:
		writeNotice(os.Stdout, r.Notice, t.cmd)
	case resolveReport:
		writeNotice(os.Stdout, r.Notice, t.cmd+" resolve")
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.fail("%v", err)
		return 1
	}
	return 0
}

func sweepUsage(t sweepTool,
	msg string) int {
	t.fail("%s", msg)
	fmt.Fprintln(os.Stderr, t.usageLine())
	return 2
}

func dependenciesSwept(state sweep.State,
	files []wire.SweepFile) bool {
	for _, f := range files {
		if slices.Contains(state.Swept, f.Path) {
			return true
		}
	}
	return false
}

// withheldAbsent is the response's absent and unjudged counts, with every absent finding whose
// package was kept back from that file as private moved to unjudged: the server never saw it, so
// it can't say it is gone (LEO-1271). It stays open.
func withheldAbsent(resp wire.SweepResponse,
	withheld sweep.Withheld) (int, int) {
	absent, unjudged := resp.Absent, resp.Unjudged
	for _, a := range resp.AbsentDependencies {
		if absent > 0 && withheld.Has(a.File, a.Package) {
			absent--
			unjudged++
		}
	}
	return absent, unjudged
}

func sweepDependencies(t sweepTool,
	client *apiclient.Client,
	root string,
	plan []wire.SweepFile,
	excluded []string,
	meta wire.TurnMeta,
	report *sweepReport,
	state *sweep.State) {
	for _, f := range plan {
		report.Files++
		report.Issues += f.Issues
		state.Swept = append(state.Swept, f.Path)
	}
	files, withheld := sweep.DependencyFiles(root, plan, excluded)
	resp, err := client.SweepDependencies(t.route, wire.SweepDependenciesRequest{Files: files, Meta: meta})
	if err != nil {
		report.Failed++
		t.fail("the dependency findings could not be checked: %v", err)
		return
	}
	report.Checked += resp.Checked
	report.Disputed += resp.Disputed
	report.Real += resp.Real
	absent, unjudged := withheldAbsent(resp, withheld)
	report.Absent += absent
	report.Unjudged += unjudged
	for _, f := range resp.RealFindings {
		report.RealList = append(report.RealList, sweepFinding{Rule: f.Rule, Name: f.Name, Location: f.Location, Severity: f.Severity, Issue: f.Issue, Fix: f.Fix})
	}
	tracked := trackedDependencies(resp, time.Now())
	report.Untracked += max(len(resp.RealFindings)-len(tracked.Findings), 0)
	report.NotTracked = append(report.NotTracked, untrackedDependencies(resp, tracked)...)
	if len(tracked.Findings) > 0 {
		state.Dependencies = append(state.Dependencies, tracked)
	}
	if len(resp.Findings) == 0 {
		return
	}
	b := sweepBatch{ReviewID: resp.ReviewID}
	for _, f := range resp.Findings {
		b.Findings = append(b.Findings, sweepFinding{Rule: f.Rule, Name: f.Name, Location: f.Location, Severity: f.Severity, Issue: f.Issue})
	}
	report.Batches = append(report.Batches, b)
	state.Pending = append(state.Pending, sweep.Pending{ReviewID: resp.ReviewID, Findings: resp.Findings})
}

func trackedDependencies(resp wire.SweepResponse,
	now time.Time) sweep.DependencyOpen {
	names := map[string]string{}
	for _, f := range resp.RealFindings {
		names[f.Rule+"\x00"+f.Location] = f.Name
	}
	open := sweep.DependencyOpen{ReviewID: resp.ReviewID, At: now}
	for _, d := range resp.RealDependencies {
		name, ok := names[d.Rule+"\x00"+d.Location]
		if !ok {
			continue
		}
		open.Findings = append(open.Findings, sweep.DependencyFinding{Rule: d.Rule, Location: d.Location, Package: d.Package, Name: name})
	}
	return open
}

func untrackedDependencies(resp wire.SweepResponse,
	tracked sweep.DependencyOpen) []untrackedFinding {
	kept := map[string]bool{}
	for _, f := range tracked.Findings {
		kept[f.Rule+"\x00"+f.Location] = true
	}
	var out []untrackedFinding
	for _, f := range resp.RealFindings {
		if !kept[f.Rule+"\x00"+f.Location] {
			out = append(out, untrackedFinding{Location: f.Location, Reason: untrackedDependency})
		}
	}
	return out
}

func resolveDependencies(t sweepTool,
	client *apiclient.Client,
	root string,
	excluded []string,
	meta wire.TurnMeta,
	state *sweep.State,
	report *resolveReport) {
	if len(state.Dependencies) == 0 {
		return
	}
	files, withheld := sweep.DependencyFiles(root, sweep.DependencyPlan(state.Dependencies), excluded)
	kept := state.Dependencies[:0]
	for _, o := range state.Dependencies {
		r := sweep.RecheckDependencies(o, files, withheld)
		waiting := slices.Clone(r.Later)
		report.NotChecked += len(r.Later)
		for _, u := range r.Unreadable {
			report.Unreadable = append(report.Unreadable, unreadableFinding{Location: u.Finding.Location, Reason: u.Reason})
			waiting = append(waiting, u.Finding)
		}
		for chunk := range slices.Chunk(r.Send, wire.MaxSweepDependencyResolve) {
			waiting = append(waiting, resolveDependencyChunk(t, client, o.ReviewID, chunk, files, meta, report)...)
		}
		o.Findings = waiting
		kept = append(kept, o)
	}
	state.Dependencies = kept
}

func resolveDependencyChunk(t sweepTool,
	client *apiclient.Client,
	reviewID string,
	chunk []sweep.DependencyFinding,
	files []wire.SweepDependencyFile,
	meta wire.TurnMeta,
	report *resolveReport) []sweep.DependencyFinding {
	refs := make([]wire.SweepDependencyRef, len(chunk))
	for i, f := range chunk {
		refs[i] = wire.SweepDependencyRef{Rule: f.Rule, Location: f.Location}
	}
	resp, err := client.SweepDependencyResolve(t.route, wire.SweepDependencyResolveRequest{ReviewID: reviewID, Findings: refs, Files: files, Meta: meta})
	if err != nil {
		slog.Warn("dependency findings not rechecked", "scanner", t.route, "review_id", reviewID, "findings", len(chunk), "err", err.Error())
		report.NotChecked += len(chunk)
		return chunk
	}
	verdict := map[string]string{}
	for _, f := range resp.Fixed {
		verdict[f.Rule+"\x00"+f.Location] = "fixed"
	}
	for _, f := range resp.StillOpen {
		verdict[f.Rule+"\x00"+f.Location] = "open"
	}
	var waiting []sweep.DependencyFinding
	for _, f := range chunk {
		switch verdict[f.Rule+"\x00"+f.Location] {
		case "fixed":
			report.Checked++
			report.Fixed = append(report.Fixed, dependencyLabel(f))
		case "open":
			report.Checked++
			report.StillOpen = append(report.StillOpen, dependencyLabel(f))
			waiting = append(waiting, f)
		default:
			report.NotChecked++
			waiting = append(waiting, f)
		}
	}
	return waiting
}

func dependencyLabel(f sweep.DependencyFinding) string {
	if f.Name == "" {
		return f.Location
	}
	return f.Location + " (" + f.Name + ")"
}
