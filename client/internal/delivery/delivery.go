// Package delivery implements the cloud tier behind the engine.Reviewer seam: send
// the changed code to /review; the server selects + judges and returns confirmed
// findings. The rules never leave the server.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/apiclient"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/engine"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/imports"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/policycheck"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/review"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/logx"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// New builds the Reviewer for the configured tier.
func New(cfg *config.Config) (engine.Reviewer, error) {
	client := apiclient.New(cfg.ServerURL, cfg.LicenseKey)
	switch cfg.Tier {
	case config.TierCloud:
		return Cloud{client: client, resolveImports: cfg.ResolveImportsEnabled(), measureReviews: true,
			agentInventory: cfg.AgentInventoryEnabled()}, nil
	default:
		return nil, fmt.Errorf("delivery: unknown tier %q", cfg.Tier)
	}
}

// NewForHook is New for a hook process, which the agent kills at its timeout: every review and
// re-check request must be done by deadline. The headless loop has no such kill and uses New.
func NewForHook(cfg *config.Config, deadline time.Time) (engine.Reviewer, error) {
	r, err := New(cfg)
	if c, ok := r.(Cloud); ok {
		c.deadline = deadline
		c.client.SetDeadline(deadline)
		return c, err
	}
	return r, err
}

// Cloud is the IP-protected tier: server selects + judges, returns findings only.
// resolveImports gates the cross-file context feature (off → today's behavior:
// only changed files are sent).
type Cloud struct {
	measureReviews bool
	client         *apiclient.Client
	resolveImports bool
	agentInventory bool
	deadline       time.Time // when every review request must be done; zero means no limit
}

// outOfTime reports too little time left to start another /review.
func (h Cloud) outOfTime() bool {
	return !h.deadline.IsZero() && time.Until(h.deadline) < limits.MinBatchTime
}

// AgentInventoryEnabled reports whether the agent inventory is sent (LEO-822). The engine finds
// this method by asking for it, so a reviewer without it sends none.
func (h Cloud) AgentInventoryEnabled() bool { return h.agentInventory }

// CheckDependencies posts one ecosystem's packages to /dependencies. Cloud only: the local
// tier has no dependency check (D6), and the engine finds this method by asking for it.
func (h Cloud) CheckDependencies(req wire.DependenciesRequest) (wire.DependenciesResponse, error) {
	return h.client.Dependencies(req)
}

// CheckDependencyBatch posts several dependency files to /dependencies in one request (LEO-792).
func (h Cloud) CheckDependencyBatch(req wire.DependenciesBatchRequest) (wire.DependenciesBatchResponse, error) {
	return h.client.DependencyBatch(req)
}

// Request-size budgets live in the limits package (limits.MaxReviewBytes —
// per /review POST; limits.MaxSingleFileBytes — single-file ceiling). The batch
// budget sits UNDER the server's ~1.5 MiB render cap (with margin for server-side
// numbering/headers) so every changed file in a batch renders in full for the model —
// no "sent but not judged" window. A change set larger than one batch spans several;
// a single file larger than the ceiling (a generated blob, never source) has its
// FullContent dropped then AddedText truncated. See the limits package.

// toWire is the one place a captured change becomes a wire file, so /review and both
// /outcome re-judges send the same fields: a re-judge that could not see the removed
// lines would judge a removed-guard finding gone when it is still there.
func toWire(c transcript.Change) wire.ChangedFile {
	return wire.ChangedFile{
		Path:          c.FilePath,
		RepoLabel:     c.RepoDir,
		AddedText:     c.AddedText,
		FullContent:   c.FullContent,
		BodyStartLine: c.BodyStartLine,
		AddedLines:    c.AddedLines,
		RemovedText:   c.RemovedText,
		RemovedAt:     c.RemovedAt,
		Deleted:       c.Deleted,
		BlobSHA:       c.BlobSHA,
		BaseBlobSHA:   c.BaseBlobSHA,
		Hunks:         c.Hunks,
	}
}

// fileBytes estimates a file's contribution to the JSON request body.
func fileBytes(f wire.ChangedFile) int {
	return len(f.Path) + len(f.AddedText) + len(f.FullContent) + len(f.RemovedText) + 64 // +64 ≈ JSON field overhead
}

// fitFile guarantees a single file's payload is ≤ limits.MaxSingleFileBytes so it can always
// be sent in some request. It first drops FullContent, then the removed lines (both only
// context), then — only if still too large — truncates AddedText as a last resort. This is the ONLY place
// reviewable text is reduced; it triggers solely for a single file past the 1 MiB
// ceiling (not hand-written source), and it is logged at WARN so it is never silent.
func fitFile(f wire.ChangedFile) wire.ChangedFile {
	if fileBytes(f) <= limits.MaxSingleFileBytes {
		return f
	}
	if f.FullContent != "" {
		f.FullContent, f.BodyStartLine = "", 0
		if fileBytes(f) <= limits.MaxSingleFileBytes {
			slog.Warn("cloud: dropped full-file context for oversized file (added lines still reviewed)", "path", f.Path)
			return f
		}
	}
	if f.RemovedText != "" {
		f.RemovedText, f.RemovedAt = "", nil
		if fileBytes(f) <= limits.MaxSingleFileBytes {
			slog.Warn("cloud: dropped removed lines for oversized file (added lines still reviewed)", "path", f.Path)
			return f
		}
	}
	const marker = "\n… [truncated: file exceeds review size limit]\n"
	keep := limits.MaxSingleFileBytes - len(f.Path) - 64 - len(marker)
	if keep < 0 {
		keep = 0
	}
	if keep < len(f.AddedText) {
		f.AddedText = f.AddedText[:keep] + marker
		slog.Warn("cloud: truncated oversized file to fit review size limit (not normal source)", "path", f.Path)
	}
	return f
}

// packReviewBatches groups files into batches whose total payload stays under budget,
// so each /review POST is under the server's body cap. Every file rides in exactly one
// batch (no file is dropped); an empty input yields a single empty batch so the
// "no changes → clean" path still issues one request.
func packReviewBatches(files []wire.ChangedFile, budget int) [][]wire.ChangedFile {
	if len(files) == 0 {
		return [][]wire.ChangedFile{nil}
	}
	var batches [][]wire.ChangedFile
	var cur []wire.ChangedFile
	curSize := 0
	for _, f := range files {
		f = fitFile(f)
		sz := fileBytes(f)
		if len(cur) > 0 && curSize+sz > budget {
			batches = append(batches, cur)
			cur, curSize = nil, 0
		}
		cur = append(cur, f)
		curSize += sz
	}
	return append(batches, cur)
}

func (h Cloud) Review(cwd string, changes []transcript.Change, meta wire.TurnMeta, proposedID string) (result engine.Result, reviewErr error) {
	var prismaDirs []string // the opt-ins that the gate went by, so the server does too
	for _, c := range changes {
		for _, dir := range c.PrismaDirs {
			if !slices.Contains(prismaDirs, dir) {
				prismaDirs = append(prismaDirs, dir)
			}
		}
	}
	started := time.Now()
	ids := []string{}
	var partialErr error // why the turn's later batches went unreviewed
	defer func() {
		if !h.measureReviews {
			return
		}
		failed := errors.Join(reviewErr, partialErr)
		receipt := wire.ReviewReceipt{ReviewIDs: ids, ElapsedMs: time.Since(started).Milliseconds(), Succeeded: failed == nil, FailureReason: receiptFailureReason(failed)}
		if err := h.client.QueueReviewReceipt(meta.Repo, receipt); err != nil {
			slog.Debug("cloud: review receipt not queued")
		}
	}()
	files := make([]wire.ChangedFile, len(changes))
	for i, c := range changes {
		files[i] = toWire(c)
	}
	// Cross-file context: resolve the in-repo helpers the changed code imports and
	// calls into (one hop, local symbols, gated) so the server can judge a sink that
	// lives one import away. Best-effort and off the critical contract — any failure
	// (no git root, unreadable file) just yields less context, never a broken review.
	var ctx []wire.ContextFile
	var prisma []prismaList
	if h.resolveImports {
		var localChanges []transcript.Change
		for _, change := range changes {
			if !change.Virtual {
				localChanges = append(localChanges, change)
			}
		}
		meta.FileDecisions = meta.FileDecisions.Clone()
		ctx = resolveContext(cwd, localChanges, meta.FileDecisions)
		if len(ctx) > 0 {
			slog.Info("cloud: resolved cross-file context", "files", len(ctx))
		}
		used := 0
		for _, cf := range ctx {
			used += len(cf.Content)
		}
		prisma = resolvePrismaContext(cwd, localChanges, limits.MaxContextTotalBytes-used, meta.FileDecisions)
	}
	// Split the changed files into request-sized batches so NO single POST exceeds the
	// server's body cap (api.maxRequestBytes). An over-cap body is rejected with 400,
	// which the client treats as a server error and FAILS OPEN — the turn goes
	// unreviewed. Batching guarantees every file is SENT in some request (each then
	// rendered up to the server's payload cap), so a normal turn — well under one
	// request — is judged in full; only a pathologically large change set is split.
	// Binaries are dropped at capture in vcs and FullContent is already per-file/
	// total-capped there; the only reduction here is a last-resort truncation of a
	// single file larger than a whole request (a generated blob) — logged below.
	batches := packReviewBatches(files, limits.MaxReviewBytes)
	prismaFor := prismaByBatch(batches, prisma)
	resp := wire.ReviewResponse{Verdict: wire.VerdictClean}
	reviewed := len(batches)
	for bi, batch := range batches {
		// Out of time: keep what the finished batches found. The first batch always runs.
		if bi != 0 && h.outOfTime() {
			reviewed, partialErr = bi, context.DeadlineExceeded
			break
		}
		var bctx []wire.ContextFile
		bmeta := meta
		if bi == 0 {
			bctx = ctx // cross-file context rides the first batch only (keeps it bounded)
		}
		// A Prisma schema rides the batch holding the change that brought it in, so
		// the judge reviewing that change is the one that sees the fields.
		bctx = append(bctx[:len(bctx):len(bctx)], prismaFor[bi]...)
		if bi != 0 {
			// Continuation batch: identity dimensions only. The turn's tokens, duration
			// and prompt were recorded on the FIRST batch's event — re-sending them
			// would double-count the agent's cost per batch (and persist the dev's
			// prompt N times). ContinuesReviewID points at the event that has them.
			bmeta.Prompt = ""
			bmeta.InputTokens, bmeta.CacheCreationTokens, bmeta.CacheReadTokens, bmeta.OutputTokens = 0, 0, 0, 0
			bmeta.DurationMs = 0
			bmeta.FileDecisions = nil     // one manifest per turn, not per batch
			bmeta.ResolvedReviewIDs = nil // the re-review link rides the FIRST batch only
			bmeta.ContinuesReviewID = resp.ReviewID
		}
		// Name every batch before dispatch so paid retries remain joinable even
		// when an attempt's response is lost. Continuations still point at the head.
		bid := proposedID
		if bi != 0 || bid == "" {
			bid = outcome.NewReviewID()
		}
		ids = append(ids, bid)
		br, err := h.client.Review(batch, bctx, bmeta, bid, prismaDirs...)
		if br.ReviewID != "" {
			// Older servers may mint their own ID. The response is authoritative.
			ids[len(ids)-1] = br.ReviewID
		}
		if err != nil && bi == 0 {
			return engine.Result{}, classifyServerErr(err)
		}
		if err != nil {
			// A later batch failed: the finished batches' findings still stand.
			reviewed, partialErr = bi, classifyServerErr(err)
			break
		}
		// The server's notice wording applies to everything composed from here on this
		// turn, clean reviews included (the first-clean notice). Nil leaves the defaults.
		if br.Messaging != nil {
			review.SetMessaging(br.Messaging)
		}
		if br.Verdict != wire.VerdictClean {
			resp.Verdict = br.Verdict
		}
		resp.Findings = append(resp.Findings, br.Findings...)
		if resp.ReviewID == "" {
			resp.ReviewID = br.ReviewID
		}
		// The pre-existing remediation directive is the SERVER's wording, and every batch
		// of one turn carries the same account policy — so take the FIRST non-empty one
		// rather than appending. Concatenating would print the instruction paragraph once
		// per batch above a single merged group.
		if resp.PreexistingDirective == "" {
			resp.PreexistingDirective = br.PreexistingDirective
		}
		// Same for the hardening-note paragraph (LEO-583): one group, one paragraph.
		if resp.HardeningDirective == "" {
			resp.HardeningDirective = br.HardeningDirective
		}
		resp.Summary = br.Summary
		// Every batch of one turn is one repository on one account, so the first hint is the hint.
		if resp.ContextHint == "" {
			resp.ContextHint = br.ContextHint
		}
		if resp.Notice == nil {
			resp.Notice = br.Notice
		}
	}
	// The server's summary describes ONE request, so a turn split across batches composes
	// its own rather than showing one batch's account as the whole turn's.
	if len(batches) != 1 {
		resp.Summary = ""
	}
	if len(batches) > 1 {
		slog.Info("cloud: review split into batches (change set exceeded request budget)",
			"batches", len(batches), "files", len(files))
	}
	var unreviewed []string
	for _, batch := range batches[reviewed:] {
		for _, f := range batch {
			unreviewed = append(unreviewed, f.Path)
		}
	}
	if len(unreviewed) > 0 {
		slog.Warn("cloud: part of the turn went unreviewed", "batches", len(batches), "reviewed_batches", reviewed,
			"files", len(files), "unreviewed_files", len(unreviewed), "err", partialErr.Error())
	}
	virtualPaths := map[string]bool{}
	for _, change := range changes {
		if change.Virtual {
			virtualPaths[change.FilePath] = true
		}
	}
	var tracked []wire.Finding
	for i := range resp.Findings {
		for path := range virtualPaths {
			if resp.Findings[i].Location == path || strings.HasPrefix(resp.Findings[i].Location, path+":") {
				resp.Findings[i].Virtual = true
				break
			}
		}
		if !resp.Findings[i].Virtual {
			tracked = append(tracked, resp.Findings[i])
		}
	}
	if len(virtualPaths) > 0 {
		resp.Summary = ""
	}

	var prompt string
	if resp.Verdict != wire.VerdictClean && len(resp.Findings) > 0 {
		prompt = review.BuildFindingsPromptWith(resp.Findings, resp.PreexistingDirective, resp.HardeningDirective)
	}

	// Cloud-tier client logging (PLUGIN-side client.log; the server keeps its own
	// review-event log). Metadata always — now including the coding-agent turn
	// metadata we send (model, repo, developer, token totals, duration); code
	// bodies — the diff we sent, the per-finding issue/fix, and the dev's prompt —
	// unless $LEOPREVENT_AUDIT opts out: logx.AuditBodies defaults ON. The dev's own
	// machine + own code, in a 0600 file capped at logx's rotation size.
	fields := []any{
		"tier", "cloud",
		"files", len(files),
		"verdict", resp.Verdict,
		"findings", len(resp.Findings),
		"rules", findingRuleIDs(resp.Findings),
		"fired", prompt != "",
		"agent_model", meta.AgentModel,
		"repo", meta.Repo,
		"agent_tokens", meta.InputTokens + meta.CacheCreationTokens + meta.CacheReadTokens + meta.OutputTokens,
		"agent_duration_ms", meta.DurationMs,
	}
	if logx.AuditBodies() {
		fields = append(fields, "diff", changesText(changes), "findings_detail", resp.Findings, "prompt", meta.Prompt)
	}
	slog.Info("cloud: server review", fields...)

	res := engine.Result{Prompt: prompt, Findings: resp.Findings, Summary: resp.Summary, ContextHint: resp.ContextHint, Notice: resp.Notice, Unreviewed: unreviewed, UnreviewedErr: partialErr}
	if prompt != "" && len(tracked) > 0 {
		var trackedFiles []wire.ChangedFile
		for _, file := range files {
			if !virtualPaths[file.Path] {
				trackedFiles = append(trackedFiles, file)
			}
		}
		res.Pending = &outcome.Pending{
			ReviewID:   resp.ReviewID,
			Repo:       meta.Repo,
			Developer:  meta.Developer,
			AgentModel: meta.AgentModel,
			Findings:   tracked,
			Before:     trackedFiles,
			Unreviewed: unreviewed,
		}
	}
	return res, nil
}

// forFixCheck leaves the changed files that a review skips out of p's flagged code and of after, the
// changed files as they are now, and counts them (wire.ForFixCheck, LEO-1381).
//
// ⚠️ EVERY FIX CHECK OF A TURN GETS ITS FILES HERE: the one at the second Stop, the one after a
// cancelled turn, a retry, the one of `leoprevent exec` and the one of the ledger. So files that an
// older plugin saved are left out too.
func forFixCheck(p outcome.Pending, after []transcript.Change) (outcome.Pending, []wire.ChangedFile, int) {
	afterFiles := make([]wire.ChangedFile, 0, len(after))
	for _, c := range after {
		if c.Virtual {
			continue
		}
		afterFiles = append(afterFiles, toWire(c))
	}
	skipped := len(p.Before) + len(afterFiles)
	p.Before, afterFiles = wire.ForFixCheck(p.Findings, p.Before, afterFiles)
	skipped -= len(p.Before) + len(afterFiles)
	if skipped > 0 {
		slog.Info("cloud: changed files not sent with the fix check, because a review skips them", "review_id", p.ReviewID, "files", skipped)
	}
	return p, afterFiles, skipped
}

// ShipOutcome POSTs the agent's reaction to a prior block to /outcome for a SYNCHRONOUS
// server-side re-judge, and returns the still-firing introduced + pre-existing findings.
// Bounded + fail-open: the client waits only up to OutcomeVerifyDeadline (then the engine
// treats it as no verdict), and at server capacity the re-judge is skipped (202, empty
// verdict); any error is returned for the engine to log and ignore.
func (h Cloud) ShipOutcome(p outcome.Pending, after []transcript.Change, agentResponse string, meta wire.TurnMeta) ([]wire.Finding, []wire.Finding, error) {
	p, afterFiles, skipped := forFixCheck(p, after)
	before, afterFiles := p.WithoutUntouched(afterFiles)
	// Prefer the final-Stop meta's model (the model that ended the turn); fall back to
	// the Pending record's if the re-parse came up empty.
	agentModel := meta.AgentModel
	if agentModel == "" {
		agentModel = p.AgentModel
	}
	// If the reply carries an assumptions block, lift it into its own field. Nothing
	// ASKS for one since LEO-113 (review.AssumptionsAsk is no longer appended to the
	// re-wake, because the ask and the answer both render in the developer's session),
	// so in practice this yields reported=false on every turn. The call stays because it
	// is what makes re-enabling the ask a one-line change, and because an agent that
	// volunteers the block should still be read rather than ignored. Parsed here rather
	// than in the engine so BOTH callers get it — the Stop hook and the headless `exec`
	// loop (clirun), which share this method and nothing above it. agentResponse itself
	// is shipped VERBATIM: it is the record of what the agent said, and editing a block
	// out of it to avoid a duplicate would make that record less faithful.
	assumptions, reported := review.ParseAssumptions(agentResponse)
	resp, err := h.client.Outcome(wire.OutcomeRequest{
		ReviewID:      p.ReviewID,
		Repo:          p.Repo,
		Developer:     p.Developer,
		Agent:         meta.Agent,
		AgentModel:    agentModel,
		Before:        before,
		After:         afterFiles,
		SkippedFiles:  &skipped,
		Findings:      p.Findings,
		AgentResponse: agentResponse,
		// The turn's own instruction, so the server's reason classifier can tell a
		// deliberate test of LeoPrevent from ordinary work — see wire.OutcomeRequest.Prompt.
		// Already sent on /review this same turn, so no new egress.
		Prompt:              meta.Prompt,
		Assumptions:         assumptions,
		AssumptionsReported: reported,
		// FULL-TURN agent token usage + wall-clock (final-Stop capture, spans the re-wake).
		InputTokens:         meta.InputTokens,
		CacheCreationTokens: meta.CacheCreationTokens,
		CacheReadTokens:     meta.CacheReadTokens,
		OutputTokens:        meta.OutputTokens,
		DurationMs:          meta.DurationMs,
		Speed:               meta.Speed,
	})
	if err != nil {
		return nil, nil, err
	}
	// IntroducedStillFiring → the in-turn "still vulnerable" notice; PreexistingStillFiring
	// → seeds the cross-turn ledger (surfaced pre-existing the dev hasn't fixed yet).
	return resp.IntroducedStillFiring, resp.PreexistingStillFiring, nil
}

// ShipResolution re-judges carried-over findings (from a prior block — pre-existing
// surfaced AND introduced declined/failed) against this turn's code, via POST /outcome
// with Resolution=true so the server records a kind:"resolution" event crediting any now
// resolved (pre-existing → PreexistingFixed, introduced → IntroducedResolved). NO agent
// token/latency meta is sent — this turn's cost is already captured by its OWN /review or
// /telemetry, and re-sending it here would double-count the agent's spend. Bounded +
// fail-open like ShipOutcome: the client waits only up to OutcomeVerifyDeadline (then no
// verdict). Returns ALL findings still firing (both classes) so the ledger keeps the
// correct open set.
func (h Cloud) ShipResolution(p outcome.Pending, after []transcript.Change, meta wire.TurnMeta) ([]wire.Finding, error) {
	p, afterFiles, skipped := forFixCheck(p, after)
	agentModel := meta.AgentModel
	if agentModel == "" {
		agentModel = p.AgentModel
	}
	resp, err := h.client.Outcome(wire.OutcomeRequest{
		ReviewID:   p.ReviewID, // the ORIGIN review that surfaced these pre-existing findings
		Resolution: true,
		Repo:       p.Repo,
		Developer:  p.Developer,
		Agent:      meta.Agent,
		AgentModel: agentModel,
		Before:     p.Before,
		After:      afterFiles,
		Findings:   p.Findings,

		SkippedFiles: &skipped,
		// Deliberately no token/duration meta — see doc comment (avoids double-counting).
	})
	if err != nil {
		return nil, err
	}
	// Both classes still open stay in the ledger; each keeps its Preexisting flag so a
	// future resolution credits it to the right bucket. Introduced first (stable order).
	stillOpen := make([]wire.Finding, 0, len(resp.IntroducedStillFiring)+len(resp.PreexistingStillFiring))
	stillOpen = append(stillOpen, resp.IntroducedStillFiring...)
	stillOpen = append(stillOpen, resp.PreexistingStillFiring...)
	return stillOpen, nil
}

// ShipReasons POSTs a REASONS-ONLY resolution: the carried findings plus this turn's own
// words, so the server can record why they are still open without re-judging anything.
//
// ⚠️ THE TURN THAT DECIDES IS RARELY THE TURN THAT BLOCKED. /outcome fires at the second
// Stop of the blocked turn, so its reply predates the developer answering — the ticket is
// usually created on the NEXT turn, which changes no flagged file and so never triggers an
// ordinary resolution. Without this the commonest shape of "ticketed" was invisible.
//
// Deliberately carries NO after-files and no token/duration meta: nothing is re-judged, and
// this turn's own cost is already recorded by its /review or /telemetry.
func (h Cloud) ShipReasons(p outcome.Pending, prompt, reply string, meta wire.TurnMeta) error {
	agentModel := meta.AgentModel
	if agentModel == "" {
		agentModel = p.AgentModel
	}
	_, err := h.client.Outcome(wire.OutcomeRequest{
		ReviewID:      p.ReviewID, // the ORIGIN review whose findings are still open
		Resolution:    true,
		ReasonsOnly:   true,
		Repo:          p.Repo,
		Developer:     p.Developer,
		Agent:         meta.Agent,
		AgentModel:    agentModel,
		Findings:      p.Findings,
		Prompt:        prompt,
		AgentResponse: reply,
	})
	// An unscored ACK is the EXPECTED answer here — nothing was judged, by design — so it is
	// not an error worth reporting to a caller that changes no state either way.
	if errors.Is(err, outcome.ErrUnscored) {
		return nil
	}
	return err
}

// ShipTelemetry reports a NO-REVIEW turn's metadata to /telemetry so per-prompt
// cost/latency analytics covers every cloud turn, not just reviewed ones. The
// BODIES are dropped before sending — the dev's prompt AND the agent's reply
// (AgentNote) — so telemetry carries only the dimensions: model, repo, developer,
// tokens, duration (minimal egress; the server records no body fields for
// telemetry anyway). Fail-open: the server 202s
// and the apiclient uses a short timeout, so this never delays the developer; any
// error is returned for the engine to log and ignore.
func (h Cloud) ShipTelemetry(meta wire.TurnMeta, reason string, changedFiles int) error {
	meta.Prompt = ""    // never egress the dev's prompt on a no-review turn (opt-in only, future)
	meta.AgentNote = "" // ditto the agent's reply — a body, not a dimension (the metadata-only contract)
	req := wire.TelemetryRequest{Meta: meta, Reason: reason, ChangedFiles: changedFiles}

	// Cloud-tier client logging (PLUGIN-side client.log). All metadata — there is no
	// body to gate here (the prompt is dropped above; no code is sent on a no-review
	// turn), so this logs unconditionally.
	slog.Info("cloud: telemetry",
		"reason", reason,
		"changed_files", changedFiles,
		"agent_model", meta.AgentModel,
		"repo", meta.Repo,
		"agent_tokens", meta.InputTokens+meta.CacheCreationTokens+meta.CacheReadTokens+meta.OutputTokens,
		"agent_duration_ms", meta.DurationMs,
	)
	return h.client.Telemetry(req)
}

// ShipInventory posts one installation snapshot of the coding agent to /inventory (LEO-822).
// Names, versions, hosts and hashes plus the few fields that say which installation it is:
// never a prompt or code. Fail-open like ShipTelemetry: a short timeout, no retry, and any error
// is returned for the engine to log and ignore.
func (h Cloud) ShipInventory(req wire.InventoryRequest) error {
	// Cloud-tier client logging (PLUGIN-side client.log). All metadata, so it logs unconditionally.
	slog.Info("cloud: inventory", "agent", req.Agent, "agent_version", req.AgentVersion, "repo", req.Repo)
	return h.client.Inventory(req)
}

// PolicyCheck asks the server whether the repository is excluded from review
// (policycheck.Checker, which the engine runs before a turn sends anything). See policycheck.API
// for how a 404, another 4xx and a failure read.
func (h Cloud) PolicyCheck(repo string) (policycheck.Answer, error) {
	return policycheck.API{Client: h.client}.PolicyCheck(repo)
}

func receiptFailureReason(err error) string {
	if err == nil {
		return ""
	}
	var se *apiclient.StatusError
	if errors.As(err, &se) {
		switch {
		case se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden:
			return "unauthorized"
		case se.Status == http.StatusPaymentRequired:
			return "payment_required"
		case se.Status == http.StatusConflict:
			return "policy_or_seat"
		case se.Status == http.StatusTooManyRequests:
			return "rate_limited"
		case se.Status >= 500:
			return "server_error"
		default:
			return "request_rejected"
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return "timed_out"
	}
	var skip *review.SkipError
	if errors.As(err, &skip) && skip.Reason == review.SkipUnreachable {
		return "unreachable"
	}
	return "unknown"
}

// classifyServerErr maps an apiclient error into a review.SkipError carrying the
// developer-facing reason, so the engine can surface a non-blocking skip notice
// (and still fail open) without importing apiclient. A reached-but-non-200 reply
// is a StatusError: 401/403 → the license is bad/unentitled; any other status →
// the server faulted. A deadline/timeout → the server was likely reachable but too
// slow (timed_out, distinct so the dev knows the review timed out, not that the
// server is down). Everything else (transport / decode) → unreachable.
func classifyServerErr(err error) error {
	var se *apiclient.StatusError
	if errors.As(err, &se) {
		reason := review.SkipServerError
		if se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden {
			reason = review.SkipUnauthorized
		}
		return &review.SkipError{
			Reason: reason, Err: err, Notice: se.Notice,
			KeepKey: se.RetryWithNewKey != nil && !*se.RetryWithNewKey,
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return &review.SkipError{Reason: review.SkipTimedOut, Err: err}
	}
	return &review.SkipError{Reason: review.SkipUnreachable, Err: err}
}

// isTimeout reports whether err is (or wraps) a network timeout (e.g. an i/o
// timeout from the HTTP transport), so a slow server surfaces as timed_out.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// findingRuleIDs lists the rule IDs in a finding set (metadata for client logs).
func findingRuleIDs(fs []wire.Finding) []string {
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.Rule
	}
	return ids
}

// changesText joins the changed files into a single body blob (client-log audit
// only; gated by logx.AuditBodies).
func changesText(changes []transcript.Change) string {
	var b strings.Builder
	for _, c := range changes {
		fmt.Fprintf(&b, "### %s\n%s\n\n", c.FilePath, c.AddedText)
	}
	return b.String()
}

// resolveContext resolves the one-hop imported helpers the changed code calls into,
// for EVERY repository the turn touched, each against ITS OWN root.
//
// ⚠️ THE PER-REPOSITORY ROOT IS WHAT MAKES CONTEXT WORK AT ALL IN A WORKSPACE. An
// import resolves relative to the project it was written in, so anchoring on the
// workspace folder reads paths against the wrong base and builds the index over the
// wrong tree.
//
// MEASURED, because an earlier version of this comment claimed more than was true: the
// workspace-anchored variant returns NO context rather than a SIBLING project's file,
// for both a path-based language (Python) and an index-based one (Go) — see
// context_test.go. So this is a quality property, not the cross-project egress bug it
// was first described as. The sibling tests stay anyway: they cost nothing and they
// are what would catch a future resolver that does reach across.
//
// ⚠️ AND THE BYTE BUDGET IS SHARED ACROSS REPOSITORIES. imports.Resolve enforces
// limits.MaxContextTotalBytes per CALL, so resolving per repo would otherwise permit
// N times the cap — the same multiplication the changed-file budget already avoids.
// Trimming here keeps one turn's context bounded however many projects it spans.
//
// Paths come back relative to the repository they were resolved in, so they are
// re-qualified with its directory to match the changed files the judge sees them
// beside. Best-effort throughout: a repo whose root cannot be resolved contributes
// nothing rather than failing the review.
func resolveContext(cwd string, changes []transcript.Change, decisions ...*wire.FileDecisions) []wire.ContextFile {
	if len(changes) == 0 {
		return nil
	}
	var out []wire.ContextFile
	total := 0
	for _, g := range repoGroups(cwd, changes) {
		rel, root := g.label, g.root
		// The resolver takes its own Change (it lives outside client/internal now, so it
		// cannot name transcript's); the fields are identical, so this is a straight copy.
		ics := make([]imports.Change, 0, len(g.changes))
		for _, c := range g.changes {
			src := c.FullContent
			if c.ImportSource != "" {
				src = c.ImportSource
			}
			ics = append(ics, imports.Change{
				FilePath:    c.FilePath,
				AddedText:   c.AddedText,
				FullContent: src,
				AddedLines:  c.AddedLines,
			})
		}
		report := func(p, reason string) {
			if rel != "" {
				p = rel + "/" + p
			}
			if len(decisions) > 0 && reason != "sent" {
				decisions[0].Add("context", p, reason)
			}
		}
		resolved := withoutExcludedContext(imports.Resolve(root, ics, report), g.excluded, report)
		for ci, cf := range resolved {
			if total+len(cf.Content) > limits.MaxContextTotalBytes {
				slog.Info("cloud: cross-file context budget reached — later repos contribute less",
					"repo", rel, "files_so_far", len(out))
				for _, omitted := range resolved[ci:] {
					report(omitted.Path, "context_budget")
				}
				return out
			}
			total += len(cf.Content)
			if rel != "" {
				cf.Path = rel + "/" + cf.Path
			}
			if len(decisions) > 0 {
				decisions[0].Add("context", cf.Path, "sent")
			}
			out = append(out, cf)
		}
	}
	return out
}

// repoGroup is one repository's share of a turn's local changes, paths relative to
// its root.
type repoGroup struct {
	label    string // the repository label ("" for the working directory's own)
	root     string
	excluded []string
	changes  []transcript.Change
}

// repoGroups groups changes by repository label in first-seen order, strips the label
// prefix (the resolvers read paths relative to the root they are given) and resolves
// each root, leaving out a repository whose root cannot be resolved.
//
// ⚠️ THE ROOT COMES OFF THE CHANGE (Change.RepoRoot), NOT FROM cwd/label. A label is
// a BASENAME — a repository discovered at PreToolUse can live anywhere on the
// filesystem — so joining it onto cwd resolves nothing for a repo outside cwd and,
// where cwd holds a same-named project, resolves the WRONG one and egresses that
// project's code as context. See the note on Change.RepoRoot.
func repoGroups(cwd string, changes []transcript.Change) []repoGroup {
	var groups []repoGroup
	at := map[string]int{}
	for _, c := range changes {
		i, seen := at[c.RepoDir]
		if !seen {
			i = len(groups)
			at[c.RepoDir] = i
			groups = append(groups, repoGroup{label: c.RepoDir, root: c.RepoRoot, excluded: c.ExcludedPaths})
		}
		local := c
		if c.RepoDir != "" {
			local.FilePath = strings.TrimPrefix(c.FilePath, c.RepoDir+"/")
		}
		groups[i].changes = append(groups[i].changes, local)
	}
	out := groups[:0]
	for _, g := range groups {
		// No recorded root means the transcript fallback (no git), where cwd is the
		// only directory there is — the behaviour that path always had. Labelled but
		// rootless: nothing honest to resolve against.
		dir := g.root
		if dir == "" {
			if g.label != "" {
				continue
			}
			dir = cwd
		}
		if g.root = vcs.RepoRoot(dir); g.root != "" {
			out = append(out, g)
		}
	}
	return out
}

// prismaList is one package's Prisma schemas and the changed files, by repository
// label and wire path, whose batches carry them.
type prismaList struct {
	files    []wire.ContextFile
	triggers []repoPath
}

type repoPath struct{ label, path string }

// prismaByBatch assigns each package's Prisma schemas to every batch holding one
// of its changes, and to no other. Each batch is its own request, bounded on its
// own.
func prismaByBatch(batches [][]wire.ChangedFile, prisma []prismaList) [][]wire.ContextFile {
	out := make([][]wire.ContextFile, len(batches))
	at := map[repoPath]int{}
	for bi, batch := range batches {
		for _, f := range batch {
			k := repoPath{f.RepoLabel, f.Path}
			if _, seen := at[k]; !seen {
				at[k] = bi
			}
		}
	}
	for _, pl := range prisma {
		placed := map[int]bool{}
		for _, t := range pl.triggers {
			if bi, ok := at[t]; ok && !placed[bi] {
				placed[bi] = true
				out[bi] = append(out[bi], pl.files...)
			}
		}
	}
	return out
}

// resolvePrismaContext finds the Prisma schemas for each repository's changed
// JS/TS files (imports.PrismaContext), spending only the budget the imported helpers
// left, with the organisation's excluded paths applied before any file is read.
func resolvePrismaContext(cwd string, changes []transcript.Change, budget int, decisions ...*wire.FileDecisions) []prismaList {
	b := imports.NewPrismaBudget(budget) // one turn, one allowance, across repositories
	var out []prismaList
	for _, g := range repoGroups(cwd, changes) {
		if b.Send <= 0 {
			break
		}
		label := g.label
		qualify := func(p string) string {
			if label != "" {
				return label + "/" + p
			}
			return p
		}
		report := func(p, reason string) {
			if len(decisions) > 0 && reason != "sent" {
				decisions[0].Add("context", qualify(p), reason)
			}
		}
		patterns := g.excluded
		excluded := func(p string) bool {
			_, ok := pathgate.ExcludedPath(patterns, p)
			return ok
		}
		ics := make([]imports.Change, 0, len(g.changes))
		for _, c := range g.changes {
			ics = append(ics, imports.Change{FilePath: c.FilePath, AddedText: c.AddedText, FullContent: c.FullContent})
		}
		for _, pkg := range imports.PrismaContext(g.root, ics, b, excluded, report) {
			var pl prismaList
			for _, cf := range pkg.Schemas {
				cf.Path = qualify(cf.Path)
				if len(decisions) > 0 {
					decisions[0].Add("context", cf.Path, "sent")
				}
				pl.files = append(pl.files, cf)
			}
			for _, t := range pkg.Triggers {
				pl.triggers = append(pl.triggers, repoPath{label, qualify(t)})
			}
			out = append(out, pl)
		}
	}
	return out
}

func withoutExcludedContext(files []wire.ContextFile,
	patterns []string,
	report func(string, string)) []wire.ContextFile {
	if len(patterns) == 0 {
		return files
	}
	kept := files[:0:0]
	for _, cf := range files {
		if _, ok := pathgate.ExcludedPath(patterns, cf.Path); ok {
			report(cf.Path, "excluded_path")
			continue
		}
		kept = append(kept, cf)
	}
	if n := len(files) - len(kept); n > 0 {
		slog.Info("cloud: imported context not sent: organisation excluded paths", "excluded", n)
	}
	return kept
}
