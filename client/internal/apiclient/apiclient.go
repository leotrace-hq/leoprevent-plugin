// Package apiclient calls the leoprevent server endpoints (/review, /rules).
// Both calls sit on the Stop-hook hot path, so they carry timeouts; any
// transport or status error surfaces to the engine, which fails open.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/buildinfo"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/update"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// The request-side header we stamp is wire.ClientVersionHeader — shared with the
// server, which reads it when a body fails to decode. latestVersionHeader is what the
// server stamps back on every response — the latest client version it knows about —
// which drives the one-time update nag (see internal/update).
const latestVersionHeader = "X-LeoPrevent-Latest-Version"

// noteLatest records the latest-version header the server advertised, if any, and the
// server-authored update wording that goes with it (wire.UpdateHowHeader).
// Best-effort: it feeds the nag shown on the next UserPromptSubmit, never this call.
func noteLatest(resp *http.Response) {
	if v := resp.Header.Get(latestVersionHeader); v != "" {
		update.RecordLatest(v)
	}
	if v := resp.Header.Get(wire.UpdateHowHeader); v != "" {
		update.RecordHow(v)
	}
}

// Client talks to one server base URL.
type Client struct {
	baseURL    string
	licenseKey string
	http       *http.Client
	deadline   time.Time
}

// SetDeadline ends every review and re-check request by t, whatever its own timeout: the
// agent kills the hook soon after, and a killed hook prints nothing. Zero means no deadline.
func (c *Client) SetDeadline(t time.Time) { c.deadline = t }

// requestContext is timeout from now, or the client's deadline when that comes first.
func (c *Client) requestContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	end := time.Now().Add(timeout)
	if !c.deadline.IsZero() && c.deadline.Before(end) {
		end = c.deadline
	}
	return context.WithDeadline(context.Background(), end)
}

// New builds a client for the given base URL (trailing slash trimmed). licenseKey
// is the customer credential sent as a Bearer token on every request; an empty key
// sends no Authorization header (the server then rejects when auth is enabled, and
// the engine fails open).
func New(baseURL, licenseKey string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		licenseKey: licenseKey,
		http:       &http.Client{},
	}
}

// StatusError is returned when the server is reached but replies with a non-200
// status. It carries the code so callers can classify the failure (401/403 = the
// license is missing/invalid/unentitled, 5xx = a server fault) for a precise
// developer-facing skip notice — without string-matching the error message.
// Transport failures (server down, DNS, timeout) are NOT StatusError; they surface
// as the wrapped net error from http.Client.Do.
type StatusError struct {
	Notice          *wire.ServerNotice
	RetryWithNewKey *bool
	// Retryable is the server's wire.ErrorResponse.Retryable: false marks a 5xx the server
	// already recovered from as far as it can (LEO-418), so post() does not replay it. Nil
	// when the server did not say (older servers), which keeps the 429/5xx retry.
	Retryable *bool
	Path      string
	Status    int
	// Body is a bounded snippet of the server's response, the ONLY place it says WHY
	// it refused the call ("invalid request body: json: unknown field \"os\""). It used
	// to be closed unread, so a rejected payload surfaced on both sides as a bare
	// "status 400" and the cause had to be reverse-engineered by capturing a live
	// request and bisecting its fields. Empty when unreadable or absent.
	Body string
}

func (e *StatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("apiclient: POST %s: status %d", e.Path, e.Status)
	}
	return fmt.Sprintf("apiclient: POST %s: status %d: %s", e.Path, e.Status, e.Body)
}

// maxErrBodySnippet bounds what we keep of an error body: plenty for a server error
// string, never enough for an upstream proxy's HTML error page to flood the hook log.
const maxErrBodySnippet = 512

// errBodySnippet reads a bounded, single-line snippet of a non-2xx response body. It
// does not close the body — the caller owns that, as before.
func errBodySnippet(resp *http.Response) string {
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxErrBodySnippet))
	if err != nil {
		return ""
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

// reviewTimeout is limits.ClientReviewDeadline — it exceeds the server's
// worst-case select+judge sum so a slow judge can't make the CLIENT cancel mid-call
// and silently skip the review, and stays under the 600s Stop-hook timeout so the
// hook fails open last. The ordering invariant is documented on the limits package.
const reviewTimeout = limits.ClientReviewDeadline

// enrollTimeout is short for the same reason the review deadline is generous: enrolment does no
// model work, just a handful of indexed writes, and it sits on the developer's Stop path. A slow
// enrolment must cost the turn its review rather than the developer's patience.
const enrollTimeout = 10 * time.Second

// outcomeTimeout bounds the SYNCHRONOUS /outcome re-verify at the post-fix Stop: the
// server re-judges the agent's fix and returns the verdict so the client can warn the
// developer in-turn. The dev DOES wait here — but only on a blocked-and-fixed turn,
// and only up to this deadline, past which the client fails open (allow the stop, no
// notice). Sized at limits.OutcomeVerifyDeadline (< the Stop-hook timeout).
const outcomeTimeout = limits.OutcomeVerifyDeadline

// telemetryTimeout matches outcomeTimeout: /telemetry is fire-and-forget on a
// no-review Stop where the developer must NOT wait. The server just appends one
// audit record and 202s. Slow/unreachable → timeout → engine logs and ignores.
const telemetryTimeout = 5 * time.Second

// dependenciesTimeout bounds one POST /dependencies on the Stop path. The server answers from
// its own advisory copy within its own 10-second lookup budget; the client gives up sooner, since
// the developer waits on it, and the caller fails open.
const dependenciesTimeout = 5 * time.Second

// Dependencies posts one ecosystem's packages to /dependencies (cloud tier, D57) and returns
// each one's state and the server's notice wording. Package names and versions only, never
// code. Not called unless the dependency check is switched on (see internal/depcheck).
const sweepPlanTimeout = 60 * time.Second

// SweepPlan, Sweep and SweepNotice are the backlog sweep's routes for one scanner, named by its
// route prefix ("aikido", "snyk").
func (c *Client) SweepPlan(scanner string,
	req wire.SweepPlanRequest) (wire.SweepPlanResponse, error) {
	var out wire.SweepPlanResponse
	err := c.post("/"+scanner+"/sweep/plan", sweepPlanTimeout, req, &out)
	return out, err
}

func (c *Client) Sweep(scanner string,
	req wire.SweepRequest) (wire.SweepResponse, error) {
	var out wire.SweepResponse
	err := c.post("/"+scanner+"/sweep", reviewTimeout, req, &out)
	return out, err
}

func (c *Client) SweepDependencies(scanner string,
	req wire.SweepDependenciesRequest) (wire.SweepResponse, error) {
	var out wire.SweepResponse
	err := c.post("/"+scanner+"/sweep/dependencies", sweepPlanTimeout, req, &out)
	return out, err
}

func (c *Client) SweepDependencyResolve(scanner string,
	req wire.SweepDependencyResolveRequest) (wire.SweepDependencyResolveResponse, error) {
	var out wire.SweepDependencyResolveResponse
	err := c.post("/"+scanner+"/sweep/dependencies/resolve", sweepPlanTimeout, req, &out)
	return out, err
}

// policyCheckTimeout bounds POST /policy/check, its 429/5xx retries included (they share the one
// deadline). It runs before every uncached turn's first request, so it is short: a server that
// can't answer in time means "can't check", which skips the turn only for a license known to
// exclude something and otherwise lets it proceed (internal/policycheck).
const policyCheckTimeout = 2 * time.Second

// PolicyCheck asks whether the repository is excluded from review (docs/enterprise.md). It sends
// the repository name and nothing else.
func (c *Client) PolicyCheck(req wire.PolicyCheckRequest) (wire.PolicyCheckResponse, error) {
	var out wire.PolicyCheckResponse
	err := c.post("/policy/check", policyCheckTimeout, req, &out)
	return out, err
}

func (c *Client) Dependencies(req wire.DependenciesRequest) (wire.DependenciesResponse, error) {
	var out wire.DependenciesResponse
	err := c.post("/dependencies", dependenciesTimeout, req, &out)
	return out, err
}

// DependencyBatch posts several dependency files to /dependencies in one request (LEO-792),
// within the same timeout as one file: a batch of 10 is one lookup per ecosystem on the server.
// A server older than batches answers 400 (unknown field "files"), which the caller falls back from.
func (c *Client) DependencyBatch(req wire.DependenciesBatchRequest) (wire.DependenciesBatchResponse, error) {
	var out wire.DependenciesBatchResponse
	err := c.post("/dependencies", dependenciesTimeout, req, &out)
	return out, err
}

// Review posts the changed code (+ optional cross-file imported context + the
// coding agent's turn metadata) to /review (cloud tier) and returns the verdict and
// findings. Rules never come back — only findings.
func (c *Client) Review(changes []wire.ChangedFile, context []wire.ContextFile, meta wire.TurnMeta, proposedID string, prismaDirs ...string) (wire.ReviewResponse, error) {
	var out wire.ReviewResponse
	err := c.post("/review", reviewTimeout, wire.ReviewRequest{Changes: changes, Context: context, Meta: meta, ReviewID: proposedID, SupabasePrismaMigrations: prismaDirs}, &out)
	return out, err
}

// Enroll exchanges an organisation enrolment token for this machine's own per-user license key.
//
// ⚠️ IT DOES NOT USE c.licenseKey, AND THAT IS THE WHOLE POINT: this is the call a machine makes
// when it has no license key yet, so the Authorization header carries the ENROLMENT token instead.
// A client built with an empty license key can still make this one call.
//
// Bounded by enrollTimeout and returns a plain error on any non-200, so the caller can fail open
// the way the rest of this client does: an enrolment that does not work costs a turn its review,
// never the developer's session.
func (c *Client) Enroll(token string, req wire.EnrollRequest) (wire.EnrollResponse, error) {
	var out wire.EnrollResponse
	payload, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), enrollTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/enroll", bytes.NewReader(payload))
	if err != nil {
		return out, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return out, fmt.Errorf("apiclient: POST /enroll: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// The body is deliberately uninformative — the server answers every refusal identically —
		// so there is nothing to unpack: the status is the whole answer.
		return out, fmt.Errorf("apiclient: POST /enroll: status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, fmt.Errorf("apiclient: POST /enroll: decode: %w", err)
	}
	if out.LicenseKey == "" {
		return out, fmt.Errorf("apiclient: POST /enroll: the response carried no key")
	}
	return out, nil
}

// withoutSecretFiles drops every secret file from a fix check. Nothing captures one now, but a fix
// check can wait on disk, holding files that an older version of the plugin did not know as secret
// (LEO-1379), and it is sent by the version running then.
func withoutSecretFiles(files []wire.ChangedFile) []wire.ChangedFile {
	return slices.DeleteFunc(slices.Clone(files), func(f wire.ChangedFile) bool { return pathgate.IsSecretPath(f.Path) })
}

// Outcome posts the agent's fix to /outcome and waits for the SYNCHRONOUS re-verify
// (bounded by outcomeTimeout = OutcomeVerifyDeadline; fail-open past it). The server
// re-judges and returns the introduced findings still firing, so the caller can warn
// the developer in-turn. A response the server did NOT actually re-judge — the 202
// capacity skip, or a 200 whose Scored flag is false (nil model / rules missing /
// re-judge failure) — surfaces as an error wrapping outcome.ErrUnscored: its EMPTY
// still-firing lists mean "no verdict", and returning them with a nil error is
// indistinguishable from a genuinely clean re-judge (the caller would falsely credit
// every carried finding as resolved). Any transport error is returned for the engine
// to log + fail open.
func (c *Client) Outcome(req wire.OutcomeRequest) (wire.OutcomeResponse, error) {
	var out wire.OutcomeResponse
	if slices.ContainsFunc(req.Findings, func(f wire.Finding) bool {
		return pathgate.IsSecretPath(wire.ParseLocation(f.Location).Path)
	}) {
		// Its text, and the agent's reply about it, can quote the secret (see withoutSecretFiles).
		return out, fmt.Errorf("apiclient: POST /outcome: %w: %w", outcome.ErrNotSent, outcome.ErrUnscored)
	}
	req.Before, req.After = withoutSecretFiles(req.Before), withoutSecretFiles(req.After)
	payload, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	ctx, cancel := c.requestContext(outcomeTimeout)
	defer cancel()

	// A fix check lost on OUR side drops a real catch from the customer's figures (LEO-496),
	// so the failures a moment's wait can cure are retried inside the same deadline, as
	// post() does for /review: a network blip, 429, 5xx, and the 202 capacity skip (the
	// server holds a slot for the whole re-judge, so one frees up within seconds). What is
	// still transient after the last try is marked outcome.ErrTransient, which the engine
	// keeps so a later Stop can deliver it. Our own deadline is never retried: it is spent.
	var lastErr error
	for attempt := 0; ; attempt++ {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/outcome", bytes.NewReader(payload))
		if err != nil {
			return out, err
		}
		httpReq.Header.Set("content-type", "application/json")
		httpReq.Header.Set(wire.ClientVersionHeader, buildinfo.Version)
		if c.licenseKey != "" {
			httpReq.Header.Set("Authorization", "Bearer "+c.licenseKey)
		}
		resp, err := c.doWithReceipts(httpReq)
		switch {
		case err != nil:
			if ctx.Err() != nil && !c.deadline.IsZero() && !time.Now().Before(c.deadline) {
				// The hook ran out of time, not this request: a later Stop can deliver it.
				return out, fmt.Errorf("apiclient: POST /outcome: %w: %w", outcome.ErrTransient, err)
			}
			if ctx.Err() != nil {
				return out, fmt.Errorf("apiclient: POST /outcome: %w", err)
			}
			lastErr = fmt.Errorf("apiclient: POST /outcome: %w: %w", outcome.ErrTransient, err)
		case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted:
			noteLatest(resp)
			out = wire.OutcomeResponse{}
			_ = json.NewDecoder(resp.Body).Decode(&out) // verdict; empty on a 202/skip
			resp.Body.Close()
			if out.Scored {
				return out, nil
			}
			// No verdict was produced (capacity skip, re-judge failure, garbled body — or
			// an old server that predates the flag). Distinct sentinel so callers can tell
			// "re-judged and clean" from "never judged" via errors.Is. Only the 202 is
			// worth asking again: an unscored 200 is the server's settled answer.
			if resp.StatusCode != http.StatusAccepted {
				return out, fmt.Errorf("apiclient: POST /outcome: %w", outcome.ErrUnscored)
			}
			lastErr = fmt.Errorf("apiclient: POST /outcome: %w: %w", outcome.ErrUnscored, outcome.ErrTransient)
		default:
			retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
			snippet := errBodySnippet(resp)
			resp.Body.Close()
			if !retryable {
				return out, fmt.Errorf("apiclient: POST /outcome: status %d: %s", resp.StatusCode, snippet)
			}
			lastErr = fmt.Errorf("apiclient: POST /outcome: %w: status %d: %s", outcome.ErrTransient, resp.StatusCode, snippet)
		}

		if attempt >= len(postBackoffs) {
			return out, lastErr
		}
		select {
		case <-time.After(postBackoffs[attempt]):
		case <-ctx.Done():
			return out, lastErr
		}
	}
}

// Telemetry posts the coding agent's turn metadata for a NO-REVIEW turn to
// /telemetry (cloud tier). Like Outcome it is fire-and-forget: the server appends
// one audit record and replies 202, so we only wait for the enqueue, never for any
// processing. The body is discarded; only delivery matters. Any error is returned
// for the engine to log and ignore — telemetry never traps the developer.
func (c *Client) Telemetry(req wire.TelemetryRequest) error {
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), telemetryTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/telemetry", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("content-type", "application/json")
	httpReq.Header.Set(wire.ClientVersionHeader, buildinfo.Version)
	if c.licenseKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.licenseKey)
	}
	resp, err := c.doWithReceipts(httpReq)
	if err != nil {
		return fmt.Errorf("apiclient: POST /telemetry: %w", err)
	}
	defer resp.Body.Close()
	noteLatest(resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("apiclient: POST /telemetry: status %d: %s", resp.StatusCode, errBodySnippet(resp))
	}
	return nil
}

// Inventory posts one installation snapshot of the coding agent to /inventory (cloud tier,
// LEO-822). Like Telemetry it is fire-and-forget: the server appends one audit record and
// replies 202, so this waits only for that, on the same short timeout, and is never retried. Any
// error is returned for the engine to log and ignore: the inventory never traps the developer.
//
// ⚠️ SAFE TO CALL WHILE ANOTHER REQUEST IS IN FLIGHT, AND IT HAS TO STAY THAT WAY. The engine
// sends it beside the review request, from a second goroutine. So it carries nothing but itself:
// no queued review receipts (doWithReceipts hands the same batch to every request that asks, and
// two at once would both send it) and no update check (noteLatest writes a file).
func (c *Client) Inventory(req wire.InventoryRequest) error {
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), telemetryTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/inventory", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("content-type", "application/json")
	httpReq.Header.Set(wire.ClientVersionHeader, buildinfo.Version)
	if c.licenseKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.licenseKey)
	}
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return fmt.Errorf("apiclient: POST /inventory: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("apiclient: POST /inventory: status %d: %s", resp.StatusCode, errBodySnippet(resp))
	}
	return nil
}

// postBackoffs are the waits between transient-failure retries (3 attempts total).
// Short and few by design: every retry holds the developer's Stop hook, so the sum
// must stay a small fraction of the call's deadline. Var, not const, so tests can
// shrink them.
var postBackoffs = []time.Duration{time.Second, 3 * time.Second}

func (c *Client) post(path string, timeout time.Duration, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	ctx, cancel := c.requestContext(timeout)
	defer cancel()

	// TRANSIENT failures — a network blip, 429, or 5xx — are retried with short
	// backoff inside the SAME deadline. Before this, a single dropped connection
	// meant the whole review silently failed open (an unreviewed turn): the Tasos
	// 20_ run recorded 41 network + 5 rate-limit + 2 server errors, all instant
	// fail-opens a 1s retry would likely have recovered. Non-retryable statuses
	// (401/403/4xx) still return immediately — retrying can't fix a bad license.
	var lastErr error
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set(wire.ClientVersionHeader, buildinfo.Version)
		if c.licenseKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.licenseKey)
		}

		resp, err := c.doWithReceipts(req)
		switch {
		case err != nil:
			lastErr = fmt.Errorf("apiclient: POST %s: %w", path, err)
			if ctx.Err() != nil {
				return lastErr // deadline spent — a retry can only time out again
			}
		case resp.StatusCode == http.StatusOK:
			defer resp.Body.Close()
			noteLatest(resp)
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				return fmt.Errorf("apiclient: decode %s: %w", path, err)
			}
			return nil
		default:
			// Snapshot the body BEFORE closing — it carries the server's reason.
			se := statusError(path, resp)
			lastErr = se
			resp.Body.Close()
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return lastErr
			}
			// A failure the server marks as settled (LEO-418: the judge cut off at max_tokens
			// even after the server's own condensed retry) fails the same way on an identical
			// body, so a replay only holds the developer's Stop until our deadline runs out.
			if se.Retryable != nil && !*se.Retryable {
				return lastErr
			}
		}

		if attempt >= len(postBackoffs) {
			return lastErr
		}
		select {
		case <-time.After(postBackoffs[attempt]):
		case <-ctx.Done():
			return lastErr
		}
	}
}

const sweepNoticeTimeout = 10 * time.Second

func (c *Client) SweepNotice(scanner string,
	req wire.SweepNoticeRequest) (wire.SweepNoticeResponse, error) {
	var out wire.SweepNoticeResponse
	err := c.post("/"+scanner+"/sweep/notice", sweepNoticeTimeout, req, &out)
	return out, err
}
