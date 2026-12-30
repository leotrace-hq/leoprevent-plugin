package engine

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/notify"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/policycheck"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// turnRepos names every repository this turn would send something about: each changed one, and cwd's
// own, which the dependency scan reads, unless every change is in a repository outside it. "" stands for a repository with no remote (or a folder that isn't one),
// which the server never excludes.
func turnRepos(cwd string, changes []transcript.Change) []string {
	seen := map[string]bool{}
	var out []string
	add := func(r string) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	if len(changes) == 0 || slices.ContainsFunc(changes, func(c transcript.Change) bool { return c.RepoDir == "" }) {
		add(vcs.RepoOrigin(cwd))
	}
	asked := map[string]bool{}
	for _, c := range changes {
		// By root too: the agent can end its turn in another folder than it started in.
		if root := changeRoot(cwd, c); !asked[root] {
			asked[root] = true
			add(vcs.RepoOrigin(root))
		}
	}
	sort.Strings(out)
	return out
}

// policyGate runs the organisation's exclusion check before anything for this turn is sent
// (docs/enterprise.md § Policies on reviews). It reports true when the turn must send nothing:
// a repository it touches is excluded, or the check couldn't be made for a license known to
// exclude something. Then it shows a non-blocking notice once per session and the stop proceeds
// (fail-open: never a block). A failed check for any other license lets the turn proceed. A
// reviewer with no check (none today but the cloud tier has one) never skips.
func policyGate(t stopTurn, stdout io.Writer) (pathExclusions, bool) {
	pc, ok := t.r.(policycheck.Checker)
	if !ok {
		return nil, false
	}
	res := policycheck.Check(pc, licenseKey(), turnRepos(t.ev.Cwd, t.changes), t.now)
	if !res.Skip {
		if res.Unchecked != "" {
			t.log.Warn("policy check failed; no known exclusions, so the turn proceeds", "repo", res.Repo, "reason", res.Unchecked)
		}
		return res.ExcludedPaths, false
	}
	t.log.Warn("turn not sent: organisation review policy", "notice", res.NoticeID, "repo", res.Repo, "reason", res.Reason)
	if !notify.FirstThisSession(t.ev.SessionID, res.NoticeID) {
		return nil, true
	}
	if out, err := t.a.DeliverNotice(res.Notice); err == nil {
		fmt.Fprint(stdout, string(out))
	}
	return nil, true
}

// WithoutExcluded leaves out of changes what the organisation excludes from review, for a sender that no
// policyGate precedes. An error means that nothing may be sent, and its text is the notice that says why: a
// repository is excluded, or the check couldn't be made for a license known to exclude something.
func WithoutExcluded(r Reviewer, cwd string, usedGit bool, changes []transcript.Change, log *slog.Logger, what string) ([]transcript.Change, error) {
	pc, ok := r.(policycheck.Checker)
	if !ok {
		return changes, nil
	}
	res := policycheck.Check(pc, licenseKey(), turnRepos(cwd, changes), time.Now())
	if res.Skip {
		log.Warn("changed files not sent: organisation review policy", "for", what, "notice", res.NoticeID, "repo", res.Repo, "reason", res.Reason)
		return nil, errors.New(res.Notice)
	}
	if res.Unchecked != "" {
		log.Warn("policy check failed; no known exclusions, so the files are sent", "for", what, "repo", res.Repo, "reason", res.Unchecked)
	}
	return pathExclusions(res.ExcludedPaths).drop(cwd, usedGit, changes, log, what), nil
}

// PendingWithoutExcluded is an earlier review's record without what the organisation excludes by now: the
// files, and then every finding that isn't in a file that is left: the server would judge it without its code
// and call it fixed. changes are the ones that review was made of. It reports false when nothing is left.
func PendingWithoutExcluded(r Reviewer, cwd string, usedGit bool, p outcome.Pending, changes []transcript.Change, log *slog.Logger, what string) (outcome.Pending, bool, error) {
	allowed, err := WithoutExcluded(r, cwd, usedGit, changes, log, what)
	if err != nil {
		return p, false, err
	}
	byPath := map[string]transcript.Change{}
	for _, c := range allowed {
		byPath[c.FilePath] = c
	}
	var before []wire.ChangedFile
	left := map[string]bool{}
	for _, f := range p.Before {
		c, ok := byPath[f.Path]
		if !ok {
			continue
		}
		left[f.Path] = true
		if c.RemovedHidden {
			f.RemovedText, f.RemovedAt, f.BaseBlobSHA, f.Hunks = "", nil, "", nil
		}
		before = append(before, f)
	}
	if len(before) == len(p.Before) {
		p.Before = before
		return p, true, nil
	}
	var findings []wire.Finding
	for _, f := range p.Findings {
		if left[wire.ParseLocation(f.Location).Path] {
			findings = append(findings, f)
		}
	}
	p.Before, p.Findings = before, findings
	return p, len(findings) > 0, nil
}

// withoutNewlyExcluded asks about the repositories that the agent first changed while it fixed the
// findings (LEO-1382). The first Stop asked about the reviewed ones, so an ordinary fix turn asks nothing.
// They are told apart by root: a label can pass to a second repository with the same folder name.
func withoutNewlyExcluded(r Reviewer, p outcome.Pending, cwd string, usedGit bool, changes []transcript.Change, log *slog.Logger) []transcript.Change {
	asked := map[string]bool{}
	for _, s := range p.Sources {
		asked[s.Root] = true
	}
	var kept, added []transcript.Change
	for _, c := range changes {
		if asked[c.RepoRoot] {
			kept = append(kept, c)
		} else {
			added = append(added, c)
		}
	}
	if len(added) == 0 {
		return changes
	}
	added, _ = WithoutExcluded(r, cwd, usedGit, added, log, "fix turn") // an error leaves none of them
	return append(kept, added...)
}
