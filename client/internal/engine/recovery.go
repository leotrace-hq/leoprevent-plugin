package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/gate"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/outcome"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/vcs"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func prepareRecovery(
	p *outcome.Pending,
	cwd string,
	changes []transcript.Change,
	meta wire.TurnMeta,
) {
	p.OriginalMeta = wire.TurnMeta{Agent: meta.Agent, AgentModel: meta.AgentModel, Prompt: meta.Prompt}
	byPath := map[string]transcript.Change{}
	for _, c := range changes {
		byPath[c.FilePath] = c
	}
	cwdRoot := ""
	for _, f := range p.Before {
		// Recovery reads a source whole and gives up on a large one. The normal diff is
		// enough for a file the review never got to, unless a finding is in it.
		if p.UnreviewedOnly(f.Path) {
			continue
		}
		c, ok := byPath[f.Path]
		if !ok {
			p.Sources = nil
			return
		}
		root := c.RepoRoot
		if root == "" {
			if cwdRoot == "" { // one git call, not one per file: the hook is waiting
				cwdRoot = vcs.RepoRoot(cwd)
			}
			root = cwdRoot
		}
		if root == "" {
			p.Sources = nil
			return
		}
		relative := c.FilePath
		if c.RepoDir != "" {
			relative = strings.TrimPrefix(relative, c.RepoDir+"/")
		}
		if filepath.IsAbs(relative) {
			var err error
			relative, err = filepath.Rel(root, relative)
			if err != nil {
				p.Sources = nil
				return
			}
		}
		p.Sources = append(p.Sources, outcome.Source{Path: f.Path, Root: root, Relative: relative})
	}
}

// CaptureRecovery reads the fix of a cancelled turn from disk and returns the function that saves it. That
// one may ask the server what the organisation excludes, so call it after the next turn's baseline is taken:
// Copilot doesn't wait for this hook, and an edit made while it asks must still count as that turn's.
func CaptureRecovery(
	a agent.Agent,
	r Reviewer,
	ev agent.Event,
) (save func()) {
	save = func() {}
	// Fast path, non-authoritative: the capture below runs a diff and reads files, so
	// it works off this snapshot and only claims the record at the end.
	p, ok := outcome.Load(ev.SessionID)
	if !ok || !needsRecovery(p) {
		return save
	}
	log := slog.With("agent", a.Name(), "review_id", p.ReviewID)
	after, usedGit, _, _, err := changedFiles(a, ev, log)
	if err != nil {
		log.Info("outcome recovery capture failed", "err", err)
		return save
	}
	files := make([]wire.ChangedFile, 0, len(after)+len(p.Sources))
	seen := map[string]bool{}
	total := 0
	for _, src := range p.Sources {
		body, err := recoveryContent(src)
		if err != nil {
			if flaggedFileDeleted(src) {
				files = append(files, wire.ChangedFile{Path: src.Path, Deleted: true})
				seen[src.Path] = true
				continue
			}
			log.Info("outcome recovery capture failed", "err", err)
			return save
		}
		total += len(body)
		if total > limits.MaxChangedTotalBytes {
			log.Info("outcome recovery exceeds file budget")
			return save
		}
		files = append(files, wire.ChangedFile{Path: src.Path, FullContent: body, BlobSHA: sourceBlobID(src, body)})
		seen[src.Path] = true
	}
	reply := agentReply(a, ev, log)
	return func() {
		after = pathExclusions(p.ExcludedPaths).drop(ev.Cwd, usedGit, after, log, "outcome recovery")
		after = withoutDeletedFiles(withoutNewlyExcluded(r, p, ev.Cwd, usedGit, after, log))
		var changed []wire.ChangedFile
		for _, c := range after {
			if !seen[c.FilePath] {
				changed = append(changed, wire.ChangedFile{Path: c.FilePath, RepoLabel: c.RepoDir, FullContent: c.FullContent, BodyStartLine: c.BodyStartLine, AddedText: c.AddedText, AddedLines: c.AddedLines, RemovedText: c.RemovedText, RemovedAt: c.RemovedAt, Deleted: c.Deleted, BlobSHA: c.BlobSHA, BaseBlobSHA: c.BaseBlobSHA, Hunks: c.Hunks})
			}
		}
		before, changed := p.WithoutUntouched(changed)
		for _, f := range changed {
			total += len(f.FullContent) + len(f.AddedText) + len(f.RemovedText)
			if total > limits.MaxChangedTotalBytes {
				log.Info("outcome recovery exceeds file budget")
				return
			}
		}
		files = append(files, changed...)
		// Claim the record and attach the capture only if it is still the one snapshotted
		// above and still uncaptured. A plain Remember here could resurrect a record a
		// concurrent Stop already took and shipped (so it would ship twice), or overwrite
		// a newer review's record with this older one.
		claimed, ok := outcome.TakeIf(ev.SessionID, func(cur outcome.Pending) bool {
			return cur.ReviewID == p.ReviewID && needsRecovery(cur)
		})
		if !ok {
			log.Info("outcome recovery skipped: record taken or replaced concurrently")
			return
		}
		claimed.Before = before
		claimed.Recovery = &outcome.Recovery{After: files, Reply: reply}
		if err := outcome.PutBack(ev.SessionID, claimed); err != nil {
			log.Info("outcome recovery save failed", "err", err)
			return
		}
		log.Info("outcome recovery captured before next prompt")
	}
}

// needsRecovery reports whether p is a record CaptureRecovery should fill in: one
// with sources to read back and no capture yet.
func needsRecovery(p outcome.Pending) bool {
	return p.Recovery == nil && len(p.Sources) > 0
}

// recoveryContent reads a flagged file back from disk for the outcome's after-state. A
// secret path is never read, and the read refuses a symlink, a special file and binary
// content (readRegularFile), the same as a fallback file sent for review: the outcome's
// after-state is egressed exactly as the review's changes are.
func recoveryContent(
	src outcome.Source,
) (string, error) {
	if gate.IsSecretPath(src.Path) || gate.IsSecretPath(src.Relative) {
		return "", fmt.Errorf("secret path: %s", src.Path)
	}
	root, err := os.OpenRoot(src.Root)
	if err != nil {
		return "", err
	}
	defer root.Close()
	return readRegularFile(root, src.Relative)
}

func sourceBlobID(src outcome.Source,
	body string) string {
	return vcs.BlobID(src.Root, filepath.ToSlash(src.Relative), []byte(body))
}

// flaggedFileDeleted reports whether src's path is gone from its repository: the root
// opens and the path itself does not exist. Lstat, so a dangling symlink is not a
// deletion, and only os.ErrNotExist counts; any other failure, including a repository
// root that is gone too, is not evidence of a fix and stays unreadable.
func flaggedFileDeleted(
	src outcome.Source,
) bool {
	root, err := os.OpenRoot(src.Root)
	if err != nil {
		return false
	}
	defer root.Close()
	_, err = root.Lstat(src.Relative)
	return errors.Is(err, os.ErrNotExist)
}

// withoutDeletedFiles drops the files the turn removed ENTIRELY from an outcome's
// after-state. /review sends them (LEO-483) so the judge sees a deleted guard; an outcome
// asks whether a flagged finding is still there, and a deleted file carries only its
// FORMER content, which must never be read back as the after-state.
//
// A FLAGGED file the fix deleted is not lost: withFlaggedFiles, which runs after this,
// adds it back body-less as Deleted, so the re-judge can credit the deletion (LEO-516). A
// deleted file nobody flagged stays out, since no finding asks about it.
func withoutDeletedFiles(after []transcript.Change) []transcript.Change {
	kept := after[:0:0]
	for _, c := range after {
		if !c.Deleted {
			kept = append(kept, c)
		}
	}
	return kept
}

// withFlaggedFiles adds back every flagged file the turn-start diff no longer lists, read
// as it is on disk now.
//
// ⚠️ A FILE THE FIX RETURNED TO ITS TURN-START STATE HAS NO DIFF, SO IT IS MISSING FROM
// `after`. Removing the lines the agent added this turn is the commonest fix there is, and
// when those were the only changes to the file, git reports nothing for it. The re-judge
// then sees the flagged code in BEFORE and nothing in AFTER, and an unverifiable fix
// resolves to still-firing: a completed fix recorded as declined (LEO-485: three logging
// fixes on a pilot account, each then counted as a dispute). The recovery path never had
// this bug because it reads p.Sources back the same way.
//
// A flagged file the fix DELETED is sent as Deleted with no body, so the re-judge can
// credit a deletion that removed the flagged construct (LEO-516). A file that cannot be
// read for any other reason (no longer a regular file, invalid UTF-8, over the budget)
// is left out, which keeps the conservative still-firing verdict rather than implying a
// fix.
func withFlaggedFiles(
	after []transcript.Change,
	p outcome.Pending,
	log *slog.Logger,
) []transcript.Change {
	seen := make(map[string]bool, len(after))
	total := 0
	for _, c := range after {
		seen[c.FilePath] = true
		total += len(c.FullContent) + len(c.AddedText)
	}
	for _, src := range p.Sources {
		if seen[src.Path] {
			continue
		}
		body, err := recoveryContent(src)
		if err != nil {
			if flaggedFileDeleted(src) {
				seen[src.Path] = true
				after = append(after, transcript.Change{FilePath: src.Path, Deleted: true})
				continue
			}
			log.Info("flagged file not readable for the outcome", "path", src.Path, "err", err)
			continue
		}
		if total+len(body) > limits.MaxChangedTotalBytes {
			log.Info("flagged file exceeds the outcome file budget", "path", src.Path)
			continue
		}
		total += len(body)
		seen[src.Path] = true
		after = append(after, transcript.Change{FilePath: src.Path, FullContent: body, BlobSHA: sourceBlobID(src, body)})
	}
	return after
}

func shipRecovery(
	r Reviewer,
	sessionID string,
	log *slog.Logger,
) bool {
	// Parked records first: each failed transiently before (LEO-496) and is already
	// claimed here, so this Stop is its next try.
	shipped := false
	deadline := time.Now().Add(resolveBudget)
	for _, p := range outcome.TakeParked(sessionID) {
		// This turn's own review needs the hook's time too: what doesn't fit waits for the next Stop.
		if !time.Now().Before(deadline) {
			if err := outcome.Park(sessionID, p); err != nil {
				log.Info("parked outcome could not be kept for a retry", "review_id", p.ReviewID, "err", err.Error())
			}
			continue
		}
		shipRecovered(r, sessionID, p, log)
		shipped = true
	}
	// Load is only a fast path for the common no-recovery case; TakeIf is the claim.
	// Of concurrent Stop hooks on one session, exactly one gets the record and ships
	// it, and a record without a recovery is put back untouched rather than lost.
	if p, ok := outcome.Load(sessionID); !ok || p.Recovery == nil || !time.Now().Before(deadline) {
		return shipped
	}
	p, ok := outcome.TakeIf(sessionID, func(p outcome.Pending) bool { return p.Recovery != nil })
	if !ok {
		return shipped
	}
	shipRecovered(r, sessionID, p, log)
	return true
}

// shipRecovered delivers one captured record, parking it again when the delivery
// fails transiently.
func shipRecovered(
	r Reviewer,
	sessionID string,
	p outcome.Pending,
	log *slog.Logger,
) {
	after := make([]transcript.Change, 0, len(p.Recovery.After))
	for _, f := range p.Recovery.After {
		after = append(after, transcript.Change{FilePath: f.Path, AddedText: f.AddedText, FullContent: f.FullContent, BodyStartLine: f.BodyStartLine, AddedLines: f.AddedLines, RemovedText: f.RemovedText, RemovedAt: f.RemovedAt, Deleted: f.Deleted, BlobSHA: f.BlobSHA, BaseBlobSHA: f.BaseBlobSHA, Hunks: f.Hunks})
	}
	meta := p.OriginalMeta
	if p.Recovery.Meta != nil {
		meta = *p.Recovery.Meta
	}
	intro, pre, err := r.ShipOutcome(p, after, p.Recovery.Reply, meta)
	if errors.Is(err, outcome.ErrTransient) {
		parkUndelivered(sessionID, p, after, p.Recovery.Reply, meta, err, log)
		return
	}
	if err != nil {
		log.Info("recovered outcome delivery unscored or failed", "review_id", p.ReviewID, "err", err)
		return
	}
	seedLedger(sessionID, p, intro, pre, log)
	log.Info("recovered outcome delivered", "review_id", p.ReviewID)
}

// parkUndelivered keeps an outcome whose delivery failed on our side, with the
// after-state, reply and meta that delivery sent, so the next Stop sends the same
// fix check again (LEO-496). After outcome.MaxDeliveries tries it is dropped: the
// finding then reads Unchecked, as it did before any retry.
func parkUndelivered(
	sessionID string,
	p outcome.Pending,
	after []transcript.Change,
	reply string,
	meta wire.TurnMeta,
	cause error,
	log *slog.Logger,
) {
	p.Deliveries++
	if p.Deliveries >= outcome.MaxDeliveries {
		log.Info("outcome undelivered after the last try, dropping it", "review_id", p.ReviewID, "tries", p.Deliveries, "err", cause.Error())
		return
	}
	files := make([]wire.ChangedFile, 0, len(after))
	for _, c := range after {
		if c.Virtual {
			continue
		}
		files = append(files, wire.ChangedFile{Path: c.FilePath, RepoLabel: c.RepoDir, FullContent: c.FullContent, BodyStartLine: c.BodyStartLine, AddedText: c.AddedText, AddedLines: c.AddedLines, RemovedText: c.RemovedText, RemovedAt: c.RemovedAt, Deleted: c.Deleted, BlobSHA: c.BlobSHA, BaseBlobSHA: c.BaseBlobSHA, Hunks: c.Hunks})
	}
	p.Recovery = &outcome.Recovery{After: files, Reply: reply, Meta: &meta}
	if err := outcome.Park(sessionID, p); err != nil {
		log.Info("outcome undelivered and could not be kept for a retry", "review_id", p.ReviewID, "err", err.Error())
		return
	}
	log.Info("outcome undelivered, kept for the next Stop", "review_id", p.ReviewID, "tries", p.Deliveries, "err", cause.Error())
}
