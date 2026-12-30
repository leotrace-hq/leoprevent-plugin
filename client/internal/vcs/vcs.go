// Package vcs is the git-baseline capture path: the agent-agnostic way to learn
// what changed this turn. It replaces the transcript-scoped, tool-only view with
// a real working-tree diff, which closes the Bash gap (files written via sed -i,
// heredocs, git apply, generators or --fix formatters are NOT tool_use blocks,
// so the transcript never sees them, but git does) and lets the judge reason
// over whole files instead of just the added snippet.
//
// Mechanism (mirrors the upstream security-guidance plugin):
//
//  1. At turn start (UserPromptSubmit) CaptureBaseline snapshots the working
//     tree with `git stash create` and stores the resulting SHA in a per-session
//     scratch file. `stash create` records the tree WITHOUT touching it.
//  2. At Stop, ChangedFiles diffs the current tree against that baseline. For
//     TRACKED files the diff is turn-scoped (against a turn-start snapshot, not
//     the dirty tree at large), so it has clean provenance — the reason the old
//     whole-tree git diff was removed does not apply. `git stash create` does NOT
//     snapshot untracked files, so CaptureBaseline additionally records a content
//     hash of each untracked-but-not-ignored file (see snapshotUntracked); at Stop,
//     ChangedFiles skips the ones byte-identical to turn start, so a pre-existing
//     untracked file is no longer re-reviewed every turn — only files NEW or modified
//     this turn are reported.
//
// Fail-soft: a degraded case (not a git repo, no baseline recorded, a git
// error) makes ChangedFiles return ok=false so the caller falls back to the
// transcript parser. A repo with NO COMMITS yet is NOT a fallback case: the
// baseline is a parentless commit of the tracked files as they stood at turn
// start (see unbornSnapshot), or git's empty-tree object when nothing is
// tracked, so the diff stays on the git path and reports only this turn's work.
// Capture never returns a fatal error to the hook — the contract is fail-open.
package vcs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/scratch"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/deps"
	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// Whole-file context gather caps live in the limits package
// (limits.MaxChangedFileBytes / MaxChangedTotalBytes).

// Untracked-file snapshot caps (see snapshotUntracked / hashFile). The baseline
// fingerprints EVERY untracked file so ChangedFiles can tell a file the agent
// actually created/edited this turn from a pre-existing untracked file (which must
// NOT be re-reviewed every turn — that was the change-detection bug). The first
// maxUntrackedHashed get a content hash; the rest get a size+mtime stat fingerprint.
const (
	maxHashBytes    = 256 * 1024 // a file up to this is hashed whole (bounds per-file cost)
	statPrefix      = "stat:"
	racyMtimeWindow = 2 * time.Second
)

var maxUntrackedHashed = 1000

var maxUntrackedBlobTotal = 4 * 1024 * 1024

// A dependency file's start-of-turn copy has its own, larger limits. The copy is how the
// dependency check tells what a turn added or changed in an untracked lockfile (a repository
// before its first commit), and lockfiles are routinely over the 112 KB that bounds what the
// review sends: a 139 KB package-lock.json used to be fingerprinted but not kept, so nothing in it
// could be marked as changed. The copy is a blob in the repository's own .git and never leaves
// the machine, so it's bounded only by what the dependency readers read (64 MiB a file).
var (
	maxUntrackedDependencyBytes = 64 * 1024 * 1024
	maxUntrackedDependencyTotal = 64 * 1024 * 1024
)

// emptyTree is git's well-known empty-tree object — the baseline for a repo with
// no commits and nothing tracked, so the diff shows every file as added.
const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

const excludeNodeModules = ":(top,exclude,glob)**/node_modules/**"

// gitTimeout bounds each git invocation so a pathological repo can't blow the
// hook's deadline.
const gitTimeout = 10 * time.Second

// stashSnapshotTimeout is the turn-start `git stash create`'s own budget, separate from
// gitTimeout because it is the one call here that refreshes the WHOLE index: on a large
// repository (measured on tensorflow and salt, in emulated linux/amd64 containers) it
// ran past 10s. It stays under the UserPromptSubmit hook's 30s timeout. A var so a test
// can force the timeout mid-run.
var stashSnapshotTimeout = 20 * time.Second

// gitTermGrace is how long a timed-out git gets between SIGTERM and SIGKILL. git
// removes its own lock files on SIGTERM (its tempfile cleanup runs from a signal
// handler) and cannot on SIGKILL, so killing outright is what leaves a stale
// .git/index.lock behind for the developer's next `git add` or `git commit`.
const gitTermGrace = 2 * time.Second

// errGitTimedOut marks a git call that ran out of time, as distinct from one git
// refused. Stop reports it as its own skip reason: a timeout reads very differently
// from "the baseline was garbage-collected", which is what it used to be reported as.
var errGitTimedOut = errors.New("git timed out")

// Baseline scratch header keys, and the bound on how many remote tips are recorded.
//
// Both prefixes are deliberately TAB-FREE: the untracked snapshot below is parsed by
// looking for a tab, so a header line is invisible to that parser and an older client
// reads a newer scratch file without confusion.
const (
	baselineHeadPrefix = "#head "
	publishedTipPrefix = "#tip "
	baselineAtPrefix   = "#at "
	// repoSectionPrefix introduces one repository's block in a WORKSPACE capture (cwd
	// is a folder holding projects rather than a project). Absent entirely from a
	// single-repo scratch, so that file is byte-identical to what earlier versions
	// wrote and this header is invisible to the untracked parser like the others.
	repoSectionPrefix = "#repo "
	// repoRootPrefix carries a discovered repository's ABSOLUTE directory. It exists
	// only in the per-session scratch on the developer's own machine and NEVER travels:
	// what reaches the server is the repo's basename plus the repo-relative path. An
	// absolute path on the wire would put the developer's home directory, and so their
	// username, into every ChangedFile.Path — the same reason normalizeOrigin refuses a
	// local-path remote.
	repoRootPrefix      = "#root "
	untrackedBlobPrefix = "#blob "
	// How far below a workspace folder to look for repositories, and how many to take.
	// Both bound work on the developer's turn-start path; overshooting either reviews
	// FEWER repos, never none, and never errors.
	// A repository with more remote branches than this gets no subtraction rather
	// than an unbounded walk on the developer's Stop path. Failing that way costs a
	// noisier review, never a missed one.
	maxPublishedTips = 64
	// How many of those tips are actually diffed at Stop. Only tips that are
	// ANCESTORS of the current HEAD can explain the tree's content, which in practice
	// is one or two; the cap bounds the pathological case.
	maxTipsDiffed = 8
)

// CaptureBaseline records the turn-start working-tree state for sessionID so a
// later ChangedFiles call can diff against it. Errors are returned for logging only;
// the caller fails open regardless.
//
// ⚠️ cwd IS THE FOLDER OPEN IN THE EDITOR, WHICH IS NOT ALWAYS THE PROJECT. It may be
// a folder HOLDING repositories rather than being one, and the agent may edit a project
// somewhere else on the filesystem entirely. Neither is visible from here, so this
// captures the cwd repository ALONE and RecordEditedRepo covers the rest at PreToolUse.
// That second case used to be a silent no-op, and on an agent with no transcript
// fallback it meant a developer's every turn went unreviewed while looking exactly like
// a quiet one.
func CaptureBaseline(cwd, sessionID string) error {
	// GC stale baselines on every turn-start, BEFORE any early return, so the
	// scratch dir is swept even when this turn's cwd is empty or not a git repo.
	cleanupStale()
	if cwd == "" || sessionID == "" {
		return nil
	}
	// ⚠️ DISCARD LAST TURN'S DISCOVERED REPOSITORIES. A baseline means "the state at the
	// start of THIS turn", and the cwd repository gets that by being re-captured here on
	// every prompt. A discovered repository had no such refresh: RecordEditedRepo skips a
	// root it has already recorded, and nothing cleared the directory, so its guard's
	// "already recorded this turn" was really "this SESSION" and the baseline froze at
	// first discovery.
	//
	// Everything the agent did in turn 1 therefore stayed in the diff for turns 2, 3, 4:
	// reported live as the plugin "flagging something every turn even when there are no
	// changes". Reproduced at three turns — turn 2 touched nothing and re-reviewed turn
	// 1's file; turn 3 reviewed both.
	//
	// Clearing here rather than refreshing each recorded repo is deliberate: the next
	// PreToolUse re-captures whichever repositories THIS turn actually touches, so a
	// repository the agent has finished with costs nothing, and a `git stash create` per
	// previously-seen repo per prompt is not paid for work nobody is doing. A repo edited
	// again gets a baseline that correctly includes turn 1's uncommitted work, so only
	// this turn's changes are reviewed.
	//
	// Safe for the re-wake: a block injects a message into the SAME turn, so no
	// UserPromptSubmit fires between the block and the guard Stop, and /outcome still
	// sees the baseline its review was computed against. A background task's
	// notification DOES fire one mid-turn; cmd/leoprevent does not call this for it.
	rawSession := sessionID
	refreshNestedScopes(cwd, rawSession)
	sessionID = scopedSession(cwd, sessionID)
	_ = os.RemoveAll(discoveredDir(sessionID))
	clearTouched(rawSession)
	// Line 1 = the baseline ref. Then the HISTORY header (see snapshotHistory), then
	// "hash\tpath" for each untracked file, so ChangedFiles can skip pre-existing
	// untracked files that didn't change. Header lines carry NO tab, which is what the
	// untracked parser keys on, so an older client's format is read unchanged and a
	// newer scratch is read safely by an older client.
	//
	// ⚠️ WHEN cwd IS NOT ITSELF A REPO the same block is written ONCE PER REPO beneath
	// it, each introduced by a `#repo <dir>` header. A single-repo capture writes NO
	// such header, so its bytes are IDENTICAL to what every prior version wrote — the
	// multi-repo shape is purely additive.
	// ⚠️ ONLY THE cwd REPOSITORY IS CAPTURED HERE, and a cwd that is not itself a repo
	// captures NOTHING. That is not a gap, it is the division of labour: a workspace
	// folder holding projects, or a project somewhere else on the filesystem entirely,
	// is discovered at PreToolUse instead (RecordEditedRepo), when the agent names the
	// file it is about to write and the repository is therefore knowable.
	//
	// `rev-parse --is-inside-work-tree` searches UP and never down, so nothing at turn
	// start can see those repositories — an earlier version walked DOWN from cwd, which
	// found a parent-of-projects layout but still missed anything not beneath cwd, and
	// cost a directory scan of a possibly-huge tree on every prompt.
	if !isGitRepo(cwd) {
		// Nothing to anchor on yet; PreToolUse discovers what gets edited. But RECORD
		// THE TURN START anyway: it is the only thing that tells the Stop-time HEAD
		// fallback which uncommitted work belongs to this turn and which was already
		// sitting there, and it costs one empty file with no git call. It also
		// distinguishes "UserPromptSubmit never ran" from "it ran and had nothing to
		// capture", which the skip reasons could not previously tell apart.
		markTurnStart(sessionID)
		return nil
	}
	// ⚠️ RECORD WHICH REPOSITORY THIS BASELINE IS FOR. cwd is the repo at PROMPT time,
	// and the agent can `cd` elsewhere mid-turn — Claude Code then reports the NEW cwd
	// on the Stop, so without this the ref captured in repo A would be diffed inside
	// repo B (repoBaseline.dir falls back to cwd), and RecordEditedRepo would skip
	// repo B as "already captured at UserPromptSubmit" when it never was. Appended
	// AFTER the block, so every existing byte is unchanged and an older client reads
	// it as the unrecognised header it ignores.
	path := scratchPath(sessionID)
	content, cerr := captureRepo(cwd, rawSession)
	if cerr != nil {
		// ⚠️ LAST TURN'S SCRATCH MUST NOT SURVIVE A FAILED CAPTURE: the Stop would diff
		// against the previous turn's baseline and review that turn's work again as this
		// one's. Record why instead, so the Stop reports the capture failure rather than
		// "the UserPromptSubmit hook did not run", which sends the reader to the wrong fix.
		_ = os.Remove(path)
		markTurnStart(sessionID)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
			_ = os.WriteFile(captureFailedPath(sessionID), []byte(cerr.Error()), 0o600)
		}
		return fmt.Errorf("git baseline snapshot failed: %w", cerr)
	}
	_ = os.Remove(captureFailedPath(sessionID))
	if root := RepoRoot(cwd); root != "" {
		content += repoRootPrefix + root + "\n"
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

// captureFailedPath records why this turn's baseline snapshot failed, so the Stop can
// say so (SkipCaptureFailed). Removed by the next successful capture.
func captureFailedPath(sessionID string) string { return scratchPath(sessionID) + ".failed" }

func stagedPath(sessionID string) string { return scratchPath(sessionID) + ".next" }

func stagedTurnPath(sessionID string) string { return turnStartPath(sessionID) + ".next" }

func StageBaseline(
	cwd, sessionID string,
) error {
	if cwd == "" || sessionID == "" {
		return nil
	}
	rawSession := sessionID
	sessionID = scopedSession(cwd, sessionID)
	_ = os.Remove(stagedPath(sessionID))
	_ = os.Remove(stagedTurnPath(sessionID))
	if err := os.MkdirAll(filepath.Dir(stagedPath(sessionID)), 0o700); err != nil {
		return err
	}
	_ = os.RemoveAll(stagedDiscoveredDir(sessionID))
	if !isGitRepo(cwd) {
		if err := os.WriteFile(stagedTurnPath(sessionID), nil, 0o600); err != nil {
			return err
		}
		stageDiscovered(sessionID, rawSession, "")
		return nil
	}
	content, err := captureRepo(cwd, rawSession)
	if err != nil {
		return fmt.Errorf("git baseline snapshot failed: %w", err)
	}
	root := RepoRoot(cwd)
	if root != "" {
		content += repoRootPrefix + root + "\n"
	}
	if err := os.WriteFile(stagedPath(sessionID), []byte(content), 0o600); err != nil {
		return err
	}
	stageDiscovered(sessionID, rawSession, root)
	return nil
}

func stagedDiscoveredDir(sessionID string) string { return discoveredDir(sessionID) + ".next" }

func stageDiscovered(
	scoped, rawSession, cwdRoot string,
) {
	entries, err := os.ReadDir(discoveredDir(scoped))
	if err != nil || len(entries) == 0 {
		return
	}
	staged := stagedDiscoveredDir(scoped)
	if err := os.MkdirAll(staged, 0o700); err != nil {
		return
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(discoveredDir(scoped), entry.Name()))
		if err != nil {
			continue
		}
		sections := parseBaselines(data)
		if len(sections) == 0 || sections[0].root == "" {
			continue
		}
		repo := sections[0].root
		if cwdRoot != "" && sameDir(repo, cwdRoot) {
			continue
		}
		block, err := captureRepo(repo, rawSession)
		if err != nil {
			continue
		}
		body := repoSectionPrefix + filepath.Base(repo) + "\n" + repoRootPrefix + repo + "\n" + block
		_ = os.WriteFile(filepath.Join(staged, entry.Name()), []byte(body), 0o600)
	}
}

func promoteDiscovered(
	scoped, cwdRoot string,
) {
	defer os.RemoveAll(stagedDiscoveredDir(scoped))
	if cwdRoot != "" {
		entries, _ := os.ReadDir(discoveredDir(scoped))
		for _, entry := range entries {
			marker := filepath.Join(discoveredDir(scoped), entry.Name())
			data, err := os.ReadFile(marker)
			if err != nil {
				continue
			}
			if sections := parseBaselines(data); len(sections) > 0 && sameDir(sections[0].root, cwdRoot) {
				_ = os.Remove(marker)
			}
		}
	}
	staged, err := os.ReadDir(stagedDiscoveredDir(scoped))
	if err != nil {
		return
	}
	for _, entry := range staged {
		_ = os.Rename(filepath.Join(stagedDiscoveredDir(scoped), entry.Name()), filepath.Join(discoveredDir(scoped), entry.Name()))
	}
}

func PromoteStagedBaseline(
	cwd, sessionID string,
) error {
	if cwd == "" || sessionID == "" {
		return nil
	}
	clearTouched(sessionID)
	sessionID = scopedSession(cwd, sessionID)
	if err := os.Rename(stagedPath(sessionID), scratchPath(sessionID)); err == nil {
		_ = os.Remove(captureFailedPath(sessionID))
		promoteDiscovered(sessionID, RepoRoot(cwd))
		return nil
	}
	if err := os.Rename(stagedTurnPath(sessionID), turnStartPath(sessionID)); err == nil {
		promoteDiscovered(sessionID, "")
		return nil
	}
	_ = os.RemoveAll(stagedDiscoveredDir(sessionID))
	return errors.New("no baseline was staged before the review")
}

func DiscardStagedBaseline(
	cwd, sessionID string,
) {
	if cwd == "" || sessionID == "" {
		return
	}
	sessionID = scopedSession(cwd, sessionID)
	_ = os.Remove(stagedPath(sessionID))
	_ = os.Remove(stagedTurnPath(sessionID))
	_ = os.RemoveAll(stagedDiscoveredDir(sessionID))
}

// captureRepo is one repository's turn-start block: the baseline ref, the history
// header, and the untracked snapshot. sessionID is the agent's own (unscoped) session
// id, which names the pin (see baselineref.go).
//
// `git stash create` captures tracked changes as a dangling commit without modifying
// the working tree. Empty output means a clean tree → use HEAD; no commits at all →
// unbornSnapshot, so a fresh repo still diffs rather than falling back.
//
// ⚠️ A FAILED SNAPSHOT IS AN ERROR, NEVER A SILENT HEAD BASELINE. This used to discard
// stash create's error and fall back to HEAD, so a timed-out capture logged "git
// baseline captured" and then anchored the turn on HEAD, which attributes every
// pre-existing uncommitted change to the agent, i.e. classifies code the agent did not
// write as INTRODUCED and so force-fixable. No baseline is the honest answer; the Stop
// then reports SkipCaptureFailed.
func captureRepo(dir, sessionID string) (string, error) {
	var ref string
	head, herr := git(dir, "rev-parse", "--verify", "-q", "HEAD")
	if herr != nil {
		out, err := withPrivateIndex(dir, unbornSnapshot)
		if err != nil {
			return "", err
		}
		if ref = strings.TrimSpace(out); ref != emptyTree {
			pinBaseline(dir, sessionID, ref)
		}
	} else {
		out, err := stashCreate(dir)
		if err != nil {
			return "", err
		}
		if ref = strings.TrimSpace(out); ref == "" {
			ref = strings.TrimSpace(head) // clean tree
		} else {
			// The stash commit is unreferenced; pin it so a gc between now and the
			// Stop cannot delete it (LEO-394, see baselineref.go). HEAD and the
			// empty tree need no pin.
			pinBaseline(dir, sessionID, ref)
		}
	}
	root, untracked := listUntracked(dir)
	return ref + "\n" + snapshotHistory(dir) + snapshotUntracked(root, untracked) + snapshotUntrackedBlobs(root, untracked), nil
}

// stashCreate runs `git stash create` against a PRIVATE COPY of the index, so the
// developer's own .git/index.lock is never taken.
//
// ⚠️ WHY THE COPY. `git stash create` refreshes the index and writes it back, so it
// takes .git/index.lock unconditionally; GIT_OPTIONAL_LOCKS does not cover it (that
// knob is honoured by `git status`, not by stash). Killed while holding the lock, git
// leaves it behind, and every later `git add` / `git commit` in the developer's repo
// fails with "index.lock exists" until somebody deletes it by hand. Observed in a
// benchmark run: the lock's mtime was exactly gitTimeout before "git baseline
// captured". It also made the capture FAIL whenever the developer happened to be
// mid-commit. With GIT_INDEX_FILE pointing at a copy in a directory we created, the
// only lock git can take is ours, and the directory is removed afterwards, lock and
// all. The stash commit is the same: the copy holds the same staged state, and stash
// derives its scratch index from GIT_INDEX_FILE too.
//
// The real index is read once, and git replaces it by atomic rename, so the copy is
// always a complete index. A missing index (nothing ever staged) is a missing copy,
// which git reads as an empty index exactly as it would have read the real one.
//
// The read is SCOPED to the repository's own git directory (os.OpenRoot) and names
// the fixed file "index", so no path that came out of a subprocess or the environment
// decides what the plugin opens: an inherited GIT_INDEX_FILE, or a symlinked `index`
// pointing outside .git, cannot turn this into a read of some other file. A linked
// worktree's index lives in its own per-worktree git dir, which --absolute-git-dir
// names.
func stashCreate(dir string) (string, error) {
	return withPrivateIndex(dir, stashSnapshot)
}

// withPrivateIndex runs snap from the work tree's top with GIT_INDEX_FILE pointing at a
// private copy of the index (see stashCreate for why), and removes the copy afterwards.
func withPrivateIndex(dir string,
	snap func(top string, env []string) (string, error)) (string, error) {
	gitDir, err := git(dir, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", fmt.Errorf("locate the git dir: %w", err)
	}
	base := scratch.Dir("baselines")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(base, "index-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp) // everything in here is ours, including any lock git took
	private := filepath.Join(tmp, "index")
	if err := copyIndex(strings.TrimSpace(gitDir), private); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("copy the index: %w", err)
	}
	env := []string{"GIT_INDEX_FILE=" + private}
	top, err := git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("locate the work tree: %w", err)
	}
	return snap(strings.TrimSpace(top), env)
}

func stashSnapshot(top string, env []string) (string, error) {
	// LEO-1040: the baseline commit is pinned for 24h, so the content of a secret path
	// the developer staged or modified must not be written into it, or it outlives its
	// deletion and ships on `git push --mirror`. With no secret path in the index or in
	// HEAD, stash create as before.
	secret, err := secretPaths(top, env)
	if err != nil {
		return "", fmt.Errorf("list secret paths: %w", err)
	}
	if len(secret) > 0 {
		return snapshotWithoutSecrets(top, env, secret)
	}
	return stashResult(gitEnv(stashSnapshotTimeout, env, top, "stash", "create"))
}

// secretPaths lists the paths pathgate.IsSecretPath matches in the index copy or in
// HEAD, relative to top. HEAD too: a tracked .env whose removal the developer staged
// (`git rm --cached`) is gone from the index, yet stash create would still write its
// working copy into the stash, because the path differs from HEAD. It must run from the
// top: from a subdirectory, ls-files lists only that subdirectory.
func secretPaths(top string, env []string) ([]string, error) {
	indexed, err := gitEnv(gitTimeout, env, top, "ls-files", "-z", "--cached")
	if err != nil {
		return nil, err
	}
	committed, err := git(top, "ls-tree", "-r", "-z", "--name-only", "HEAD")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var secret []string
	for _, p := range strings.Split(indexed+"\x00"+committed, "\x00") {
		if p != "" && !seen[p] && pathgate.IsSecretPath(p) {
			seen[p] = true
			secret = append(secret, p)
		}
	}
	return secret, nil
}

// baselineIdentity names the author of a baseline commit built by snapshotWithoutSecrets.
// commit-tree, unlike stash create, has no fallback identity, so on a machine with no
// user.name/user.email it fails and the turn goes unreviewed (seen in CI).
var baselineIdentity = []string{
	"GIT_AUTHOR_NAME=LeoPrevent", "GIT_AUTHOR_EMAIL=leoprevent@localhost",
	"GIT_COMMITTER_NAME=LeoPrevent", "GIT_COMMITTER_EMAIL=leoprevent@localhost",
}

// snapshotWithoutSecrets builds the commit `git stash create` would, except that every
// secret path holds what HEAD holds (or is absent, when HEAD has none). stash create
// cannot do this: it rebuilds tracked files from the working tree and takes no
// pathspec. So, on the private index copy: refresh every tracked non-secret path that
// differs from the working tree (what stash create writes), reset the secret paths to
// HEAD, write the tree and commit it on HEAD.
//
// The refresh skips secret paths rather than relying on the reset alone: refreshing a
// path writes its working-tree bytes into the object store, which this private index
// shares with the repository, so an unstaged .env edit would land in .git/objects
// (unreferenced, but in any copy of .git) even though the commit leaves it out.
// Content the developer staged is already there; that is git's, not ours.
//
// Resetting to HEAD rather than dropping the path keeps a clean tree equal to HEAD's, so
// a repository with a committed .env.example still gets HEAD as its baseline and no pin,
// and a committed secret adds nothing that history did not already hold. Returns "" for
// a tree equal to HEAD's, the clean-tree answer stash create gives.
//
// Runs from top: `git reset` resolves pathspecs against the working directory.
// GIT_LITERAL_PATHSPECS keeps a name with `*` or `:` from being read as a pattern.
func snapshotWithoutSecrets(top string, env, secret []string) (string, error) {
	if err := refreshNonSecret(top, env); err != nil {
		return "", err
	}
	reset := append([]string{"reset", "-q", "HEAD", "--"}, secret...)
	if _, err := gitEnv(stashSnapshotTimeout, append(env, "GIT_LITERAL_PATHSPECS=1"), top, reset...); err != nil {
		return "", fmt.Errorf("reset secret paths in the index copy: %w", err)
	}
	tree, err := gitEnv(stashSnapshotTimeout, env, top, "write-tree")
	if err != nil {
		return "", err
	}
	tree = strings.TrimSpace(tree)
	headTree, err := git(top, "rev-parse", "HEAD^{tree}")
	if err != nil {
		return "", err
	}
	if tree == strings.TrimSpace(headTree) {
		return "", nil
	}
	head, err := git(top, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return gitEnv(stashSnapshotTimeout, baselineIdentity, top, "commit-tree", tree, "-p", strings.TrimSpace(head), "-m", "leoprevent turn-start baseline")
}

// refreshNonSecret writes the working-tree bytes of every tracked non-secret path that
// differs from the index copy into it, as stash create would. Secret paths are skipped
// so their unstaged content never reaches the object store (see snapshotWithoutSecrets).
func refreshNonSecret(top string, env []string) error {
	changed, err := gitEnv(stashSnapshotTimeout, env, top, "diff-files", "--name-only", "-z")
	if err != nil {
		return fmt.Errorf("list working-tree changes: %w", err)
	}
	var refresh []byte
	for _, p := range strings.Split(changed, "\x00") {
		if p != "" && !pathgate.IsSecretPath(p) {
			refresh = append(append(refresh, p...), 0)
		}
	}
	if len(refresh) > 0 {
		if _, err := gitExec(stashSnapshotTimeout, env, refresh, top, "update-index", "--add", "--remove", "-z", "--stdin"); err != nil {
			return fmt.Errorf("refresh the index copy: %w", err)
		}
	}
	return nil
}

// unbornSnapshot is the turn-start baseline of a repository with no commits: a
// parentless commit of the tracked files as stash create would record them, which it
// refuses to do on an unborn branch. Without it the baseline was the empty tree, so
// every file staged before the turn was re-sent each turn as code the agent had just
// written, and its findings were force-fixed as introduced.
//
// On the private index copy: refresh tracked non-secret paths from the working tree,
// drop secret paths (there is no HEAD to reset them to, LEO-1040), write the tree and
// commit it with no parent. A tree with nothing in it returns emptyTree, which needs no
// commit and no pin.
func unbornSnapshot(top string, env []string) (string, error) {
	if err := refreshNonSecret(top, env); err != nil {
		return "", err
	}
	indexed, err := gitEnv(gitTimeout, env, top, "ls-files", "-z", "--cached")
	if err != nil {
		return "", fmt.Errorf("list secret paths: %w", err)
	}
	var drop []byte
	for _, p := range strings.Split(indexed, "\x00") {
		if p != "" && pathgate.IsSecretPath(p) {
			drop = append(append(drop, p...), 0)
		}
	}
	if len(drop) > 0 {
		if _, err := gitExec(stashSnapshotTimeout, env, drop, top, "update-index", "--force-remove", "-z", "--stdin"); err != nil {
			return "", fmt.Errorf("drop secret paths from the index copy: %w", err)
		}
	}
	tree, err := gitEnv(stashSnapshotTimeout, env, top, "write-tree")
	if err != nil {
		return "", err
	}
	if tree = strings.TrimSpace(tree); tree == emptyTree {
		return emptyTree, nil
	}
	return gitEnv(stashSnapshotTimeout, baselineIdentity, top, "commit-tree", tree, "-m", "leoprevent turn-start baseline")
}

func stashResult(
	out string,
	err error,
) (string, error) {
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 && strings.TrimSpace(out) == "" && strings.TrimSpace(string(ee.Stderr)) == "" {
		return "", nil
	}
	return out, err
}

// copyIndex copies gitDir/index to dst, reading through an os.Root so the source can
// only ever be a file inside gitDir.
func copyIndex(gitDir, dst string) error {
	root, err := os.OpenRoot(gitDir)
	if err != nil {
		return err
	}
	defer root.Close()
	in, err := root.Open("index")
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// snapshotHistory records where the repository's HISTORY stood at turn start: the
// commit HEAD pointed at, and every remote-tracking tip.
//
// It is what lets ChangedFiles tell the agent's work from somebody else's. The diff
// against the baseline answers "what differs from turn start", which is deliberately
// blind to WHO wrote it — that blindness is the feature, and is why Bash writes,
// generators and `--fix` formatters are all caught. Its blind spot is a git operation
// that rewrites the tree FROM HISTORY (checkout, switch, pull, merge, rebase, reset),
// which imports other people's already-merged commits and presents them as this turn's
// work. Observed live: a mid-turn `git checkout -B <branch> origin/main` pulled 28
// files in, and the review force-fix-flagged a permission file changed by somebody
// else's PR two hours earlier.
//
// Best-effort by design: any git error yields "" and the subtraction is simply not
// attempted, which reviews MORE rather than less.
func snapshotHistory(cwd string) string {
	var b strings.Builder
	if head, err := git(cwd, "rev-parse", "HEAD"); err == nil {
		if h := strings.TrimSpace(head); h != "" {
			b.WriteString(baselineHeadPrefix + h + "\n")
			b.WriteString(baselineAtPrefix + strconv.FormatInt(time.Now().Unix(), 10) + "\n")
		}
	}
	tips, err := remoteTips(cwd)
	if err != nil {
		return b.String()
	}
	for _, sha := range tips {
		b.WriteString(publishedTipPrefix + sha + "\n")
	}
	return b.String()
}

// listUntracked returns the repository's top folder and its untracked-but-not-ignored files.
// Best-effort: any git error yields none (ChangedFiles then treats all untracked files as new —
// the prior behaviour, no regression).
func listUntracked(cwd string) (root string, paths []string) {
	root, err := git(cwd, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", nil
	}
	root = strings.TrimSpace(root)
	// From the root: ls-files lists only the folder it runs in, with paths relative to it.
	out, err := git(root, "ls-files", "--others", "--exclude-standard", "--", excludeNodeModules)
	if err != nil {
		return "", nil
	}
	for _, p := range strings.Split(strings.TrimSpace(out), "\n") {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	return root, paths
}

// snapshotUntracked records each untracked-but-not-ignored file with a fingerprint
// ("fingerprint\tpath" per line): a content hash for the first maxUntrackedHashed,
// a "stat:size:mtime" for the rest. A file modified within racyMtimeWindow of the
// snapshot is always hashed, since its mtime alone cannot prove a later edit.
func snapshotUntracked(root string, paths []string) string {
	var b strings.Builder
	hashed := 0
	now := time.Now()
	for _, p := range paths {
		fp := untrackedFingerprint(filepath.Join(root, p), hashed >= maxUntrackedHashed, now)
		if fp == "" {
			continue
		}
		if !strings.HasPrefix(fp, statPrefix) {
			hashed++
		}
		fmt.Fprintf(&b, "%s\t%s\n", fp, p)
	}
	return b.String()
}

func snapshotUntrackedBlobs(root string, untracked []string) string {
	var paths []string
	var stdin strings.Builder
	total, depTotal := 0, 0
	for _, p := range untracked {
		if pathgate.IsSecretPath(p) {
			continue
		}
		abs := filepath.Join(root, p)
		fi, err := os.Lstat(abs)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		size := int(fi.Size())
		if _, dependency := deps.All.For(p); dependency {
			if size > maxUntrackedDependencyBytes || depTotal+size > maxUntrackedDependencyTotal {
				continue
			}
			depTotal += size
		} else {
			if size > limits.MaxChangedFileBytes || total+size > maxUntrackedBlobTotal {
				continue
			}
			total += size
		}
		paths = append(paths, p)
		stdin.WriteString(abs + "\n")
	}
	if len(paths) == 0 {
		return ""
	}
	shas, err := gitIn(root, []byte(stdin.String()), "hash-object", "-w", "--no-filters", "--stdin-paths")
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(shas), "\n")
	if len(lines) != len(paths) {
		return ""
	}
	var b strings.Builder
	for i, p := range paths {
		if sha := strings.TrimSpace(lines[i]); sha != "" {
			b.WriteString(untrackedBlobPrefix + sha + " " + p + "\n")
		}
	}
	return b.String()
}

func untrackedFingerprint(path string,
	statOnly bool,
	now time.Time) string {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return ""
	}
	if statOnly && now.Sub(fi.ModTime()) > racyMtimeWindow {
		return statFingerprint(fi)
	}
	return hashFile(path)
}

func statFingerprint(fi os.FileInfo) string {
	return fmt.Sprintf("%s%d:%d", statPrefix, fi.Size(), fi.ModTime().UnixNano())
}

func untrackedUnchanged(path string,
	baseline string) bool {
	if baseline == "" {
		return false
	}
	if strings.HasPrefix(baseline, statPrefix) {
		fi, err := os.Stat(path)
		return err == nil && !fi.IsDir() && statFingerprint(fi) == baseline
	}
	return hashFile(path) == baseline
}

// hashFile returns a content fingerprint of path: a hash of the file size and its first
// maxHashBytes, plus the mtime of a longer file, whose tail the hash does not cover.
// "" on any error → treated as changed (fails toward review).
func hashFile(path string) string {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	fmt.Fprintf(h, "%d:", fi.Size())
	if fi.Size() > maxHashBytes {
		fmt.Fprintf(h, "%d:", fi.ModTime().UnixNano())
	}
	if _, err := io.CopyN(h, f, maxHashBytes); err != nil && err != io.EOF {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SkipReason explains why ChangedFiles found no usable git baseline. It exists
// because the fallback is INVISIBLE otherwise: the caller degrades to transcript
// parsing (losing full-file context, real line numbers and Bash-write detection)
// and nothing anywhere records which of the several causes fired. They need
// opposite fixes — "the UserPromptSubmit hook never recorded a baseline" is a
// broken install, while "the baseline existed and git lost it" is a GC'd dangling
// stash commit — so a bare "no baseline" line cannot be acted on.
type SkipReason string

const (
	SkipNoCwdOrSession SkipReason = "cwd or session id empty"
	SkipNotGitRepo     SkipReason = "not a git repo"
	SkipNoBaselineFile SkipReason = "no baseline recorded for this session (UserPromptSubmit hook did not run, or the scratch file was swept)"
	SkipEmptyBaseline  SkipReason = "baseline file empty"
	SkipNoRepoRoot     SkipReason = "git rev-parse --show-toplevel failed"
	// SkipBaselineGone: the baseline object is verifiably absent from the repository
	// (garbage-collected before LEO-394 pinned it under refs/leoprevent/, or the pin
	// itself failed and a prune ran). The string is unchanged so the event log's history
	// stays comparable.
	SkipBaselineGone SkipReason = "git diff against the baseline failed (the dangling stash commit was likely garbage-collected)"
	// SkipBaselineDiffFailed: the diff failed while the baseline object is still there.
	// It used to be reported as SkipBaselineGone, which sent the reader after a gc that
	// had not happened; client.log carries git's own error.
	SkipBaselineDiffFailed SkipReason = "git diff against the baseline failed with the baseline still present (see client.log for the git error)"
	// SkipCaptureFailed: UserPromptSubmit ran and the snapshot itself failed (a git
	// timeout on a large repository, most often). Distinct from SkipNoBaselineFile,
	// which means the hook never ran and needs the opposite fix.
	SkipCaptureFailed SkipReason = "the turn-start git snapshot failed (see client.log for the git error)"
	// SkipGitTimedOut: the Stop-time diff ran out of time. It used to read as
	// SkipBaselineGone, which blamed garbage collection for a slow repository.
	SkipGitTimedOut SkipReason = "git diff against the baseline timed out"
)

// ChangedFiles returns the files changed since this session's baseline, each
// with its added lines (AddedText) and full current content (FullContent,
// capped). ok=false means "no usable git baseline" → the caller should fall back
// to the transcript parser, and skip says why. ok=true with an empty slice means git authoritatively
// saw no changes (allow the stop). Untracked-but-not-ignored files are included
// as fully-added.
// BaselineInfo reports how this turn's baseline behaved, for the review event.
//
// It exists because the subtraction in dropImportedByHistory is the one step here that
// can REMOVE code from review, and an over-subtraction is silent by nature — the turn
// simply looks quieter. The client log names the dropped paths on the developer's own
// machine; these two fields are what make the same thing visible fleet-wide.
type BaselineInfo struct {
	FileDecisions *wire.FileDecisions
	// Head is the commit HEAD pointed at when the turn started, so a turn whose tree
	// moved through history can be reconstructed without the developer's reflog.
	Head string
	// ImportedDropped counts files excluded because their content was already
	// published before the turn — brought in by a checkout, pull, merge or rebase
	// rather than written by the agent.
	ImportedDropped int
	// HeadAnchored names the repositories reviewed against HEAD as a last resort,
	// because no baseline was captured for them (see headFallbackSections). Their
	// findings are SURFACED for the developer to decide on rather than applied in-turn,
	// and their diff mixes this turn's work
	// with anything already uncommitted — so a review carrying this is weaker evidence
	// than one anchored on a turn-start baseline, and every surface that shows it must
	// say so. Basenames, never absolute paths: the path is the developer's own machine.
	HeadAnchored []string
	// HeadDeclined names repositories that held work from this turn but were NOT
	// reviewed, because more than one candidate remained and nothing had named a path in
	// any of them — so which repository the turn was about is unknowable. Reported so
	// the developer is told what went unreviewed and which folder to open, rather than
	// being handed a HEAD diff of every candidate.
	HeadDeclined []string
}

// ChangedFiles is ChangedFilesWithInfo without the diagnostics, kept as the stable
// entry point for callers that do not report them.
func ChangedFiles(cwd, sessionID string) (changes []transcript.Change, ok bool, skip SkipReason, err error) {
	changes, ok, skip, _, err = ChangedFilesWithInfo(cwd, sessionID)
	return changes, ok, skip, err
}

func ChangedFilesWithInfo(cwd, sessionID string) (changes []transcript.Change, ok bool, skip SkipReason, info BaselineInfo, err error) {
	return ChangedFilesAttributed(cwd, sessionID, nil)
}

func ChangedFilesAttributed(cwd string,
	sessionID string,
	transcriptEdits func() []string) (changes []transcript.Change, ok bool, skip SkipReason, info BaselineInfo, err error) {
	// GC stale baselines here too (not only at capture): the Stop hook fires on
	// essentially every hook invocation regardless of event or git status. The active
	// session's own baseline is fresh — rewritten this turn — so it's never swept.
	cleanupStale()
	if cwd == "" || sessionID == "" {
		return nil, false, SkipNoCwdOrSession, BaselineInfo{}, nil
	}
	var fallbackInfo BaselineInfo
	rawSession := sessionID
	sections, sessionID, rerr := readSections(cwd, sessionID)

	// Nothing usable was captured. Report WHY in the terms the event log has always
	// used, and keep the two causes apart, because they need OPPOSITE fixes: a folder
	// with no repository in reach is the developer's to change, whereas repositories
	// present with no baseline recorded means our UserPromptSubmit hook never ran.
	//
	// ⚠️ That second case only became REACHABLE from a non-repo cwd here. It used to be
	// masked: `isGitRepo` was tested first and short-circuited, so a workspace folder
	// always reported "not a git repo" whether or not the prompt hook had fired.
	if len(sections) == 0 {
		switch {
		case !isGitRepo(cwd):
			// LAST RESORT before declaring the turn unreviewed: a workspace folder whose
			// repositories were never named by a tool (a shell write to a computed
			// path). Anything found is HEAD-anchored and surfaced-only.
			fb, declined := headFallbackSections(cwd, sessionID, nil)
			if len(fb) > 0 {
				sections = disambiguateLabels(fb)
				fallbackInfo = BaselineInfo{HeadAnchored: labelsOf(sections)}
				break
			}
			// Several repositories held work from this turn and none was named, so none
			// was reviewed. Report them so the notice can say which, and which one to
			// open.
			return nil, false, SkipNotGitRepo, BaselineInfo{HeadDeclined: declined}, nil
		case rerr != nil:
			if _, ferr := os.Stat(captureFailedPath(sessionID)); ferr == nil {
				return nil, false, SkipCaptureFailed, BaselineInfo{}, nil
			}
			fb, _ := headFallbackSections(cwd, sessionID, nil)
			if len(fb) == 0 {
				return nil, false, SkipNoBaselineFile, BaselineInfo{}, nil
			}
			sections = fb
			fallbackInfo = BaselineInfo{HeadAnchored: labelsOf(sections)}
		default:
			return nil, false, SkipEmptyBaseline, BaselineInfo{}, nil
		}
	}
	// A single-repo scratch anchored on a cwd that is no longer a repository (the
	// developer moved or re-opened the folder mid-session) cannot be diffed.
	single := len(sections) == 1 && sections[0].label == ""
	if single && !isGitRepo(cwd) {
		return nil, false, SkipNotGitRepo, BaselineInfo{}, nil
	}

	cc := changeCollector{decisions: wire.NewFileDecisions(), attribution: &agentAttribution{transcript: transcriptEdits, sessionID: rawSession, cwd: cwd}}
	info.FileDecisions = cc.decisions
	info.HeadAnchored = fallbackInfo.HeadAnchored
	for _, s := range sections {
		rs, dropped := cc.fromRepo(s.dir(cwd), s)
		if rs != "" {
			// One repository of several failed to diff (its dangling stash commit was
			// GC'd, say). Reviewing the others beats discarding the whole turn — but
			// this is a step that REMOVES code from review, so it is never silent.
			if single {
				return nil, false, rs, BaselineInfo{}, nil
			}
			slog.Error("vcs: repo SKIPPED — its changes were NOT reviewed this turn",
				"repo", s.label, "reason", string(rs))
			continue
		}
		info.ImportedDropped += dropped
	}
	if skip := cc.fromTurnCommits(cwd, sections); skip != "" && len(cc.changes) == 0 {
		return nil, false, skip, BaselineInfo{}, nil
	}
	// BaselineHead names ONE commit, so it is recorded only when there is one
	// repository to name. Across several it would silently describe whichever we
	// happened to walk first, and a confident wrong answer is worse than a blank.
	if single {
		info.Head = sections[0].head
	}
	if cc.headMoved && len(cc.changes) == 0 {
		return nil, true, SkipHeadMovedNoAgentEdits, info, nil
	}
	return cc.changes, true, "", info, nil
}

// readSections returns every repository's turn-start section recorded for the session, and the
// session the baseline is filed under. rerr is the cwd repository's scratch read error: the
// sections can still hold discovered repositories when it is set.
//
// Two sources, one format. The cwd repository's section comes from the file UserPromptSubmit
// wrote; every repository the agent actually edited comes from the per-repo files PreToolUse
// wrote. Concatenating them and parsing once means the discovered repos travel through exactly
// the same code as the cwd one.
func readSections(cwd, sessionID string) (sections []repoBaseline, baselineID string, rerr error) {
	originalSession := sessionID
	sessionID = baselineSession(cwd, sessionID)
	data, rerr := os.ReadFile(scratchPath(sessionID))
	if rerr != nil {
		if legacy := legacyBaseline(cwd, originalSession); legacy != nil {
			data, rerr = legacy, nil
		}
	}
	discovered := readDiscovered(sessionID)
	if rerr == nil || len(discovered) > 0 {
		if rerr != nil {
			data = nil
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		sections = disambiguateLabels(withoutSessionRepoCopies(parseBaselines(append(data, discovered...))))
	}
	return sections, sessionID, rerr
}

// repoBaseline is one repository's turn-start snapshot, parsed back out of the
// scratch file.
//
// label is "" for the cwd repository, whose paths stay unqualified so a single-repo
// turn is byte-identical to every version before workspaces existed. For a repository
// DISCOVERED at PreToolUse it is the repo directory's basename, which is the only
// non-PII name available: such a repo need not be under cwd at all, so it has no
// cwd-relative name to use.
type repoBaseline struct {
	label     string
	root      string            // absolute repo dir; empty for the cwd repository
	ref       string            // the baseline commit/tree to diff against
	head      string            // HEAD at turn start (history subtraction)
	at        int64             // turn start, unix seconds; 0 on an older scratch
	tips      []string          // remote-tracking tips at turn start
	untracked map[string]string // path → content hash, already untracked at turn start
	blobs     map[string]string
	// headOnly marks a LAST-RESORT section discovered at Stop rather than baselined at
	// turn start: its ref is HEAD, so its diff mixes this turn's work with whatever was
	// already uncommitted. See headFallbackSections.
	headOnly bool
}

// parseBaselines reads the scratch file into one entry per repository.
//
// A file with NO `#repo` header is a single-repo capture in the original format:
// line 1 is the ref, the rest is headers plus the "hash\tpath" untracked snapshot.
// That shape is parsed exactly as it always was, so an existing session's scratch
// keeps working across a plugin update.
//
// Unknown "#" headers are skipped rather than read as a ref, so a future addition to
// the format degrades to "this section has no baseline" instead of diffing against a
// nonsense revision.
func parseBaselines(data []byte) []repoBaseline {
	var out []repoBaseline
	cur := -1 // index into out, NOT a pointer: append may reallocate
	for _, ln := range strings.Split(string(data), "\n") {
		if tab := strings.IndexByte(ln, '\t'); tab > 0 {
			if cur >= 0 {
				out[cur].untracked[strings.TrimSpace(ln[tab+1:])] = ln[:tab]
			}
			continue
		}
		switch {
		case strings.HasPrefix(ln, repoSectionPrefix):
			if lbl := strings.TrimSpace(strings.TrimPrefix(ln, repoSectionPrefix)); lbl != "" {
				out = append(out, repoBaseline{label: lbl, untracked: map[string]string{}})
				cur = len(out) - 1
			}
		case strings.HasPrefix(ln, repoRootPrefix):
			if cur >= 0 {
				out[cur].root = strings.TrimSpace(strings.TrimPrefix(ln, repoRootPrefix))
			}
		case strings.HasPrefix(ln, baselineHeadPrefix):
			if cur >= 0 {
				out[cur].head = strings.TrimSpace(strings.TrimPrefix(ln, baselineHeadPrefix))
			}
		case strings.HasPrefix(ln, untrackedBlobPrefix):
			sha, path, found := strings.Cut(strings.TrimPrefix(ln, untrackedBlobPrefix), " ")
			if found && sha != "" && path != "" && cur >= 0 {
				if out[cur].blobs == nil {
					out[cur].blobs = map[string]string{}
				}
				out[cur].blobs[path] = sha
			}
		case strings.HasPrefix(ln, baselineAtPrefix):
			if v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(ln, baselineAtPrefix)), 10, 64); err == nil && cur >= 0 {
				out[cur].at = v
			}
		case strings.HasPrefix(ln, publishedTipPrefix):
			if sha := strings.TrimSpace(strings.TrimPrefix(ln, publishedTipPrefix)); sha != "" && cur >= 0 {
				out[cur].tips = append(out[cur].tips, sha)
			}
		case strings.HasPrefix(ln, "#"):
			// An unrecognised header from a newer client: ignore, never read as a ref.
		default:
			v := strings.TrimSpace(ln)
			if v == "" {
				continue
			}
			if cur < 0 { // original single-repo format: line 1 is the ref
				out = append(out, repoBaseline{untracked: map[string]string{}})
				cur = 0
			}
			if out[cur].ref == "" {
				out[cur].ref = v
			}
		}
	}
	// A section whose ref never materialised cannot be diffed against.
	kept := out[:0]
	for _, s := range out {
		if s.ref != "" {
			kept = append(kept, s)
		}
	}
	return kept
}

// changeCollector accumulates the turn's changes across every repository.
//
// The FullContent byte budget is deliberately SHARED rather than per-repo: it exists
// to bound one review request, and a workspace of eight projects must not be able to
// send eight times the context a single project can.
type changeCollector struct {
	decisions   *wire.FileDecisions
	changes     []transcript.Change
	total       int
	attribution *agentAttribution
	headMoved   bool
}

// fromRepo diffs one repository against its turn-start baseline and appends what it
// finds. It returns a SkipReason when the repository could not be diffed at all, plus
// the number of files dropped as already-published history.
//
// ⚠️ EMITTED PATHS ARE PREFIXED WITH THE REPOSITORY'S DIRECTORY in a workspace
// capture. Git reports paths relative to ITS OWN root, so two projects each holding a
// src/app.py would otherwise be indistinguishable downstream: the judge would cite a
// location matching two files, the re-wake would tell the agent to fix "src/app.py"
// without saying which, and the outcome loop would key both onto one entry. With one
// repository the prefix is empty, so paths are byte-identical to before.
func (cc *changeCollector) fromRepo(dir string, s repoBaseline) (SkipReason, int) {
	firstChange := len(cc.changes)
	root, rerr := git(dir, "rev-parse", "--show-toplevel")
	if rerr != nil {
		return SkipNoRepoRoot, 0
	}
	root = strings.TrimSpace(root)

	// Tracked changes since the baseline (name-status so we can skip deletions
	// and follow renames to the new path). -M forces rename detection even if the
	// user's config disables it (diff.renames=false), so a `git mv` reliably shows
	// up as "R…\told\tnew" — the pairing the per-file diff below depends on.
	nameStatus, derr := git(dir, "diff", "--name-status", "-M", s.ref)
	if derr != nil {
		if errors.Is(derr, errGitTimedOut) {
			return SkipGitTimedOut, 0
		}
		slog.Warn("vcs: git diff against the turn-start baseline failed", "repo", s.label, "err", derr)
		if baselineObjectMissing(dir, s.ref) {
			return SkipBaselineGone, 0 // baseline unreadable (e.g. GC'd) → fall back
		}
		return SkipBaselineDiffFailed, 0
	}
	files := trackedFiles(nameStatus)
	kept := files[:0]
	for _, file := range files {
		if !strings.Contains("/"+file.path, "/node_modules/") {
			kept = append(kept, file)
		} else {
			cc.decisions.Add("discovery", s.join(file.path), "vendored")
		}
	}
	files = kept

	untrackedSet := map[string]bool{}
	files = stagedSinceTurnStart(root, s, files, untrackedSet)

	// Untracked-but-not-ignored files (new files the diff against a tracked
	// baseline won't show). --exclude-standard honours .gitignore, so build
	// artifacts / node_modules are skipped.
	untracked, _ := git(dir, "ls-files", "--others", "--exclude-standard", "--", excludeNodeModules)
	for _, p := range strings.Split(strings.TrimSpace(untracked), "\n") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Skip a file that was ALREADY untracked at turn start AND is byte-identical
		// now — the agent didn't create or edit it this turn, so reviewing it would
		// be churn (it was wrongly reported as "added every turn"). A new file (not
		// in the snapshot) or a changed hash falls through and IS reviewed.
		if untrackedUnchanged(filepath.Join(root, p), s.untracked[p]) {
			continue
		}
		files = append(files, trackedFile{path: p})
		untrackedSet[p] = true
	}

	var protected map[string]bool
	if headMovedThroughHistory(dir, s) {
		if edits, known := cc.attribution.edits(); known {
			cc.headMoved = true
			files, protected = cc.keepAgentEdited(root, s, files, edits)
		}
	}
	before := len(files)
	originalFiles := append([]trackedFile(nil), files...)
	files = dropImportedByHistory(dir, files, s.head, s.at, s.tips, protected)
	keptPaths := map[string]bool{}
	for _, f := range files {
		keptPaths[f.path] = true
	}
	for _, f := range originalFiles {
		if !keptPaths[f.path] {
			cc.decisions.Add("discovery", s.join(f.path), "imported_history")
		}
	}
	dropped := before - len(files)
	var imported map[string]map[string]int
	if !s.headOnly {
		imported = importedAdditions(dir, s.head, s.at)
	}

	// One root handle for the whole repository: every read below is bounded by it, so
	// a path escaping the repo is refused by the OS rather than by a check of ours.
	// Opened once rather than per file — it is a directory descriptor, and on most
	// platforms it keeps referencing the right directory even if the tree is moved
	// mid-turn.
	rootDir, rootErr := os.OpenRoot(root)
	if rootErr != nil {
		return SkipNoRepoRoot, dropped
	}
	defer rootDir.Close()

	for _, tf := range files {
		p := tf.path
		if pathgate.IsSecretPath(p) {
			cc.decisions.Add("discovery", "", "secret")
			continue
		}
		if tf.deleted {
			if removed, ok := deletedContent(root, s.ref, p); ok {
				cc.changes = append(cc.changes, transcript.Change{
					FilePath: s.join(p), RepoDir: s.label, RepoRoot: root,
					RemovedText: removed, Deleted: true,
				})
			} else {
				cc.decisions.Add("discovery", s.join(p), "deleted_unavailable")
			}
			continue
		}
		// ⚠️ OPEN FIRST, THEN PROVE WHAT WAS OPENED. A repository can commit a symlink
		// (config.yaml -> /etc/passwd, or -> ./.env), and following one would egress a
		// file the developer never changed: out of the repo entirely, or in-repo but
		// deliberately excluded by gate.IsSecretPath, which matches on the PATH and so
		// never sees the target behind a link.
		//
		// The ORDER is the point, and an earlier version of this had it backwards.
		// Lstat-then-open is check-then-use: between the two calls the file can be
		// swapped for an in-repo symlink, which os.Root then follows because it stays
		// within the root — so the symlink guard was bypassable exactly when it mattered.
		// (LeoPrevent's own review caught that on this PR.)
		//
		// Reading from the descriptor we already hold is what removes the window: the
		// bytes come from the file we opened, whatever the path is swapped to afterwards.
		// SameFile then proves that descriptor was NOT reached through a link — Lstat
		// describes the link itself and Stat describes its target, so a symlink gives
		// two different files and is rejected. It fails toward skipping, which costs an
		// unreviewed file rather than an egressed one.
		//
		// NB the suggested `f.Stat()` mode test cannot work here: opening has already
		// resolved the link, so the mode is the TARGET's and ModeSymlink is never set.
		f, readErr := rootDir.Open(filepath.FromSlash(p))
		if readErr != nil {
			cc.decisions.Add("discovery", s.join(p), "unreadable")
			continue // unreadable / vanished / escapes the repo → skip
		}
		opened, statErr := f.Stat()
		onDisk, lstatErr := rootDir.Lstat(filepath.FromSlash(p))
		if statErr != nil || lstatErr != nil || !os.SameFile(opened, onDisk) {
			f.Close()
			cc.decisions.Add("discovery", s.join(p), "symlink_or_stat")
			continue // reached via a symlink, or we cannot prove it wasn't
		}
		full, readErr := io.ReadAll(f)
		f.Close()
		if readErr != nil {
			cc.decisions.Add("discovery", s.join(p), "unreadable")
			continue // unreadable → skip
		}
		// Skip binary (non-text) files: compiled artifacts (a `go build` output, a
		// .class/.o), images, archives, minified blobs, etc. They are NOT reviewable
		// source, and — unlike FullContent — a brand-new file's AddedText is the WHOLE
		// file (uncapped), so an 8–11MB binary here becomes an 8–11MB request body that
		// exceeds the server's body cap → 400 → the client fails open and the turn goes
		// UNREVIEWED. Dropping non-text files removes no real code while closing that
		// hole at the source. (Text files are never skipped here — only batched/bounded
		// downstream — so reviewable code is always sent.)
		// The skip is NEVER silent: an unreviewed file is a potential silent false
		// negative (UTF-16-encoded source matches this heuristic too, and a NUL byte
		// is a trivial way for generated code to exempt itself), so it lands in the
		// plugin log at ERROR — clearly visible, not buried.
		if isBinary(full) {
			cc.decisions.Add("discovery", s.join(p), "binary")
			if utf16BOM(full) {
				slog.Error("vcs: file SKIPPED — NOT reviewed: looks UTF-16-encoded (leoprevent reviews UTF-8 text only; re-save as UTF-8 to get it reviewed)", "path", p)
			} else {
				slog.Error("vcs: file SKIPPED — NOT reviewed: binary content (NUL byte in first 8KB; not reviewable source)", "path", p)
			}
			continue
		}
		var added, removed, diff string
		var addedNums, removedAt []int
		// An untracked file from before the turn with no readable turn-start copy: something in it
		// may have changed (or only its mtime did), but which lines cannot be told.
		linesUnknown := false
		if untrackedSet[p] && s.blobs[p] != "" {
			var derr error
			diff, derr = diffUntrackedBlob(root, s.blobs[p], full)
			if derr != nil {
				slog.Warn("vcs: untracked file diff against its turn-start content failed; its findings cannot be placed on added lines", "path", p, "err", derr)
				diff = ""
				linesUnknown = true
				added, addedNums = wholeFileAdded(full)
			} else {
				added = addedLines(diff)
				addedNums = addedLineNumbers(diff)
				removed, removedAt = removedLines(diff, limits.MaxChangedFileBytes)
			}
		} else if untrackedSet[p] {
			if s.untracked[p] != "" {
				linesUnknown = true
				slog.Info("vcs: untracked file has no turn-start content snapshot (over the size cap, or an older baseline); its findings cannot be placed on added lines", "path", p)
			}
			added, addedNums = wholeFileAdded(full)
		} else {
			// p is repo-root-relative (git diff output is, regardless of cwd), but a
			// git pathspec resolves relative to the -C dir. Run this from `root`, NOT
			// cwd: under a subdirectory cwd the pathspec would otherwise be read as
			// cwd/p, match nothing, and yield an empty AddedText — which the inert
			// gate then treats as "nothing added" and SILENTLY skips review (the
			// monorepo/subdir review-bypass bug).
			//
			// For a RENAMED file the pathspec must cover BOTH the old and the new
			// path: limited to the new path alone, git cannot pair the rename with
			// the old path's deletion, so a `git mv`'d file renders as 100% added →
			// AddedLines = 1..N → every PRE-EXISTING vuln in a file the agent merely
			// MOVED would be classified INTRODUCED and force-fixed downstream
			// (violating the safety invariant: only code the agent demonstrably
			// wrote may be force-fixed). With both paths (and -M) git emits only the
			// genuinely-changed lines; a pure rename yields an empty AddedText,
			// which the inert gate deliberately fails TOWARD review.
			args := []string{"-M", s.ref, "--"}
			if tf.oldPath != "" {
				args = append(args, tf.oldPath)
			}
			args = append(args, p)
			var derr error
			if diff, derr = patchDiff(root, args...); derr != nil {
				slog.Warn("vcs: file diff against the baseline failed; its findings cannot be placed on added lines", "path", p, "err", derr)
			}
			added = addedLines(diff)
			addedNums = addedLineNumbers(diff)
			removed, removedAt = removedLines(diff, limits.MaxChangedFileBytes)
		}
		// ⚠️ A HEAD-ONLY SECTION SENDS NO LINE NUMBERS, AND THAT IS THE SAFETY PROPERTY.
		// Its ref is HEAD, so its "added" lines are this turn's work PLUS anything the
		// developer had uncommitted — indistinguishable. Positional anchoring would
		// therefore read the developer's own earlier work as INTRODUCED, and the re-wake
		// asks the agent to apply an introduced finding's fix in-turn without checking
		// first — so it would edit code the agent never wrote. With no line numbers the
		// server cannot place a finding and `unsureIsPreexisting` classifies it
		// PRE-EXISTING, which is surfaced for the developer to fix now or later and
		// never edited on its own. Under-claiming is the only safe direction, and it is
		// the same call `classifyFindings` makes everywhere else. linesUnknown is the same case.
		if !untrackedSet[p] && len(imported[p]) > 0 {
			addedNums = withoutImportedLines(addedNums, full, imported[p], p)
		}
		anchors := append(append([]int(nil), addedNums...), removedAt...)
		if s.headOnly || linesUnknown {
			addedNums = nil
		}
		ch := transcript.Change{FilePath: s.join(p), RepoDir: s.label, RepoRoot: root, AddedText: added, AddedLines: addedNums, RemovedText: removed, RemovedAt: removedAt, RenamedFrom: tf.oldPath}
		ch.BlobSHA = BlobID(root, p, full)
		if !s.headOnly && !untrackedSet[p] {
			withBase(&ch, root, s.ref, basePath(tf), diff)
		} else if !s.headOnly && s.blobs[p] != "" && diff != "" {
			ch.BaseBlobSHA, ch.Hunks = validBlobID(s.blobs[p]), editHunks(diff)
			if ch.BaseBlobSHA == "" || ch.Hunks == nil {
				ch.BaseBlobSHA, ch.Hunks = "", nil
			}
		}
		// FullContent is the surrounding context; cap per-file and in total so a
		// large change set can't blow the judge's token budget. Over-budget files
		// still carry AddedText, so they are reviewed — just without full context.
		ch.WholeText = string(full)
		if body, start := wire.SliceAround(ch.WholeText, anchors, limits.MaxChangedFileBytes); cc.total+len(body) <= limits.MaxChangedTotalBytes {
			ch.FullContent = body
			if len(body) < len(full) {
				cc.decisions.Add("discovery", s.join(p), "context_sliced")
			}
			if start > 1 {
				ch.BodyStartLine = start
				ch.ImportSource = capBytes(ch.WholeText, limits.MaxChangedFileBytes)
			}
			cc.total += len(body)
		} else {
			cc.decisions.Add("discovery", s.join(p), "context_budget")
		}
		cc.changes = append(cc.changes, ch)
	}
	if !s.headOnly {
		keepUnprovenHistoryUnattributed(root, s.head, "HEAD", s.at, []string{root}, cc.changes[firstChange:])
	}
	return "", dropped
}

func wholeFileAdded(full []byte) (string, []int) {
	n := len(strings.Split(strings.TrimRight(string(full), "\n"), "\n"))
	nums := make([]int, 0, n)
	for i := 1; i <= n; i++ {
		nums = append(nums, i)
	}
	return string(full), nums
}

func diffUntrackedBlob(root string,
	base string,
	full []byte) (string, error) {
	cur, err := gitIn(root, full, "hash-object", "-w", "--no-filters", "--stdin")
	if err != nil {
		return "", err
	}
	return patchDiff(root, base, strings.TrimSpace(cur))
}

// patchDiff runs `git diff` for a patch the parsers here can read whatever the developer's
// configuration: an external diff tool, a textconv filter or forced colour would leave no
// parseable added line, and every finding would then count as pre-existing.
//
// A `-diff` or `binary` attribute prints "Binary files differ" for text too, so that answer is
// asked again as text, and kept only when neither side holds a NUL anywhere (a real binary's old
// bytes must not be read as removed code). The changed lines alone cannot show that, so the check
// reads the diff with both sides whole.
func patchDiff(root string, args ...string) (string, error) {
	flags := []string{"diff", "--no-ext-diff", "--no-textconv", "--no-color"}
	out, err := git(root, append(flags, args...)...)
	if err != nil || !strings.Contains(out, "\nBinary files ") || strings.Contains(out, "\n@@ ") {
		return out, err
	}
	flags = append(flags, "--text")
	whole, werr := git(root, append(append(slices.Clone(flags), "--unified="+strconv.Itoa(math.MaxInt32)), args...)...)
	if werr != nil || strings.Contains(whole, "\x00") {
		return out, nil
	}
	text, terr := git(root, append(flags, args...)...)
	if terr != nil {
		return out, nil
	}
	return text, nil
}

// join qualifies a repo-root-relative path with the repository's directory, so paths
// from different repositories in one workspace cannot collide. Slash-separated
// throughout: these are wire paths, and git emits slashes on every platform.
func (s repoBaseline) join(p string) string {
	if s.label == "" {
		return p
	}
	return s.label + "/" + p
}

// dir is the repository's directory on disk: the recorded absolute root for a
// PreToolUse-discovered repo, else cwd (the repository the session started in).
func (s repoBaseline) dir(cwd string) string {
	if s.root != "" {
		return s.root
	}
	return cwd
}

// trackedFile is one reviewable entry from `git diff --name-status`: the current
// (new) path, plus — for a rename — the pre-move path, which the per-file diff
// needs in its pathspec so git can pair the rename instead of rendering the
// whole moved file as added.
func stagedSinceTurnStart(root string,
	s repoBaseline,
	files []trackedFile,
	untrackedSet map[string]bool) []trackedFile {
	if s.headOnly || len(s.untracked) == 0 {
		return files
	}
	kept := files[:0]
	for _, f := range files {
		if f.deleted || f.oldPath != "" || s.untracked[f.path] == "" {
			kept = append(kept, f)
			continue
		}
		if untrackedUnchanged(filepath.Join(root, f.path), s.untracked[f.path]) {
			continue
		}
		untrackedSet[f.path] = true
		kept = append(kept, f)
	}
	return kept
}

type trackedFile struct {
	path    string // repo-root-relative current path (the file to read/review)
	oldPath string // non-empty only for a rename ("R<score>\told\tnew")
	deleted bool   // the turn removed the whole file: read it from the baseline, not disk
}

// trackedFiles extracts the reviewable files from `git diff --name-status`
// output. A deletion is kept, marked, so its former content can be read from the
// baseline: deleting a whole guard or middleware file is a removed protection too
// (LEO-483). A rename resolves to the new path but KEEPS the
// old one (see trackedFile). A copy ("C<score>\tsrc\tdst", only emitted under
// explicit --find-copies) deliberately keeps the plain new-path behavior — the
// copied content IS newly placed by the agent this turn, so reviewing it as
// fully added is correct.
func trackedFiles(nameStatus string) []trackedFile {
	var out []trackedFile
	for _, line := range strings.Split(strings.TrimSpace(nameStatus), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		status := fields[0]
		switch {
		case strings.HasPrefix(status, "D"): // deletion → former content, read from the baseline
			if len(fields) >= 2 {
				out = append(out, trackedFile{path: fields[1], deleted: true})
			}
		case strings.HasPrefix(status, "R"): // rename → new path, remember the old
			if len(fields) >= 3 {
				out = append(out, trackedFile{path: fields[2], oldPath: fields[1]})
			}
		case strings.HasPrefix(status, "C"): // copy → new path (content is newly placed)
			if len(fields) >= 3 {
				out = append(out, trackedFile{path: fields[2]})
			}
		default:
			if len(fields) >= 2 {
				out = append(out, trackedFile{path: fields[1]})
			}
		}
	}
	return out
}

// fileHeaderPrefix opens each file's section of a unified diff. Inside a hunk every line starts
// with ' ', '+', '-' or '\', so it ends the hunk before it: the '---' and '+++' that follow are
// headers, while the same text inside a hunk is content ("++count;" added is "+++count;").
const fileHeaderPrefix = "diff --git "

// addedLines returns the added lines of a unified diff's hunks, newline-joined.
func addedLines(diff string) string {
	var b strings.Builder
	inHunk := false
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, fileHeaderPrefix):
			inHunk = false
		case strings.HasPrefix(line, "@@ "):
			inHunk = true
		case inHunk && strings.HasPrefix(line, "+"):
			b.WriteString(line[1:])
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// hunkHeaderRE captures the new-file starting line of a unified-diff hunk:
// "@@ -12,7 +34,9 @@" → 34. The count is optional ("@@ -0,0 +1 @@").
var hunkHeaderRE = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// addedLineNumbers returns the 1-based NEW-FILE line numbers of the '+' lines in a
// unified diff, walking each hunk from its header's new-file start. This is the
// POSITIONAL truth for "what did the agent add this turn" — unlike matching added
// CONTENT, it distinguishes two identical lines (a pre-existing line and an added
// copy of it), the copy-paste case where an agent mirrors an existing handler.
// Numbering matches FullContent (the after-image), so the server can test a finding's
// cited line directly.
//
// A diff with at least one hunk but no '+' line (a pure deletion) returns an EMPTY,
// non-nil slice, not nil: "positionally known, nothing added" is a different fact from
// "no positional basis" (no diff, a HEAD-only section), and the server keys removal-point
// anchoring on the difference (LEO-501, api.isRemovalPoint). wire.ChangedFile.AddedLines
// carries it as [] versus absent.
func addedLineNumbers(diff string) []int {
	var nums []int
	newLine := 0 // 0 = before the first hunk
	for _, line := range strings.Split(diff, "\n") {
		if m := hunkHeaderRE.FindStringSubmatch(line); m != nil {
			newLine, _ = strconv.Atoi(m[1])
			if nums == nil {
				nums = []int{}
			}
			continue
		}
		if strings.HasPrefix(line, fileHeaderPrefix) {
			newLine = 0
		}
		if newLine == 0 {
			continue // diff header (incl. +++ / ---) before any hunk
		}
		switch {
		case strings.HasPrefix(line, "+"): // added line → record + advance new-file counter
			nums = append(nums, newLine)
			newLine++
		case strings.HasPrefix(line, "-"): // removed → does NOT advance the new-file counter
		case strings.HasPrefix(line, `\`): // "\ No newline at end of file" → ignore
		case line == "": // trailing split artifact → ignore
		default: // context line (leading space) → advances the new-file counter
			newLine++
		}
	}
	return nums
}

// removedLines returns the REMOVED lines of a unified diff (single '-', excluding the
// '---' file header), newline-joined, and index-aligned with them the 1-based
// NEW-FILE line each sat directly above: the new-file counter at that point, which a
// removed line does not advance, so a contiguous removed block shares one anchor.
//
// Without these the judge sees only what is LEFT: a deleted guard, or a check
// rewritten into a weaker one (`if (!user || user.archivedAt)` → `if (!user)`), is
// invisible, because the after-image and the added lines both look harmless on their
// own. They are context for the reviewer, never a classification signal.
//
// Bounded by max bytes, cut at a whole line so text and anchors stay paired: a
// mass deletion is not a reason to blow the request, and the first removed lines of
// a file are as good a signal as any.
func removedLines(diff string, max int) (string, []int) {
	var b strings.Builder
	var at []int
	newLine := 0 // 0 = before the first hunk
	for _, line := range strings.Split(diff, "\n") {
		if m := hunkHeaderRE.FindStringSubmatch(line); m != nil {
			newLine, _ = strconv.Atoi(m[1])
			// A hunk that only deletes reports its new-file start as the line BEFORE
			// the removal ("@@ -5,2 +4,0 @@"), so the block sits above the next one.
			if hunkNewCountZeroRE.MatchString(line) {
				newLine++
			}
			continue
		}
		if strings.HasPrefix(line, fileHeaderPrefix) {
			newLine = 0
		}
		if newLine == 0 {
			continue // diff header (incl. +++ / ---) before any hunk
		}
		switch {
		case strings.HasPrefix(line, "-"):
			if b.Len()+len(line) > max {
				return b.String(), at
			}
			b.WriteString(line[1:])
			b.WriteByte('\n')
			at = append(at, newLine)
		case strings.HasPrefix(line, "+"):
			newLine++
		case strings.HasPrefix(line, `\`), line == "":
		default: // context line
			newLine++
		}
	}
	return b.String(), at
}

// deletedContent reads a wholly deleted file's former content from the baseline ref, for
// the judge to see what the deletion took away. Every refusal the on-disk path makes is
// made here too, BEFORE anything is read: a secret path is never read (the path test is
// all `git show` needs to be skipped), a symlink or submodule entry is not file content,
// and a binary is not reviewable. Capped in whole lines like any removed text.
func deletedContent(root, ref, p string) (string, bool) {
	if pathgate.IsSecretPath(p) {
		return "", false
	}
	entry, err := git(root, "ls-tree", ref, "--", p)
	if err != nil || !(strings.HasPrefix(entry, "100644 ") || strings.HasPrefix(entry, "100755 ")) {
		return "", false // not a regular file at the baseline (symlink 120000, submodule 160000)
	}
	body, err := git(root, "show", ref+":"+p)
	if err != nil || body == "" {
		return "", false
	}
	if isBinary([]byte(body)) {
		slog.Info("vcs: deleted file not reviewed: binary content", "path", p)
		return "", false
	}
	var b strings.Builder
	for _, ln := range strings.SplitAfter(body, "\n") {
		if b.Len()+len(ln) > limits.MaxChangedFileBytes {
			break
		}
		b.WriteString(ln)
	}
	return b.String(), b.Len() > 0
}

// hunkNewCountZeroRE matches a hunk header whose new-file side is empty ("+4,0"),
// i.e. a pure deletion, where git reports the start as the line before the removal.
var hunkNewCountZeroRE = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+\d+,0 @@`)

// capBytes truncates s to at most n bytes on a rune boundary, appending a marker.
// isBinary reports whether b looks like a binary (non-text) file, using git's own
// heuristic: a NUL byte within the first 8000 bytes. UTF-8/ASCII source code never
// contains NUL bytes; the known misclassification is UTF-16-encoded source (NULs
// throughout — old PowerShell Out-File, Notepad "Unicode" saves), which is rare and
// loudly logged at the skip site rather than transcoded.
func isBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// utf16BOM reports whether b starts with a UTF-16 byte-order mark (FF FE little-
// endian / FE FF big-endian) — the "this is text, just not UTF-8" case of isBinary,
// called out separately in the skip log so the developer knows re-saving as UTF-8
// gets the file reviewed.
func utf16BOM(b []byte) bool {
	return len(b) >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))
}

func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n… [truncated]\n"
}

// utf8RuneStart reports whether b is the first byte of a UTF-8 rune.
func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// isGitRepo reports whether cwd is inside a git work tree.
func isGitRepo(cwd string) bool {
	_, err := git(cwd, "rev-parse", "--is-inside-work-tree")
	return err == nil
}

// RepoRoot returns the absolute repo-root path for cwd (the toplevel of the git
// work tree), or "" when cwd is not in a git repo / git errors. It's the anchor the
// cross-file import resolver joins repo-relative changed-file paths against to read
// imported helpers. "" → the cloud tier skips import resolution (degraded, never an
// error), mirroring the ChangedFiles git-vs-fallback split.
func RepoRoot(cwd string) string {
	out, err := git(cwd, "rev-parse", "--show-toplevel")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// RepoOrigin returns the repo's origin remote, NORMALIZED to "host/org/repo" — the
// stable "app" identifier for analytics (same for every developer on the repo,
// unlike the local directory name). Any embedded credentials are stripped so a
// token never lands in a log.
//
// It returns "" whenever it cannot produce a genuine shared identifier: no origin,
// not a git repo, an EMPTY cwd (the hook stdin occasionally carries one, and
// `git -C ""` fails), or a remote that is a local filesystem path rather than a URL
// (see normalizeOrigin — such a path can embed the developer's username and would
// egress as metadata on every cloud turn). The field is optional everywhere, so an
// absent repo just means that turn isn't attributed to an app; the review proceeds
// either way.
func RepoOrigin(cwd string) string {
	out, err := git(cwd, "config", "--get", "remote.origin.url")
	if err != nil {
		return ""
	}
	return normalizeOrigin(out)
}

// RepoIdentity names the repository at cwd for state kept on this machine: RepoOrigin when it
// has one, otherwise the absolute path of its shared git directory. Every worktree of a
// repository has the same of either, unlike its folder, so a session in a worktree finds what a
// session in the main checkout kept. "" when cwd isn't in a repository.
//
// ⚠️ LOCAL ONLY. The fallback is a filesystem path that embeds the developer's username; it must
// never be sent anywhere (see normalizeOrigin). Use RepoOrigin for anything that leaves the machine.
func RepoIdentity(cwd string) string {
	if cwd == "" {
		return ""
	}
	if o := RepoOrigin(cwd); o != "" {
		return o
	}
	dir, err := git(cwd, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return ""
	}
	return "local:" + strings.TrimSpace(dir)
}

// normalizeOrigin reduces a git remote URL to "host/org/repo": it strips the
// scheme, any "user[:pass]@" credentials, and a trailing ".git", and rewrites the
// scp-like "git@host:org/repo" form. Returns "" for empty input.
//
// It returns "" for anything that is NOT a remote URL — most importantly a LOCAL
// FILESYSTEM PATH (`/Users/alice/src/app`, `C:\src\app`, `file:///…`), which git
// accepts as a perfectly valid remote (a clone from a local mirror or another
// worktree). Such a path is not a shared "app" identity, and worse, a developer's
// home directory embeds their USERNAME — and `repo` egresses as metadata on EVERY
// cloud turn (including `/telemetry`, which sends no code), then lands in the
// review-event log and both dashboards. `developer` is the field documented as
// carrying PII; `repo` is documented as a normalized, shareable identifier, so a
// local path leaking through here is unexpected PII egress, not just a cosmetic
// analytics wart.
//
// Failing to "" is the safe direction: the field is optional everywhere (an absent
// repo simply means that turn isn't attributed to an app), whereas a bogus value
// both fragments per-app rollups and egresses the path.
func normalizeOrigin(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimSuffix(s, ".git")
	if strings.Contains(s, "://") {
		// scheme://[user[:pass]@]host/path
		scheme := s[:strings.Index(s, "://")]
		s = s[strings.Index(s, "://")+3:]
		if at := strings.LastIndex(s, "@"); at >= 0 {
			s = s[at+1:]
		}
		// file:// is a local path wearing a URL costume — no host, nothing shareable.
		if strings.EqualFold(scheme, "file") {
			return ""
		}
		return validHostPath(s)
	}
	// scp-like: [user@]host:org/repo
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	// A local path has no "host:" part at all. Reject before the colon rewrite, which
	// would otherwise pass an absolute path straight through unchanged.
	if isLocalPath(s) {
		return ""
	}
	return validHostPath(strings.Replace(s, ":", "/", 1))
}

// isLocalPath reports whether s looks like a filesystem path rather than a remote.
// Covers POSIX absolute (`/src/app`), home-relative (`~/src/app`), explicitly
// relative (`./app`, `../app`), and Windows (`C:\src\app`, `\\server\share`).
func isLocalPath(s string) bool {
	switch {
	case s == "":
		return true
	case strings.HasPrefix(s, "/"), strings.HasPrefix(s, "~"):
		return true
	case strings.HasPrefix(s, "./"), strings.HasPrefix(s, "../"):
		return true
	case strings.HasPrefix(s, `\\`): // UNC share
		return true
	case len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/'):
		return true // Windows drive letter, e.g. C:\src or C:/src
	}
	return false
}

// validHostPath keeps only a "host/path" that actually names a host: it must have a
// path component, and the host (minus any ":port") must contain a dot or be
// "localhost". A bare word like "mirror" is an internal alias that means something
// different on each developer's machine, so it can't attribute across a team.
// Anything else yields "" rather than a half-parsed identifier.
func validHostPath(s string) string {
	s = strings.Trim(s, "/")
	host, path, ok := strings.Cut(s, "/")
	if !ok || host == "" || path == "" {
		return ""
	}
	// A self-hosted remote may carry a port (bitbucket on :7990, gitea on :3000).
	// Judge the hostname itself, not the "host:port" pair.
	if h, _, hasPort := strings.Cut(host, ":"); hasPort {
		host = h
	}
	if host == "localhost" || strings.Contains(host, ".") {
		return wire.CanonicalRepo(s)
	}
	return ""
}

// Developer returns the git user as "Name <email>" — the attribution for analytics
// ("which engineer"), or "" when this machine has no resolvable identity at all.
//
// Prefer DeveloperFrom, which reports WHERE the answer came from. This wrapper exists
// for the callers that only need the string (clirun, enroll).
func Developer(cwd string) string {
	id, _ := DeveloperFrom(cwd)
	return id
}

// DeveloperFrom returns the git identity and the wire.Dev* source that produced it.
//
// alsoTry names further directories to read CONFIG from when the turn's own directory
// has none — in practice the roots of the repositories this turn changed. `git config`
// merges global and repo-local settings, so reading it from a subdirectory of a repo
// already sees that repo's config and these add nothing; what they cover is the turn
// whose cwd is a folder HOLDING repositories rather than being one, where a per-repo
// identity is real and simply out of scope from the parent. Same asymmetry Repo already
// corrects for via soleRepoOrigin.
//
// ⚠️ THE SOURCE IS NOT DECORATION: THE THREE OUTCOMES NEED DIFFERENT FIXES, and until
// this existed all three were the same empty string. A configured identity is the one
// we want; a SYNTHESIZED one means the machine has no git identity and the value is a
// `user@host` string that looks like an address and is not; nothing at all means even
// git declined to guess. Live on 2026-09-01 a seat ran 123 turns over two weeks with
// no identity, and because "unconfigured" was indistinguishable from every other
// blank, nothing anywhere said so — see the DevSource docs in plugin/wire.
//
// ⚠️ AND `git config --get` IS NOT THE ONLY WAY TO ASK. It reads CONFIG and reports
// nothing when the keys are unset, whereas `git var GIT_AUTHOR_IDENT` asks git to
// RESOLVE an identity, which falls back to the OS passwd entry's name plus
// user@hostname. On the affected machine the second answered where the first did not,
// so an identity was available all along and we asked the one way that returns "".
func DeveloperFrom(cwd string, alsoTry ...string) (string, string) {
	if id := configuredDeveloper(cwd); id != "" {
		return id, wire.DevSourceConfig
	}
	for _, dir := range alsoTry {
		if dir == "" || sameDir(dir, cwd) {
			continue
		}
		if id := configuredDeveloper(dir); id != "" {
			return id, wire.DevSourceRepo
		}
	}
	// git's own resolution, LAST: a real configured identity anywhere in the turn beats
	// a value assembled from a hostname, so this may only answer once nothing else has.
	if id := authorIdent(cwd); id != "" {
		return id, wire.DevSourceIdent
	}
	return "", wire.DevSourceNone
}

// configuredDeveloper reads user.name / user.email, falling back to whichever is set.
func configuredDeveloper(cwd string) string {
	name := gitConfig(cwd, "user.name")
	email := gitConfig(cwd, "user.email")
	switch {
	case name != "" && email != "":
		return name + " <" + email + ">"
	case name != "":
		return name
	case email != "":
		return "<" + email + ">"
	default:
		return ""
	}
}

// authorIdent asks git to resolve an author identity and returns just the "Name <email>"
// half, or "" when git cannot determine one.
//
// The output is `Name <email> <unix-seconds> <tz>`, so the trailing timestamp MUST be cut
// — shipping it would put a different `developer` string on every single turn, which is
// one row per turn on the leaderboard. And git prints "Author identity unknown" rather
// than an ident when it has nothing, so the result is parsed rather than trusted: an
// address is required, and the '@' test is what tells a real parse from that message.
func authorIdent(cwd string) string {
	out, err := git(cwd, "var", "GIT_AUTHOR_IDENT")
	if err != nil {
		return ""
	}
	return parseAuthorIdent(out)
}

// parseAuthorIdent cuts `Name <email> 1788266145 +0200` down to `Name <email>`, or
// returns "" for anything that is not an ident. Pure, so the parse is testable without
// depending on what identity the machine running the tests happens to have.
func parseAuthorIdent(out string) string {
	s := strings.TrimSpace(out)
	end := strings.LastIndex(s, ">")
	if end < 0 {
		return "" // "Author identity unknown", or anything else git chose to say
	}
	s = strings.TrimSpace(s[:end+1])
	start := strings.LastIndex(s, "<")
	if start < 0 || !strings.Contains(s[start:], "@") {
		return ""
	}
	return s
}

// gitConfig reads a single git config value, "" on any error.
func gitConfig(cwd, key string) string {
	out, err := git(cwd, "config", "--get", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// git runs `git -C cwd <args...>` with a timeout and returns stdout.
//
// core.quotePath=false is essential: by default git C-quotes any path with a
// non-ASCII byte (e.g. `"na\303\257ve.py"`) in diff/ls-files output. We'd then
// read that quoted string as a literal filename, os.ReadFile would fail, and the
// changed file would be SILENTLY DROPPED from review (a false negative). Disabling
// it makes git emit raw UTF-8 paths that round-trip through ReadFile and pathspecs.
//
// diff.suppressBlankEmpty=false keeps the leading space of a blank context line, which the
// line counters need: without it every added line below one is numbered too low.
//
// An EMPTY cwd is REFUSED rather than passed to git. `git -C ""` is a silent NO-OP:
// git does not error, it simply runs in the HOOK PROCESS's own working directory —
// wherever the agent happened to launch it. Every result then describes some
// arbitrary repo instead of the developer's project:
//
//   - RepoOrigin returns ANOTHER REPO'S identity, so the turn is filed under the
//     wrong app in the dashboards (silent misattribution — worse than a blank, which
//     at least reads as "unknown").
//   - CaptureBaseline / ChangedFiles snapshot and diff the WRONG tree, so the review
//     sees files the agent never touched, or misses the ones it did.
//
// The hook stdin does occasionally carry no cwd, so this is a real path, not a
// theoretical one. Failing to an error makes every caller degrade the way it already
// handles "not a git repo": no baseline (transcript fallback), no repo identity, no
// import resolution. All of those are honest; a confident wrong answer is not.
var errNoCwd = errors.New("vcs: empty cwd — refusing to run git in the hook process's own directory")

func git(cwd string, args ...string) (string, error) {
	return gitEnv(gitTimeout, nil, cwd, args...)
}

// gitEnv runs git with a timeout and extra environment.
//
// Every call sets GIT_OPTIONAL_LOCKS=0, so a git that can skip an optional lock (the
// index refresh `git status`-style commands do as a side effect) does, and the plugin
// never contends with the developer's own git for one. On timeout git gets SIGTERM
// first and SIGKILL only gitTermGrace later: SIGTERM lets it remove any lock it does
// hold, SIGKILL leaves it behind. Where SIGTERM cannot be sent (Windows) it is killed
// at once, as before.
func gitEnv(timeout time.Duration, env []string, cwd string, args ...string) (string, error) {
	return gitExec(timeout, env, nil, cwd, args...)
}

func gitIn(cwd string,
	stdin []byte,
	args ...string) (string, error) {
	return gitExec(gitTimeout, nil, stdin, cwd, args...)
}

func gitExec(timeout time.Duration,
	env []string,
	stdin []byte,
	cwd string,
	args ...string) (string, error) {
	if strings.TrimSpace(cwd) == "" {
		return "", errNoCwd
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	full := append([]string{"-C", cwd, "-c", "core.quotePath=false", "-c", "diff.suppressBlankEmpty=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(append(os.Environ(), "GIT_OPTIONAL_LOCKS=0"), env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = gitTermGrace
	out, err := cmd.Output()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		verb := ""
		if len(args) > 0 {
			verb = args[0]
		}
		return string(out), fmt.Errorf("git %s: %w after %s", verb, errGitTimedOut, timeout)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if msg := strings.TrimSpace(string(ee.Stderr)); msg != "" {
			if r := []rune(msg); len(r) > gitStderrCap {
				msg = string(r[:gitStderrCap])
			}
			return string(out), fmt.Errorf("%w: %s", err, msg)
		}
	}
	return string(out), err
}

const gitStderrCap = 300

// scratchPath is the per-session baseline file under the per-user scratch dir.
func scratchPath(sessionID string) string {
	return filepath.Join(scratch.Dir("baselines"), sanitize(sessionID))
}

// promptPath holds the agent's id for the prompt the current baseline was captured at.
func promptPath(sessionID string) string { return scratchPath(sessionID) + ".prompt" }

// RecordBaselinePrompt notes which prompt the baseline just captured for sessionID
// belongs to, so a later UserPromptSubmit can tell a new turn from a mid-turn delivery
// into this one (see BaselinePromptID). An empty promptID REMOVES the record rather than
// leaving the previous turn's id behind, which could otherwise match a later prompt and
// keep a baseline that should have moved. Best-effort: a lost record only costs the
// next mid-turn delivery its protection, never a review.
func RecordBaselinePrompt(cwd, sessionID, promptID string) {
	if cwd == "" || sessionID == "" {
		return
	}
	path := promptPath(scopedSession(cwd, sessionID))
	if promptID == "" {
		_ = os.Remove(path)
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(path, []byte(promptID), 0o600)
}

// BaselinePromptID is the prompt id RecordBaselinePrompt stored with the current
// baseline, or "" when none was recorded (an agent that sends no id, an older client, a
// swept scratch). "" never matches, so the caller re-baselines: the pre-existing
// behaviour.
func BaselinePromptID(cwd, sessionID string) string {
	if cwd == "" || sessionID == "" {
		return ""
	}
	data, err := os.ReadFile(promptPath(scopedSession(cwd, sessionID)))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func backgroundPath(sessionID string) string { return scratchPath(sessionID) + ".background" }

func MarkBackgroundWork(
	cwd, sessionID string,
) {
	if cwd == "" || sessionID == "" {
		return
	}
	path := backgroundPath(scopedSession(cwd, sessionID))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(path, nil, 0o600)
}

func ClearBackgroundWork(
	cwd, sessionID string,
) {
	if cwd == "" || sessionID == "" {
		return
	}
	_ = os.Remove(backgroundPath(scopedSession(cwd, sessionID)))
}

func tasksPath(sessionID string) string { return scratchPath(sessionID) + ".tasks" }

func RecordKnownBackgroundTasks(
	cwd, sessionID string,
	ids []string,
) {
	if cwd == "" || sessionID == "" {
		return
	}
	path := tasksPath(scopedSession(cwd, sessionID))
	if len(ids) == 0 {
		_ = os.Remove(path)
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(path, []byte(strings.Join(ids, "\n")), 0o600)
}

func KnownBackgroundTasks(
	cwd, sessionID string,
) map[string]bool {
	known := map[string]bool{}
	if cwd == "" || sessionID == "" {
		return known
	}
	data, err := os.ReadFile(tasksPath(scopedSession(cwd, sessionID)))
	if err != nil {
		return known
	}
	for _, id := range strings.Split(string(data), "\n") {
		if id = strings.TrimSpace(id); id != "" {
			known[id] = true
		}
	}
	return known
}

func BackgroundWorkPending(
	cwd, sessionID string,
) bool {
	if cwd == "" || sessionID == "" {
		return false
	}
	_, err := os.Stat(backgroundPath(scopedSession(cwd, sessionID)))
	return err == nil
}

// ClearBaseline removes a session's baseline scratch file. Used by the CLI exec
// loop to clean up after a headless run; a no-op if the file is already gone.
func ClearBaseline(
	cwd, sessionID string,
) {
	if cwd == "" || sessionID == "" {
		return
	}
	rawSession := sessionID
	sessionID = scopedSession(cwd, sessionID)
	unpinSession(cwd, sessionID, rawSession)
	_ = os.Remove(scratchPath(sessionID))
	_ = os.Remove(turnStartPath(sessionID))
	_ = os.Remove(promptPath(sessionID))
	_ = os.Remove(backgroundPath(sessionID))
	_ = os.Remove(tasksPath(sessionID))
	_ = os.Remove(stagedPath(sessionID))
	_ = os.Remove(stagedTurnPath(sessionID))
	_ = os.Remove(captureFailedPath(sessionID))
	// RemoveAll, not Remove: the discovered-repo scratch is a DIRECTORY, and Remove
	// refuses a non-empty one — so a session that discovered anything would keep its
	// baselines and hand them to the next session reusing that id.
	_ = os.RemoveAll(discoveredDir(sessionID))
}

// sanitize maps a session ID to a safe filename.
func sanitize(s string) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, s)
	// ⚠️ THE MAP ABOVE NEUTRALISES SLASHES BUT NOT THE DOT NAMES, so a session id of
	// ".." survived intact and filepath.Join then walked OUT of the scratch directory:
	// scratchPath("..") resolved to the scratch root itself. Only one level is reachable
	// (a "../.." becomes ".._..") and nothing exploited it today — the reads and writes
	// simply failed against a directory.
	//
	// It is closed rather than argued away because the session id comes straight from
	// the agent's stdin, and this package now does os.RemoveAll on a path built from it
	// (ClearBaseline, and the stale sweep). A sanitizer that permits ANY escape is one
	// edit away from that being destructive, and the cost of forbidding two names that
	// no real session id uses is nil.
	if out == "." || out == ".." || out == "" {
		return "_"
	}
	return out
}

// cleanupStale best-effort removes baseline files older than a few hours so the
// scratch dir doesn't grow without bound. Errors are ignored.
func cleanupStale() {
	dir := scratch.Dir("baselines")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-6 * time.Hour)
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			// RemoveAll: entries are now a MIX of baseline files and per-session
			// `.repos` DIRECTORIES, and Remove silently fails on a non-empty directory
			// — so plain Remove would leak every workspace session's scratch forever,
			// with nothing erroring. An active session's directory has a fresh mtime
			// (a file is added to it whenever a repo is discovered) so it is not swept.
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// dropImportedByHistory removes files whose current content was ALREADY PUBLISHED
// before this turn began — code the agent did not write, brought into the working tree
// by a git operation that rewrites it from history (checkout, switch, pull, merge,
// rebase, reset --hard).
//
// ⚠️ WHY THIS IS NEEDED AT ALL. The diff against the turn-start baseline answers "what
// differs from turn start" and is deliberately blind to authorship — that is what
// catches Bash writes, `sed -i`, generators and `--fix` formatters, and it is the whole
// reason the git baseline replaced transcript parsing. But a mid-turn checkout imports
// other people's merged commits, and the diff reports them as this turn's work. The
// consequence is not cosmetic: a finding on such a file is anchored inside AddedLines,
// so it classifies as INTRODUCED, and the re-wake tells the agent to fix introduced
// findings "directly, don't ask". Live, that flagged a permission file changed by
// somebody else's PR two hours earlier, and a compliant agent would have reverted it.
//
// ⚠️ THE TEST IS PER FILE AND CONTENT-BASED, and it has to be, because the obvious
// alternatives all fail in the dangerous direction. "Re-baseline onto the new HEAD" and
// "drop anything clean against HEAD" both look right and both silently drop the agent's
// OWN committed work — a missed vulnerability under a clean verdict, which is the one
// failure this pipeline never accepts. A file is dropped only when its content on disk
// is identical to a commit that was already reachable from a remote-tracking ref BEFORE
// the turn started. The agent's own fresh commit is not, so it stays in scope.
//
// Gated on HEAD having actually MOVED: with the tree still on the commit it started on,
// nothing can have been imported, and the check is skipped entirely.
//
// Fails toward reviewing more, at every step: no recorded header (an older client's
// scratch), an unresolvable HEAD, an unreadable tip, or a git error all subtract
// nothing. Every drop is logged, so an over-subtraction is visible rather than silent.
func dropImportedByHistory(cwd string,
	files []trackedFile,
	baseHead string,
	at int64,
	tips []string,
	protected map[string]bool) []trackedFile {
	if baseHead == "" || len(files) == 0 {
		return files
	}
	head, err := git(cwd, "rev-parse", "HEAD")
	if err != nil {
		return files
	}
	if strings.TrimSpace(head) == baseHead {
		return files // the tree never moved through history this turn
	}
	tips = tipsAtStop(cwd, baseHead, at, tips)
	if len(tips) == 0 {
		return files
	}

	// A tip can only explain the current tree if it is an ancestor of where HEAD now
	// is; an unrelated feature branch cannot. In practice that leaves one or two.
	published := map[string]bool{}
	checked := 0
	for _, tip := range tips {
		if checked >= maxTipsDiffed {
			break
		}
		if _, aerr := git(cwd, "merge-base", "--is-ancestor", tip, "HEAD"); aerr != nil {
			continue // not an ancestor, or git could not say → ignore this tip
		}
		checked++
		// Paths that DIFFER from this tip. Anything changed-since-baseline but absent
		// here is byte-identical to already-published code.
		diff, derr := git(cwd, "diff", "--name-only", tip)
		if derr != nil {
			continue
		}
		differs := map[string]bool{}
		for _, p := range strings.Split(strings.TrimSpace(diff), "\n") {
			if p = strings.TrimSpace(p); p != "" {
				differs[p] = true
			}
		}
		var same []string
		for _, tf := range files {
			if !differs[tf.path] {
				same = append(same, tf.path)
			}
		}
		for _, p := range sameAtTip(cwd, tip, same) {
			published[p] = true
		}
	}
	if len(published) == 0 {
		return files
	}

	kept := make([]trackedFile, 0, len(files))
	var dropped []string
	for _, tf := range files {
		if published[tf.path] && !protected[tf.path] {
			dropped = append(dropped, tf.path)
			continue
		}
		kept = append(kept, tf)
	}
	// Loud on purpose. Subtracting from the review set is the one thing here that can
	// hide a real change, so it is never silent — the same posture as the binary-file
	// skip above.
	slog.Info("vcs: files NOT reviewed — content already published before this turn, so the agent did not write it (a mid-turn checkout/pull/merge brought them in)",
		"dropped", len(dropped), "kept", len(kept), "paths", strings.Join(dropped, ","))
	return kept
}

// sameAtTip returns the paths whose content on disk is byte-identical to the blob at tip.
//
// ⚠️ `git diff --name-only <tip>` is NOT enough on its own: it lists tracked paths only,
// so a file the agent created this turn and has not added is absent from it and read as
// "identical to the tip". That dropped every new file of a turn that also pulled, merged
// or checked out (LEO-634: a hardcoded token went unreviewed). A path has to exist at the
// tip, with the same blob, to count as published.
func sameAtTip(
	cwd, tip string,
	paths []string,
) []string {
	if len(paths) == 0 {
		return nil
	}
	ls, err := git(cwd, append([]string{"ls-tree", "-r", "--full-tree", tip, "--"}, paths...)...)
	if err != nil {
		return nil
	}
	atTip := map[string]string{}
	for _, ln := range strings.Split(strings.TrimSpace(ls), "\n") {
		meta, p, ok := strings.Cut(ln, "\t")
		if f := strings.Fields(meta); ok && len(f) == 3 && f[1] == "blob" {
			atTip[p] = f[2]
		}
	}
	var present []string
	for _, p := range paths {
		if atTip[p] != "" {
			present = append(present, p)
		}
	}
	if len(present) == 0 {
		return nil
	}
	hashes, err := git(cwd, append([]string{"hash-object", "--"}, present...)...)
	if err != nil {
		return nil
	}
	got := strings.Split(strings.TrimSpace(hashes), "\n")
	if len(got) != len(present) {
		return nil
	}
	var same []string
	for i, p := range present {
		if strings.TrimSpace(got[i]) == atTip[p] {
			same = append(same, p)
		}
	}
	return same
}

// discoveredDir holds one file per repository found at PreToolUse for a session.
//
// ⚠️ A DIRECTORY OF FILES RATHER THAN APPENDS TO ONE, AND CONCURRENCY IS THE REASON.
// PreToolUse fires per tool call and an agent may run several in parallel, so two hook
// processes can be writing at the same instant. Appending sections to a shared file
// interleaves them and yields a scratch that parses into nonsense — silently, since a
// mangled ref just makes the diff fail and the turn fall back. One file per repository,
// named by a digest of its root, means concurrent writers never touch the same file and
// no locking is needed.
// baselinedRoot is the absolute root of the repository CaptureBaseline snapshotted for
// this session, plus whether a scratch exists at all.
//
// ⚠️ THE SECOND RETURN IS LOAD-BEARING AND NOT A CONVENIENCE. An empty root means two
// opposite things: no capture happened (cwd was not a repository, so there is nothing to
// collide with and every discovery must be recorded) or a capture happened under a client
// that recorded no root (so the caller must fall back to comparing cwd). Collapsing them
// reinstates the live bug, because the no-capture case is exactly the workspace-folder
// session this event exists for.
//
// Read from the scratch rather than recomputed from cwd because the two diverge: see the
// warning in RecordEditedRepo.
func baselinedRoot(sessionID string) (string, bool) {
	data, err := os.ReadFile(scratchPath(sessionID))
	if err != nil {
		return "", false
	}
	for _, s := range parseBaselines(data) {
		// The unqualified cwd capture; a discovered repo always carries a label, and
		// its own root is not what this answers.
		if s.label == "" {
			return s.root, true
		}
	}
	return "", true
}

func discoveredDir(sessionID string) string { return scratchPath(sessionID) + ".repos" }

// RecordEditedRepo snapshots a baseline for the repository containing editPath, unless
// one is already recorded for it. editPath may be a directory, which is what a shell `cd`
// names: a repository root is then that repository, never its parent (LEO-648).
//
// Called from the PreToolUse hook, which fires BEFORE the write lands — so the snapshot
// is taken while the repository is still untouched, which is exactly what the baseline
// has to mean. A repo is recorded at most once per session: the first tool call naming
// a file in it wins, and later calls cost one os.Stat.
//
// ⚠️ KNOWN GAP, AND IT IS THE PRICE OF DROPPING THE DIRECTORY WALK. A shell command whose
// path is computed at runtime cannot be attributed to a repository, so a shell write into a
// repo nothing has named yet is included in that repo's baseline and becomes invisible.
// It self-corrects the moment any path-naming tool touches that repo, and the cwd repo
// (where most work happens) is unaffected because UserPromptSubmit captured it. Reviewing
// less than everything is the fail-open direction this whole path takes, but it is a real
// narrowing against walking the tree, and it is why the Stop path still reports
// SkipNoBaseline when a turn discovered nothing at all.
//
// Best-effort throughout: a failure costs one repository's review, never the turn. The
// one failure returned rather than swallowed is a snapshot git could not take, so the
// hook logs it instead of the repository silently going unreviewed.
func RecordEditedRepo(editPath, cwd, sessionID string) error {
	if editPath == "" || sessionID == "" {
		return nil
	}
	target := editPath
	if !filepath.IsAbs(target) {
		// A relative tool path is resolved against cwd, which is what the agent means
		// by it. With no cwd there is nothing to resolve against, so decline rather
		// than let `git -C ""` run in the hook process's own directory (see errNoCwd).
		if cwd == "" {
			return nil
		}
		target = filepath.Join(cwd, target)
	}
	root := editedRepoRoot(target)
	if root == "" {
		return nil // the agent is writing outside any repository
	}
	// The repository captured at UserPromptSubmit is already in the scratch, unqualified.
	// Adding it again here would produce a SECOND section for the same repo — every
	// changed file twice, once bare and once under a basename label.
	//
	// ⚠️ COMPARED AGAINST THE BASELINED ROOT, NOT THE CURRENT cwd. An agent that runs
	// `cd` into a project moves the cwd Claude Code reports for the rest of the turn, so
	// the current cwd names a repository that may never have been baselined — and
	// skipping on it meant the ONE repository being edited was the one repository
	// discovery refused to record, silently (observed live 2026-08-25: a `cd` into the
	// target repo, then a heredoc, reported "no baseline recorded for this session").
	// With no recorded root — a scratch written by an older client mid-session — fall
	// back to the cwd comparison, which is what that scratch's own capture used.
	if cwd == "" {
		cwd = root
	}
	originalSession := sessionID
	sessionID = baselineSession(cwd, sessionID)
	baselined, haveScratch := baselinedRoot(sessionID)
	if sessionID == originalSession {
		sessionID = scopedSession(cwd, originalSession)
	}
	switch {
	case !haveScratch:
		// Nothing was captured at UserPromptSubmit — cwd was not a repository then — so
		// there is no section to collide with and everything must be recorded. This is
		// the live case: skipping here left the edited repo undiscoverable.
	case baselined != "":
		if sameDir(baselined, root) {
			return nil
		}
	default:
		// A scratch written by an older client, which records no root. Fall back to the
		// cwd comparison that client's own capture used.
		if cwdRoot := RepoRoot(cwd); cwdRoot != "" && sameDir(cwdRoot, root) {
			return nil
		}
	}

	marker := filepath.Join(discoveredDir(sessionID), keyFor(root))
	if _, err := os.Stat(marker); err == nil {
		return nil // already recorded this turn (the dir is cleared at UserPromptSubmit)
	}
	if err := os.MkdirAll(discoveredDir(sessionID), 0o700); err != nil {
		return nil
	}
	block, err := captureRepo(root, originalSession)
	if err != nil {
		// No marker: the next tool call into this repository retries, and the Stop
		// reviews whatever else was captured. Returned so the hook logs it.
		return fmt.Errorf("git baseline snapshot of %s failed: %w", filepath.Base(root), err)
	}
	body := repoSectionPrefix + filepath.Base(root) + "\n" +
		repoRootPrefix + root + "\n" + block
	// Written whole, to a path no other writer can pick: see discoveredDir.
	_ = os.WriteFile(marker, []byte(body), 0o600)
	return nil
}

func editedRepoRoot(target string) string {
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		if root := RepoRoot(target); root != "" {
			return root
		}
	}
	return RepoRoot(filepath.Dir(target))
}

// keyFor names a discovered repo's scratch file by a digest of its absolute root, so
// the filename leaks no path even to someone reading the scratch directory, and two repos
// can never collide on it however similar their names.
func keyFor(root string) string {
	sum := sha256.Sum256([]byte(root))
	return hex.EncodeToString(sum[:])[:32]
}

// sameDir compares two directories after resolving symlinks, so /tmp and /private/tmp
// on macOS are not read as two different repositories.
func sameDir(a, b string) bool {
	if a == b {
		return true
	}
	ra, ea := filepath.EvalSymlinks(a)
	rb, eb := filepath.EvalSymlinks(b)
	return ea == nil && eb == nil && ra == rb
}

// readDiscovered returns the recorded sections for every repository found this session,
// in a stable order so the change set does not reshuffle between turns.
func readDiscovered(sessionID string) []byte {
	entries, err := os.ReadDir(discoveredDir(sessionID))
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	root, rerr := os.OpenRoot(discoveredDir(sessionID))
	if rerr != nil {
		return nil
	}
	defer root.Close()
	var out []byte
	for _, n := range names {
		// Bounded by the directory we just listed. `n` is a ReadDir entry name, so it
		// is already a base name that cannot traverse — this makes that containment the
		// OS's business rather than a property a reader has to know, and matches how
		// fromRepo reads changed files a few functions up. Aikido flagged the plain
		// ReadFile here; the finding was not exploitable, but the guard is free.
		b, rerr := readAllFrom(root, n)
		if rerr != nil {
			continue
		}
		out = append(out, b...)
		if len(b) > 0 && b[len(b)-1] != '\n' {
			out = append(out, '\n')
		}
	}
	return out
}

// disambiguateLabels makes every label unique.
//
// ⚠️ DONE HERE, AT STOP, AND NOT WHEN EACH REPO IS RECORDED. Two repositories can share
// a basename (`api` in two projects is unremarkable), and the labels qualify paths — so
// a collision would silently merge two projects' files into one namespace, and a finding
// would cite a path matching two files. Recording time cannot fix it: each PreToolUse is
// a separate process racing the others, so two would read the same directory and pick
// the same suffix. Stop is single-process and sees every section, so the answer is
// deterministic. Sorted by root, so the same workspace labels the same way every turn.
func withoutSessionRepoCopies(
	in []repoBaseline,
) []repoBaseline {
	cwdRoot := ""
	for _, s := range in {
		if s.label == "" && s.root != "" {
			cwdRoot = s.root
		}
	}
	if cwdRoot == "" {
		return in
	}
	out := in[:0]
	for _, s := range in {
		if s.label != "" && s.root != "" && sameDir(s.root, cwdRoot) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func disambiguateLabels(in []repoBaseline) []repoBaseline {
	byLabel := map[string][]int{}
	for i, s := range in {
		if s.label != "" {
			byLabel[s.label] = append(byLabel[s.label], i)
		}
	}
	for _, idxs := range byLabel {
		if len(idxs) < 2 {
			continue
		}
		sort.Slice(idxs, func(a, b int) bool { return in[idxs[a]].root < in[idxs[b]].root })
		for n, i := range idxs {
			if n > 0 { // the first keeps the bare basename
				in[i].label = fmt.Sprintf("%s-%d", in[i].label, n+1)
			}
		}
	}
	return in
}

// readAllFrom reads one file bounded by root. Split out so the open/close pairing is
// not repeated inline in a loop, where an early `continue` could skip the Close.
func readAllFrom(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

const maxImportedCommits = 200

func importedAdditions(
	dir string,
	baseHead string,
	at int64,
) map[string]map[string]int {
	if baseHead == "" || at <= 0 {
		return nil
	}
	head, err := git(dir, "rev-parse", "HEAD")
	if err != nil || strings.TrimSpace(head) == baseHead {
		return nil
	}
	log, err := git(dir, "log", "--no-merges", "--format=%x00%ct", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "-n", strconv.Itoa(maxImportedCommits), baseHead+"..HEAD")
	if err != nil {
		return nil
	}
	out := map[string]map[string]int{}
	for _, commit := range strings.Split(log, "\x00") {
		ct, patch, _ := strings.Cut(commit, "\n")
		when, err := strconv.ParseInt(strings.TrimSpace(ct), 10, 64)
		if err != nil || when >= at {
			continue
		}
		addImportedPatch(out, patch)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func addImportedPatch(
	out map[string]map[string]int,
	patch string,
) {
	file, inHunk := "", false
	for _, ln := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(ln, fileHeaderPrefix):
			inHunk = false
		case strings.HasPrefix(ln, "@@ "):
			inHunk = true
		case !inHunk && strings.HasPrefix(ln, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(ln, "+++ "), "b/")
			if file == "/dev/null" {
				file = ""
			}
		case strings.HasPrefix(ln, "+") && file != "":
			text := strings.TrimSpace(ln[1:])
			if text == "" {
				continue
			}
			if out[file] == nil {
				out[file] = map[string]int{}
			}
			out[file][text]++
		}
	}
}

func withoutImportedLines(
	nums []int,
	full []byte,
	imported map[string]int,
	path string,
) []int {
	lines := strings.Split(string(full), "\n")
	left := make(map[string]int, len(imported))
	for k, v := range imported {
		left[k] = v
	}
	kept := make([]int, 0, len(nums))
	dropped := 0
	for _, n := range nums {
		if n >= 1 && n <= len(lines) {
			text := strings.TrimSpace(lines[n-1])
			if text != "" && left[text] > 0 {
				left[text]--
				dropped++
				continue
			}
		}
		kept = append(kept, n)
	}
	if dropped > 0 {
		slog.Info("vcs: lines a mid-turn pull or merge brought in are not counted as the agent's", "path", path, "lines", dropped)
	}
	return kept
}

func Head(cwd string) string {
	out, err := git(cwd, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func FileAt(root string,
	rev string,
	path string) (string, bool) {
	if rev == "" || path == "" || strings.HasPrefix(rev, "-") {
		return "", false
	}
	out, err := git(root, "show", rev+":"+strings.TrimPrefix(path, "/"))
	if err != nil {
		return "", false
	}
	return out, true
}
