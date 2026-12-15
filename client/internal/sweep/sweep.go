package sweep

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

const (
	SkipUnsafePath = "path outside the repository"
	SkipSecret     = "secret file, never sent"
	SkipSymlink    = "symlink, never followed"
	SkipMissing    = "not in this checkout"
	SkipTooLarge   = "larger than a review can carry"
	SkipBinary     = "not text"
	SkipTooMany    = "more findings than one request can judge"
	SkipNoLines    = "the flagged lines are not in this checkout"
	SkipExcluded   = "on a path your organisation excludes from review, never sent"
	SkipNoBaseline = "the swept commit is not in this checkout"
	SkipNoDepsFile = "no dependency file here can be read"
	SkipPrivate    = "a private package, never sent"
)

type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type File struct {
	Path    string
	Issues  int
	Content string
	Start   int
	Masked  bool
}

func ReadExcept(patterns []string) func(string, string) (string, string) {
	return func(root string,
		path string) (string, string) {
		if _, ok := pathgate.ExcludedPath(patterns, path); ok {
			return "", SkipExcluded
		}
		return Read(root, path)
	}
}

func Read(root string,
	path string) (string, string) {
	rel := strings.TrimPrefix(filepath.ToSlash(path), "/")
	clean := filepath.Clean(filepath.FromSlash(rel))
	if rel == "" || !filepath.IsLocal(clean) {
		return "", SkipUnsafePath
	}
	if pathgate.IsSecretPath(rel) {
		return "", SkipSecret
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return "", SkipMissing
	}
	defer r.Close()
	if linked(r, clean) {
		return "", SkipSymlink
	}
	f, err := r.Open(clean)
	if err != nil {
		return "", SkipMissing
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", SkipMissing
	}
	onDisk, err := r.Lstat(clean)
	if err != nil {
		return "", SkipMissing
	}
	if onDisk.Mode()&os.ModeSymlink != 0 || !os.SameFile(opened, onDisk) {
		return "", SkipSymlink
	}
	if !opened.Mode().IsRegular() {
		return "", SkipMissing
	}
	if opened.Size() > limits.MaxChangedFileBytes {
		return "", SkipTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limits.MaxChangedFileBytes+1))
	if err != nil {
		return "", SkipMissing
	}
	if len(b) > limits.MaxChangedFileBytes {
		return "", SkipTooLarge
	}
	if !utf8.Valid(b) || strings.ContainsRune(string(b), '\x00') {
		return "", SkipBinary
	}
	if strings.TrimSpace(string(b)) == "" {
		return "", SkipMissing
	}
	return string(b), ""
}

func linked(r *os.Root,
	clean string) bool {
	cur := ""
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		info, err := r.Lstat(cur)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func Batches(files []File,
	maxBytes int,
	maxFiles int,
	maxIssues int) [][]File {
	var out [][]File
	var cur []File
	bytes, issues := 0, 0
	for _, f := range files {
		if len(cur) > 0 && (bytes+len(f.Content) > maxBytes || len(cur)+1 > maxFiles || issues+f.Issues > maxIssues) {
			out = append(out, cur)
			cur, bytes, issues = nil, 0, 0
		}
		cur = append(cur, f)
		bytes += len(f.Content)
		issues += f.Issues
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

const PageFindings = 25

func Page(files []wire.SweepFile,
	swept []string,
	limit int) (page []wire.SweepFile, rest []wire.SweepFile) {
	done := map[string]bool{}
	for _, p := range swept {
		done[p] = true
	}
	issues := 0
	for _, f := range files {
		switch {
		case done[f.Path]:
		case len(rest) == 0 && (len(page) == 0 || issues+f.Issues <= limit):
			page = append(page, f)
			issues += f.Issues
		default:
			rest = append(rest, f)
		}
	}
	return page, rest
}

type Pending struct {
	ReviewID string         `json:"review_id"`
	Findings []wire.Finding `json:"findings"`
}

type Open struct {
	ReviewID string         `json:"review_id"`
	Commit   string         `json:"commit"`
	Findings []wire.Finding `json:"findings"`
	At       time.Time      `json:"at"`
}

type DependencyFinding struct {
	Rule     string `json:"rule"`
	Location string `json:"location"`
	Package  string `json:"package,omitempty"`
	Name     string `json:"name,omitempty"`
}

type DependencyOpen struct {
	ReviewID string              `json:"review_id"`
	Findings []DependencyFinding `json:"findings"`
	At       time.Time           `json:"at"`
}

// State is one repository's sweep series for one scanner. Tool names the scanner ("aikido",
// "snyk") and picks the directory it is saved in, so the two sweeps never share a series.
type State struct {
	Tool      string    `json:"-"`
	Repo      string    `json:"repo"`
	Pending   []Pending `json:"pending"`
	Open      []Open    `json:"open,omitempty"`
	Confirmed []Open    `json:"confirmed,omitempty"`
	Swept     []string  `json:"swept,omitempty"`

	Dependencies []DependencyOpen `json:"dependencies,omitempty"`
}

const OpenTTL = 14 * 24 * time.Hour

func (st *State) DropExpired(now time.Time) {
	st.Open = unexpired(st.Open, now)
	st.Confirmed = unexpired(st.Confirmed, now)
	st.Dependencies = slices.DeleteFunc(st.Dependencies, func(d DependencyOpen) bool {
		return now.Sub(d.At) >= OpenTTL || len(d.Findings) == 0
	})
}

func unexpired(list []Open,
	now time.Time) []Open {
	kept := list[:0]
	for _, o := range list {
		if now.Sub(o.At) < OpenTTL && len(o.Findings) > 0 {
			kept = append(kept, o)
		}
	}
	return kept
}

var ErrAmbiguous = errors.New("more than one finding matches")

func (st *State) FindConfirmed(reviewID string,
	location string,
	rule string) (wire.Finding, error) {
	var hits []wire.Finding
	for _, o := range st.Confirmed {
		if o.ReviewID != reviewID {
			continue
		}
		for _, f := range o.Findings {
			if f.Location == location && (rule == "" || f.Rule == rule) {
				hits = append(hits, f)
			}
		}
	}
	switch len(hits) {
	case 0:
		return wire.Finding{}, os.ErrNotExist
	case 1:
		return hits[0], nil
	}
	return wire.Finding{}, ErrAmbiguous
}

func (st *State) Settle(f wire.Finding) {
	drop := func(list []Open) []Open {
		for i := range list {
			list[i].Findings = slices.DeleteFunc(list[i].Findings, func(g wire.Finding) bool {
				return f.SweepIssue != "" && g.SweepIssue == f.SweepIssue || g.Rule == f.Rule && g.Location == f.Location
			})
		}
		return slices.DeleteFunc(list, func(o Open) bool { return len(o.Findings) == 0 })
	}
	st.Open = drop(st.Open)
	st.Confirmed = drop(st.Confirmed)
}

var userConfigDir = os.UserConfigDir

func SetUserConfigDirForTest(dir string) func() {
	prev := userConfigDir
	userConfigDir = func() (string, error) { return dir, nil }
	return func() { userConfigDir = prev }
}

func stateDir(tool string) (string, error) {
	if tool == "" || strings.ContainsAny(tool, `/\.`) {
		return "", errors.New("no scanner named for the saved sweep")
	}
	dir, err := userConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "leoprevent", tool+"-sweep"), nil
}

func stateName(repo string) string {
	sum := sha256.Sum256([]byte(repo))
	return hex.EncodeToString(sum[:8]) + ".json"
}

func Load(tool string,
	repo string) (State, error) {
	st := State{Tool: tool, Repo: repo}
	dir, err := stateDir(tool)
	if err != nil {
		return st, err
	}
	r, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	defer r.Close()
	b, err := r.ReadFile(stateName(repo))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	st.Tool, st.Repo = tool, repo
	return st, nil
}

func Save(st State) error {
	dir, err := stateDir(st.Tool)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.WriteFile(stateName(st.Repo), b, 0o600)
}

func (st *State) Take(reviewID string) (Pending, bool) {
	for i, p := range st.Pending {
		if p.ReviewID == reviewID {
			st.Pending = append(st.Pending[:i], st.Pending[i+1:]...)
			return p, true
		}
	}
	return Pending{}, false
}

type Unreadable struct {
	Finding wire.Finding
	Reason  string
}

type Recheck struct {
	Touched    []wire.Finding
	Unchanged  []wire.Finding
	Unreadable []Unreadable
	Before     []wire.ChangedFile
	After      []wire.ChangedFile
}

func Changed(root string,
	o Open,
	others []wire.ChangedFile,
	before func(root, rev, path string) (string, bool),
	read func(root, path string) (string, string)) Recheck {
	flagged := map[string]bool{}
	for _, f := range o.Findings {
		flagged[wire.ParseLocation(f.Location).Path] = true
	}
	elsewhere := OtherChanges(root, others, flagged, read)
	deleted := map[string]bool{}
	for _, c := range others {
		if c.Deleted {
			deleted[c.Path] = true
		}
	}
	type state struct {
		send   bool
		reason string
	}
	var r Recheck
	files := map[string]state{}
	for _, f := range o.Findings {
		path := wire.ParseLocation(f.Location).Path
		st, seen := files[path]
		if !seen {
			old, okOld := before(root, o.Commit, path)
			now, skip := read(root, path)
			gone := okOld && skip == SkipMissing && deleted[path]
			switch {
			case !okOld:
				st.reason = SkipNoBaseline
			case gone:
				st.send = true
			case skip != "":
				st.reason = skip
			default:
				st.send = !SameText(old, now) || len(elsewhere) > 0
			}
			files[path] = st
			if st.send {
				r.Before = append(r.Before, wire.ChangedFile{Path: path, FullContent: LF(old)})
				r.After = append(r.After, wire.ChangedFile{Path: path, FullContent: LF(now), Deleted: gone})
			}
		}
		switch {
		case st.send:
			r.Touched = append(r.Touched, f)
		case st.reason != "":
			r.Unreadable = append(r.Unreadable, Unreadable{Finding: f, Reason: st.reason})
		default:
			r.Unchanged = append(r.Unchanged, f)
		}
	}
	if len(r.Touched) > 0 {
		r.After = append(r.After, elsewhere...)
	}
	return r
}

func LF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func SameText(a string,
	b string) bool {
	return a == b || LF(a) == LF(b)
}

func OtherChanges(root string,
	others []wire.ChangedFile,
	flagged map[string]bool,
	read func(root, path string) (string, string)) []wire.ChangedFile {
	var out []wire.ChangedFile
	size := 0
	for _, c := range others {
		if flagged[c.Path] {
			continue
		}
		_, skip := read(root, c.Path)
		if !(skip == "" && !c.Deleted) && !(c.Deleted && skip == SkipMissing) {
			continue
		}
		n := len(c.AddedText) + len(c.RemovedText)
		if n == 0 || size+n > limits.MaxReviewBytes {
			continue
		}
		size += n
		out = append(out, c)
		if len(out) == wire.MaxSweepContextFiles {
			break
		}
	}
	return out
}

func GuardContext(root string,
	guards []wire.SweepGuard,
	swept map[string]bool,
	tracked []string,
	read func(string, string) (string, string),
	maxBytes int) []wire.ContextFile {
	var out []wire.ContextFile
	seen := map[string]bool{}
	size := 0
	for _, want := range guards {
		path := trackedPath(want.Path, tracked)
		if path == "" {
			path = definingFile(root, want, tracked, read)
		}
		if path == "" || swept[path] || seen[path] {
			continue
		}
		content, skip := read(root, path)
		if skip != "" || strings.TrimSpace(content) == "" || size+len(content) > maxBytes {
			continue
		}
		seen[path] = true
		size += len(content)
		out = append(out, wire.ContextFile{Path: path, Content: content})
		if len(out) == wire.MaxSweepContextFiles {
			break
		}
	}
	return out
}

var sourceExts = map[string]bool{".go": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".py": true, ".rb": true, ".java": true, ".kt": true, ".rs": true, ".php": true, ".cs": true, ".swift": true}

func definingFile(root string,
	guard wire.SweepGuard,
	tracked []string,
	read func(string, string) (string, string)) string {
	if wire.GuardName(guard.Symbol) == "" {
		return ""
	}
	hints := guardHints(guard.Path)
	best, bestScore, tied := "", -1, false
	for _, t := range tracked {
		if !sourceExts[strings.ToLower(filepath.Ext(t))] || isTestPath(t) {
			continue
		}
		content, skip := read(root, t)
		if skip != "" || !wire.DefinesSymbol(content, guard.Symbol) {
			continue
		}
		parts := map[string]bool{}
		for _, part := range pathParts(t) {
			parts[part] = true
		}
		score := 0
		for _, h := range hints {
			if parts[h] {
				score++
			}
		}
		switch {
		case score > bestScore:
			best, bestScore, tied = t, score, false
		case score == bestScore:
			tied = true
		}
	}
	if tied {
		return ""
	}
	return best
}

func pathParts(path string) []string {
	return strings.FieldsFunc(strings.ToLower(path), func(r rune) bool { return r == '/' || r == '@' || r == '.' || r == '\\' })
}

func guardHints(path string) []string {
	var out []string
	for _, part := range pathParts(path) {
		if len(part) >= 3 && part != "src" && part != "lib" && part != "internal" && part != "server" {
			out = append(out, part)
		}
	}
	return out
}

func isTestPath(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, "_test.go") || strings.Contains(l, ".test.") || strings.Contains(l, ".spec.") ||
		strings.Contains(l, "/testdata/") || strings.Contains(l, "/__tests__/")
}

func NeedsOf(resp wire.SweepResponse) []wire.SweepGuard {
	if len(resp.NeedsGuards) > 0 {
		return resp.NeedsGuards
	}
	out := make([]wire.SweepGuard, 0, len(resp.NeedsContext))
	for _, p := range resp.NeedsContext {
		out = append(out, wire.SweepGuard{Path: p})
	}
	return out
}

func trackedPath(want string,
	tracked []string) string {
	want = strings.TrimPrefix(strings.TrimSpace(filepath.ToSlash(want)), "./")
	if want == "" {
		return ""
	}
	hit, n := "", 0
	for _, t := range tracked {
		if t == want {
			return t
		}
		if strings.HasSuffix(t, "/"+want) {
			hit = t
			n++
		}
	}
	if n == 1 {
		return hit
	}
	return ""
}

const MaxContextRounds = 4

// WithGuards runs the needs_context rounds and returns the final round, plus, when the source
// settles a dismissal at once (Flaw Zero), every earlier round that had disputed findings.
//
// ⚠️ THOSE EARLIER FINDINGS ARE ALREADY DISMISSED and a later round never sees them again, so
// dropping them made the listed batch shorter than the disputed count (7 counted, 5 listed). Each
// keeps its own review id: its answer must reach /outcome under the review that dismissed it.
func WithGuards(first wire.SweepResponse,
	req wire.SweepRequest,
	send func(wire.SweepRequest) (wire.SweepResponse, error),
	fetch func(need []wire.SweepGuard, have []wire.ContextFile) []wire.ContextFile,
	settles bool) (wire.SweepResponse, []wire.SweepResponse, error) {
	resp := first
	var carried wire.SweepResponse
	var earlier []wire.SweepResponse
	context := slices.Clone(req.Context)
	for round := 1; len(resp.NeedsContext) > 0 && round <= MaxContextRounds; round++ {
		added := fetch(NeedsOf(resp), context)
		if room := wire.MaxSweepContextFiles - len(context); len(added) > room {
			added = added[:max(room, 0)]
		}
		context = append(context, added...)
		next := req
		next.Context = context
		next.ContextSent = round == MaxContextRounds || len(added) == 0 || len(context) >= wire.MaxSweepContextFiles
		again, err := send(next)
		if err != nil {
			return withCarried(resp, carried, first, settles), earlier, err
		}
		carried.Disputed += resp.Disputed
		carried.Absent += resp.Absent
		if settles && len(resp.Findings) > 0 {
			earlier = append(earlier, wire.SweepResponse{ReviewID: resp.ReviewID, Findings: resp.Findings})
		}
		resp = again
		if next.ContextSent {
			break
		}
	}
	return withCarried(resp, carried, first, settles), earlier, nil
}

func withCarried(resp wire.SweepResponse,
	carried wire.SweepResponse,
	first wire.SweepResponse,
	settles bool) wire.SweepResponse {
	if !settles {
		return resp
	}
	resp.Checked = first.Checked
	resp.Disputed += carried.Disputed
	resp.Absent += carried.Absent
	return resp
}

func ContextBytes(files []wire.ContextFile) int {
	n := 0
	for _, f := range files {
		n += len(f.Content)
	}
	return n
}

func FixContext(root string,
	after []wire.ChangedFile,
	cited []string,
	tracked []string,
	read func(string, string) (string, string),
	imported func(string, []wire.ChangedFile) []wire.ContextFile) []wire.ContextFile {
	sent := map[string]bool{}
	size := 0
	for _, c := range after {
		sent[c.Path] = true
		size += len(c.FullContent) + len(c.AddedText) + len(c.RemovedText)
	}
	guards := make([]wire.SweepGuard, len(cited))
	for i, p := range cited {
		guards[i] = wire.SweepGuard{Path: p}
	}
	out := GuardContext(root, guards, sent, tracked, read, limits.MaxReviewBytes-size)
	for _, c := range out {
		sent[c.Path] = true
		size += len(c.Content)
	}
	for _, c := range imported(root, after) {
		if len(out) == wire.MaxSweepContextFiles {
			break
		}
		if sent[c.Path] || size+len(c.Content) > limits.MaxReviewBytes {
			continue
		}
		if _, skip := read(root, c.Path); skip != "" {
			continue
		}
		sent[c.Path] = true
		size += len(c.Content)
		out = append(out, c)
	}
	return out
}
