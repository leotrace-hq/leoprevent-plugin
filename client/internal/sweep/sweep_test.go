package sweep

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/limits"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func write(t *testing.T,
	root string,
	rel string,
	body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadSendsOnlySafeTextInsideTheRepository(t *testing.T) {
	// Arrange
	root := t.TempDir()
	outside := t.TempDir()
	write(t, root, "src/app.py", "print(1)\n")
	write(t, root, ".env", "KEY=1\n")
	write(t, root, "bin.dat", "a\x00b")
	write(t, root, "huge.py", strings.Repeat("x", limits.MaxChangedFileBytes+1))
	write(t, outside, "secret.py", "x\n")
	if err := os.Symlink(filepath.Join(outside, "secret.py"), filepath.Join(root, "link.py")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"src/app.py":        "",
		"/src/app.py":       "",
		".env":              SkipSecret,
		".env/.":            SkipSecret,
		"src/../.env":       SkipSecret,
		"bin.dat":           SkipBinary,
		"huge.py":           SkipTooLarge,
		"link.py":           SkipSymlink,
		"linkdir/secret.py": SkipSymlink,
		"../outside.py":     SkipUnsafePath,
		"gone.py":           SkipMissing,
	}

	for path, want := range cases {
		// Act
		content, skip := Read(root, path)

		// Assert
		if skip != want {
			t.Fatalf("%s: skip = %q, want %q", path, skip, want)
		}
		if want == "" && content != "print(1)\n" {
			t.Fatalf("%s: content = %q", path, content)
		}
		if want != "" && content != "" {
			t.Fatalf("%s: a skipped file must carry no content", path)
		}
	}
}

func TestBatchesRespectBytesFilesAndIssues(t *testing.T) {
	// Arrange
	files := []File{
		{Path: "a", Issues: 1, Content: "1234"},
		{Path: "b", Issues: 1, Content: "1234"},
		{Path: "c", Issues: 5, Content: "1"},
		{Path: "d", Issues: 1, Content: "1"},
		{Path: "e", Issues: 1, Content: "1"},
	}

	// Act
	got := Batches(files, 8, 3, 6)

	// Assert
	var shape []string
	for _, b := range got {
		var names []string
		for _, f := range b {
			names = append(names, f.Path)
		}
		shape = append(shape, strings.Join(names, ""))
	}
	if strings.Join(shape, "|") != "ab|cd|e" {
		t.Fatalf("batches = %v", shape)
	}
}

func TestBatchesKeepAnOversizedFileAlone(t *testing.T) {
	// Arrange
	files := []File{{Path: "a", Content: "1"}, {Path: "big", Content: "123456789"}, {Path: "b", Content: "1"}}

	// Act
	got := Batches(files, 4, 10, 10)

	// Assert
	if len(got) != 3 || got[1][0].Path != "big" {
		t.Fatalf("batches = %+v", got)
	}
}

func TestStateRoundTripsAndTakesABatchOnce(t *testing.T) {
	// Arrange
	defer SetUserConfigDirForTest(t.TempDir())()
	st := State{Tool: "aikido", Repo: "github.com/acme/api", Pending: []Pending{
		{ReviewID: "r1", Findings: []wire.Finding{{Rule: "aikido-fp:x", Location: "a.py:1"}}},
		{ReviewID: "r2"},
	}}

	// Act
	if err := Save(st); err != nil {
		t.Fatal(err)
	}
	got, err := Load("aikido", "github.com/acme/api")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := Load("aikido", "github.com/acme/web")
	snyk, _ := Load("snyk", "github.com/acme/api")
	p, ok := got.Take("r1")
	_, again := got.Take("r1")

	// Assert
	if !ok || again || p.Findings[0].Location != "a.py:1" || got.Repo != st.Repo || len(got.Pending) != 1 || len(other.Pending) != 0 || len(snyk.Pending) != 0 {
		t.Fatalf("take = %+v %v %v, state = %+v", p, ok, again, got)
	}
}

func TestLoadWithNoSavedSweepIsEmpty(t *testing.T) {
	// Arrange
	defer SetUserConfigDirForTest(t.TempDir())()

	// Act
	st, err := Load("snyk", "github.com/acme/api")

	// Assert
	if err != nil || len(st.Pending) != 0 {
		t.Fatalf("st = %+v err = %v", st, err)
	}
}

func TestDropExpiredKeepsRecentOpenFindings(t *testing.T) {
	// Arrange
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	st := State{Open: []Open{
		{ReviewID: "fresh", At: now.Add(-time.Hour), Findings: []wire.Finding{{Location: "a.py:1"}}},
		{ReviewID: "stale", At: now.Add(-OpenTTL - time.Hour), Findings: []wire.Finding{{Location: "a.py:1"}}},
		{ReviewID: "empty", At: now},
	}}

	// Act
	st.DropExpired(now)

	// Assert
	if len(st.Open) != 1 || st.Open[0].ReviewID != "fresh" {
		t.Fatalf("open = %+v", st.Open)
	}
}

func TestChangedSendsOnlyFilesThatDifferFromTheSweptCommit(t *testing.T) {
	// Arrange
	committed := map[string]string{"a.py": "old a", "b.py": "same b", "gone.py": "old gone"}
	current := map[string]string{"a.py": "new a", "b.py": "same b"}
	before := func(_, rev, path string) (string, bool) {
		v, ok := committed[path]
		return v, ok && rev == "abc"
	}
	read := func(_, path string) (string, string) {
		if v, ok := current[path]; ok {
			return v, ""
		}
		return "", SkipMissing
	}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{
		{Rule: "x", Location: "a.py:3"}, {Rule: "y", Location: "a.py:9"}, {Rule: "x", Location: "b.py:1"}, {Rule: "x", Location: "gone.py:1"},
	}}

	// Act
	r := Changed("/repo", o, nil, before, read)
	touched, untouched, b, a := r.Touched, r.Unchanged, r.Before, r.After

	// Assert
	if len(touched) != 2 || touched[0].Location != "a.py:3" || touched[1].Location != "a.py:9" {
		t.Fatalf("touched = %+v", touched)
	}
	if len(untouched) != 1 || untouched[0].Location != "b.py:1" {
		t.Fatalf("only an unchanged file counts as unchanged: %+v", untouched)
	}
	if len(r.Unreadable) != 1 || r.Unreadable[0].Finding.Location != "gone.py:1" || r.Unreadable[0].Reason != SkipMissing {
		t.Fatalf("a missing file is reported unreadable, never unchanged: %+v", r.Unreadable)
	}
	if len(b) != 1 || b[0].Path != "a.py" || b[0].FullContent != "old a" || len(a) != 1 || a[0].FullContent != "new a" {
		t.Fatalf("before = %+v after = %+v", b, a)
	}
}

func TestChangedRechecksAFindingWhoseFixLandedInAnotherFile(t *testing.T) {
	// Arrange
	committed := map[string]string{"app/route.ts": "route", "lib/store.ts": "old store"}
	current := map[string]string{"app/route.ts": "route", "lib/store.ts": "new store", "secrets/.env": "KEY=1"}
	before := func(_, rev, path string) (string, bool) {
		v, ok := committed[path]
		return v, ok && rev == "abc"
	}
	read := func(_, path string) (string, string) {
		if path == "secrets/.env" {
			return "", SkipSecret
		}
		if v, ok := current[path]; ok {
			return v, ""
		}
		return "", SkipMissing
	}
	others := []wire.ChangedFile{
		{Path: "lib/store.ts", AddedText: "check()\n", AddedLines: []int{4}},
		{Path: "secrets/.env", AddedText: "KEY=1\n", AddedLines: []int{1}},
		{Path: "app/route.ts", AddedText: "x\n", AddedLines: []int{1}},
		{Path: "old/guard.ts", RemovedText: "guard()\n", Deleted: true},
	}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "x", Location: "app/route.ts:21"}}}

	// Act
	r := Changed("/repo", o, others, before, read)
	touched, untouched, b, a := r.Touched, r.Unchanged, r.Before, r.After

	// Assert
	if len(touched) != 1 || len(untouched) != 0 {
		t.Fatalf("touched = %+v untouched = %+v", touched, untouched)
	}
	if len(b) != 1 || b[0].Path != "app/route.ts" || b[0].FullContent != "route" {
		t.Fatalf("before = %+v", b)
	}
	paths := []string{}
	for _, c := range a {
		paths = append(paths, c.Path)
	}
	if strings.Join(paths, ",") != "app/route.ts,lib/store.ts,old/guard.ts" || a[0].FullContent != "route" || a[1].FullContent != "" {
		t.Fatalf("after = %+v", a)
	}
}

// A re-check leaves out the changed files a review skips, unless the finding's fix can be in one
// (LEO-1381).
func TestWithoutSkippedKeepsOnlyWhatAFixCanBeIn(t *testing.T) {
	// Arrange
	const flagged = "export const run = (name) => exec(name);\n"
	committed := map[string]string{"app/route.ts": flagged}
	current := map[string]string{
		"app/route.ts":        "export const run = (name) => check(name);\n",
		"tests/route.test.ts": "it('works')\n",
		"tests/moved.ts":      flagged,
		"tests/renamed.ts":    "// moved\n" + flagged,
	}
	before := func(_, _, path string) (string, bool) { v, ok := committed[path]; return v, ok }
	read := func(_, path string) (string, string) {
		if v, ok := current[path]; ok {
			return v, ""
		}
		return "", SkipMissing
	}
	skipped := []wire.ChangedFile{
		{Path: "docs/notes.md", AddedText: "# Notes\n"},
		{Path: "package-lock.json", AddedText: "{}\n"},
		{Path: "tests/route.test.ts", AddedText: "it('works')\n"},
		{Path: "tests/old.test.ts", RemovedText: "it('worked')\n", Deleted: true},
		// It has the flagged line, but it can't be read, so it could not be sent either.
		{Path: "tests/large.ts", AddedText: flagged},
	}
	kept := []wire.ChangedFile{
		{Path: "app/route.ts", AddedText: "export const run = (name) => check(name);\n"},
		{Path: "lib/words.ts", AddedText: "// a comment\n"},
		{Path: "src/env/check.ts", AddedText: "export const check = (n) => ALLOWED.has(n);\n"},
		{Path: "tests/moved.ts", AddedText: flagged},
		// Renamed with one small edit, so git lists only that edit. The whole file has the flagged line.
		{Path: "tests/renamed.ts", AddedText: "// moved\n", RemovedText: "// here\n"},
		// Named with --context, the second one without its folder.
		{Path: "build/rules.ts", AddedText: "export const names = [];\n"},
		{Path: "build/new.ts", AddedText: "export const more = [];\n"},
	}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "x", Location: "app/route.ts:1"}, {Rule: "y", Location: "app/route.ts:1"}}}

	// Act
	got, leftOut := WithoutSkipped("/repo", o, append(slices.Clone(skipped), kept...), []string{"./build/rules.ts", "new.ts"}, nil, before, read)

	// Assert
	if !slices.EqualFunc(got, kept, func(a, b wire.ChangedFile) bool {
		return a.Path == b.Path && a.AddedText == b.AddedText && a.FullContent == ""
	}) {
		t.Errorf("kept %+v", got)
	}
	if len(leftOut) != len(skipped) || !leftOut["docs/notes.md"] || !leftOut["package-lock.json"] || !leftOut["tests/route.test.ts"] || !leftOut["tests/old.test.ts"] || !leftOut["tests/large.ts"] {
		t.Errorf("left out %v", leftOut)
	}
}

// A name given with --context means the file with exactly that path. Without such a file it can mean any
// changed file whose path ends with it, and leaving out the one that was meant would lose the fix.
func TestWithoutSkippedKeepsTheFileThatContextNames(t *testing.T) {
	before := func(_, _, _ string) (string, bool) { return "same", true }
	read := func(_, _ string) (string, string) { return "same", "" }
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "x", Location: "app.py:1"}}}
	for name, tc := range map[string]struct {
		cited            string
		tracked, changed []string
		want             string
	}{
		"an unchanged file has exactly that path": {"policy.py", []string{"app.py", "build/policy.py", "policy.py"}, []string{"build/policy.py"}, ""},
		"a changed file has exactly that path":    {"./build/policy.py", []string{"app.py", "build/policy.py", "lib/build/policy.py"}, []string{"build/policy.py", "lib/build/policy.py"}, "build/policy.py"},
		"two changed files, neither exactly":      {"policy.py", []string{"app.py", "build/policy.py", "dist/policy.py"}, []string{"build/policy.py", "dist/policy.py"}, "build/policy.py dist/policy.py"},
		"only the end of a file name":             {"policy.py", []string{"app.py", "build/old_policy.py"}, []string{"build/old_policy.py"}, ""},
	} {
		var changes []wire.ChangedFile
		for _, p := range tc.changed {
			changes = append(changes, wire.ChangedFile{Path: p, AddedText: "ALLOWED = {}\n"})
		}
		others, _ := WithoutSkipped("/repo", o, changes, []string{tc.cited}, tc.tracked, before, read)
		var got []string
		for _, c := range others {
			got = append(got, c.Path)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: kept %q, want %q", name, got, tc.want)
		}
	}
}

// A flagged file that can't be read has not lost its lines. Its finding is not checked, so no file is sent
// for it, not notes that hold a line of it and not a file with the same name, and its old text is not
// opened (LEO-1379).
func TestNoFileIsSentForAFindingThatCannotBeChecked(t *testing.T) {
	const line = "TOKEN=invented-4711"
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{
		{Rule: "x", Location: "conf/settings.py:1"}, {Rule: "x", Location: "conf/notes.md:1"}, {Rule: "x", Location: "app.py:1"},
	}}
	for name, tc := range map[string]struct {
		reason  string
		deleted bool
		want    string
	}{
		"a secret file":                 {SkipSecret, false, ""},
		"a deleted secret file":         {SkipSecret, true, ""},
		"on an excluded path":           {SkipExcluded, false, ""},
		"too large":                     {SkipTooLarge, false, ""},
		"not text":                      {SkipBinary, false, ""},
		"a symlink":                     {SkipSymlink, false, ""},
		"empty, or it can't be opened":  {SkipMissing, false, ""},
		"deleted, so the line can move": {SkipMissing, true, "app.py conf/settings.py docs/notes.md"},
	} {
		// Arrange
		opened := false
		before := func(_, _, path string) (string, bool) {
			opened = opened || strings.HasPrefix(path, "conf/")
			return map[string]string{"conf/settings.py": line + "\n", "app.py": "same\n"}[path], true
		}
		read := func(_, path string) (string, string) {
			if strings.HasPrefix(path, "conf/") {
				return "", tc.reason
			}
			return map[string]string{"docs/notes.md": line + "\n", "app.py": "same\n"}[path], ""
		}
		changes := []wire.ChangedFile{{Path: "docs/notes.md", AddedText: line + "\n"}}
		if tc.deleted {
			changes = append(changes, wire.ChangedFile{Path: "conf/settings.py", RemovedText: line + "\n", Deleted: true})
		}

		// Act
		others, _ := WithoutSkipped("/repo", o, changes, nil, nil, before, read)
		r := Changed("/repo", o, others, before, read)

		// Assert
		var sent []string
		for _, c := range r.After {
			sent = append(sent, c.Path)
		}
		slices.Sort(sent)
		if got := strings.Join(sent, " "); got != tc.want {
			t.Errorf("%s: sent %q, want %q", name, got, tc.want)
		}
		if opened != (tc.want != "") {
			t.Errorf("%s: old text opened: %v", name, opened)
		}
	}
}

func TestAFindingIsNotCheckedAgainOverFilesAReviewSkips(t *testing.T) {
	// Arrange
	before := func(_, _, _ string) (string, bool) { return "same", true }
	read := func(_, _ string) (string, string) { return "same", "" }
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "x", Location: "app/route.ts:21"}}}

	// Act
	others, leftOut := WithoutSkipped("/repo", o, []wire.ChangedFile{{Path: "docs/notes.md", AddedText: "# Notes\n"}}, nil, nil, before, read)
	r := Changed("/repo", o, others, before, read)

	// Assert
	if len(leftOut) != 1 || len(r.Touched) != 0 || len(r.Unchanged) != 1 || len(r.After) != 0 {
		t.Errorf("left out %v, re-check %+v", leftOut, r)
	}
}

func TestChangedRechecksAFindingWhoseFileWasDeletedSinceTheSweep(t *testing.T) {
	// Arrange
	committed := map[string]string{"tools/run.ts": "exec(command)\n", "app.ts": "same"}
	current := map[string]string{"app.ts": "same"}
	before := func(_, rev, path string) (string, bool) {
		v, ok := committed[path]
		return v, ok && rev == "abc"
	}
	read := func(_, path string) (string, string) {
		if v, ok := current[path]; ok {
			return v, ""
		}
		return "", SkipMissing
	}
	others := []wire.ChangedFile{{Path: "tools/run.ts", RemovedText: "exec(command)\n", Deleted: true}}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "cmdi", Location: "tools/run.ts:1"}}}

	// Act
	r := Changed("/repo", o, others, before, read)
	touched, untouched, b, a := r.Touched, r.Unchanged, r.Before, r.After

	// Assert
	if len(touched) != 1 || len(untouched) != 0 {
		t.Fatalf("a finding whose file was deleted must be re-checked, touched = %+v untouched = %+v", touched, untouched)
	}
	if len(b) != 1 || b[0].Path != "tools/run.ts" || b[0].FullContent != "exec(command)\n" {
		t.Fatalf("before = %+v", b)
	}
	if len(a) != 1 || a[0].Path != "tools/run.ts" || !a[0].Deleted || a[0].FullContent != "" || a[0].RemovedText != "" {
		t.Fatalf("the deleted file must go as its path and deleted only, after = %+v", a)
	}
}

// TestChangedSendsTheNewPlaceOfAMovedFile (LEO-1383): a folder moved without git is listed as its deleted
// files and then its new ones, more than a request holds.
func TestChangedSendsTheNewPlaceOfAMovedFile(t *testing.T) {
	// Arrange
	const files, flagged = 2 * wire.MaxSweepContextFiles, "old/job20.py"
	current := map[string]string{}
	var deleted, created []wire.ChangedFile
	for i := range files {
		text := fmt.Sprintf("import os\n\ndef job%d(name):\n    os.system(name)\n    return %d\n", i, i)
		deleted = append(deleted, wire.ChangedFile{Path: fmt.Sprintf("old/job%d.py", i), RemovedText: text, Deleted: true})
		moved := wire.ChangedFile{Path: fmt.Sprintf("new/job%d.py", i), AddedText: "# Moved.\n" + text}
		created, current[moved.Path] = append(created, moved), moved.AddedText
	}
	before := func(_, _, _ string) (string, bool) { return "os.system(name)\n", true }
	read := func(_, path string) (string, string) {
		if v, ok := current[path]; ok {
			return v, ""
		}
		return "", SkipMissing
	}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "cmdi", Location: flagged + ":4"}}}

	// Act
	r := Changed("/repo", o, slices.Concat(deleted, created), before, read)

	// Assert
	if len(r.After) != 1+wire.MaxSweepContextFiles || r.After[0].Path != flagged || r.After[1].Path != "new/job20.py" {
		t.Fatalf("the flagged code's new place is not sent first: %+v", r.After)
	}
}

// TestAFileThatSharesALineWithADeletedOneKeepsItsPlace: else it could push a fix out of the request.
func TestAFileThatSharesALineWithADeletedOneKeepsItsPlace(t *testing.T) {
	// Arrange
	others := []wire.ChangedFile{
		{Path: "old.py", RemovedText: "import os\n\ndef job(name):\n    os.system(name)\n", Deleted: true},
		{Path: "policy.yaml", AddedText: "deny: all\n"},
		{Path: "web.py", AddedText: "import os\nprint(os.name)\n"},
	}

	// Act
	got := movedFirst(others, map[string]bool{"old.py": true})

	// Assert
	if got[1].Path != "policy.yaml" {
		t.Errorf("a shared import moved a file forward: %+v", got)
	}
}

func TestChangedReportsAMissingFileGitDoesNotListAsDeletedAsUnreadable(t *testing.T) {
	// Arrange
	before := func(_, _, _ string) (string, bool) { return "exec(command)\n", true }
	read := func(_, _ string) (string, string) { return "", SkipMissing }
	others := []wire.ChangedFile{{Path: "other.ts", AddedText: "x\n", AddedLines: []int{1}}}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "cmdi", Location: "tools/run.ts:1"}}}

	// Act
	r := Changed("/repo", o, others, before, read)

	// Assert
	if len(r.Touched) != 0 || len(r.Unchanged) != 0 {
		t.Fatalf("a missing file git does not list as deleted is neither a fix nor unchanged, got %+v", r)
	}
	if len(r.Unreadable) != 1 || r.Unreadable[0].Reason != SkipMissing || r.Unreadable[0].Finding.Location != "tools/run.ts:1" {
		t.Fatalf("unreadable = %+v", r.Unreadable)
	}
}

func TestChangedReportsAFlaggedFileThatCanNoLongerBeSentAsUnreadable(t *testing.T) {
	// Arrange
	committed := map[string]string{"link.ts": "a", "big.ts": "b", "skip/x.ts": "c", "same.ts": "d"}
	reasons := map[string]string{"link.ts": SkipSymlink, "big.ts": SkipTooLarge, "skip/x.ts": SkipExcluded}
	before := func(_, _, path string) (string, bool) {
		v, ok := committed[path]
		return v, ok
	}
	read := func(_, path string) (string, string) {
		if why, ok := reasons[path]; ok {
			return "", why
		}
		return committed[path], ""
	}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{
		{Rule: "x", Location: "link.ts:1"}, {Rule: "x", Location: "big.ts:1"}, {Rule: "x", Location: "skip/x.ts:1"},
		{Rule: "x", Location: "same.ts:1"}, {Rule: "x", Location: "new.ts:1"},
	}}

	// Act
	r := Changed("/repo", o, nil, before, read)

	// Assert
	if len(r.Touched) != 0 || len(r.Unchanged) != 1 || r.Unchanged[0].Location != "same.ts:1" {
		t.Fatalf("only a readable, unchanged file counts as unchanged, got %+v", r)
	}
	got := map[string]string{}
	for _, u := range r.Unreadable {
		got[u.Finding.Location] = u.Reason
	}
	want := map[string]string{"link.ts:1": SkipSymlink, "big.ts:1": SkipTooLarge, "skip/x.ts:1": SkipExcluded, "new.ts:1": SkipNoBaseline}
	if len(got) != len(want) {
		t.Fatalf("unreadable = %+v", r.Unreadable)
	}
	for loc, why := range want {
		if got[loc] != why {
			t.Fatalf("%s: reason %q, want %q", loc, got[loc], why)
		}
	}
}

func TestChangedSendsNothingWhenNoFileChanged(t *testing.T) {
	// Arrange
	before := func(_, _, _ string) (string, bool) { return "same", true }
	read := func(_, _ string) (string, string) { return "same", "" }
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{{Rule: "x", Location: "a.ts:1"}}}

	// Act
	r := Changed("/repo", o, nil, before, read)
	touched, untouched, b, a := r.Touched, r.Unchanged, r.Before, r.After

	// Assert
	if len(touched) != 0 || len(untouched) != 1 || len(b) != 0 || len(a) != 0 {
		t.Fatalf("touched = %+v before = %+v after = %+v", touched, b, a)
	}
}

func TestPageTakesFindingsUpToTheLimitInPlanOrder(
	t *testing.T,
) {
	// Arrange
	files := []wire.SweepFile{{Path: "a", Issues: 4}, {Path: "b", Issues: 5}, {Path: "c", Issues: 2}, {Path: "d", Issues: 1}}

	// Act
	page, rest := Page(files, nil, 10)

	// Assert
	if len(page) != 2 || page[0].Path != "a" || page[1].Path != "b" {
		t.Fatalf("page %+v", page)
	}
	if len(rest) != 2 || rest[0].Path != "c" || rest[1].Path != "d" {
		t.Fatalf("rest %+v", rest)
	}
}

func TestPageWithNoLimitTakesEveryUnsweptFile(
	t *testing.T,
) {
	// Arrange
	files := []wire.SweepFile{{Path: "a", Issues: 40}, {Path: "b", Issues: 30}, {Path: "c", Issues: 2}}

	// Act
	page, rest := Page(files, []string{"b"}, math.MaxInt)

	// Assert
	if len(page) != 2 || page[0].Path != "a" || page[1].Path != "c" {
		t.Fatalf("page %+v", page)
	}
	if len(rest) != 0 {
		t.Fatalf("rest %+v", rest)
	}
}

func TestPageSkipsSweptFilesAndTakesAnOversizedFileAlone(
	t *testing.T,
) {
	// Arrange
	files := []wire.SweepFile{{Path: "a", Issues: 4}, {Path: "b", Issues: 30}, {Path: "c", Issues: 2}}

	// Act
	page, rest := Page(files, []string{"a"}, 10)

	// Assert
	if len(page) != 1 || page[0].Path != "b" {
		t.Fatalf("page %+v", page)
	}
	if len(rest) != 1 || rest[0].Path != "c" {
		t.Fatalf("rest %+v", rest)
	}
}

func TestReadExceptNeverReadsAnExcludedPath(t *testing.T) {
	// Arrange
	root := t.TempDir()
	write(t, root, "prototypes/demo.py", "import os\n")
	write(t, root, "app.py", "import os\n")
	read := ReadExcept([]string{"prototypes/**"})

	// Act
	excluded, skip := read(root, "prototypes/demo.py")
	kept, keptSkip := read(root, "app.py")

	// Assert
	if excluded != "" || skip != SkipExcluded {
		t.Fatalf("an excluded file is skipped unread: %q %q", excluded, skip)
	}
	if kept != "import os\n" || keptSkip != "" {
		t.Fatalf("any other file is read as before: %q %q", kept, keptSkip)
	}
}

func TestGuardContextSendsOnlyTheNamedFilesItMayRead(t *testing.T) {
	// Arrange
	root := t.TempDir()
	write(t, root, "web/lib/scim/http.ts", "export function scim() {}\n")
	write(t, root, "web/app/route.ts", "scim()\n")
	write(t, root, ".env", "TOKEN=x\n")
	write(t, root, "vendor/guard.ts", "export const g = 1\n")
	tracked := []string{"web/lib/scim/http.ts", "web/app/route.ts", ".env", "vendor/guard.ts", "a/dup.ts", "b/dup.ts"}
	want := guardsFor("lib/scim/http.ts", "web/app/route.ts", ".env", "vendor/guard.ts", "dup.ts", "missing.ts", "../outside.ts")

	// Act
	got := GuardContext(root, want, map[string]bool{"web/app/route.ts": true}, tracked, ReadExcept([]string{"vendor/**"}), limits.MaxReviewBytes)

	// Assert
	if len(got) != 1 || got[0].Path != "web/lib/scim/http.ts" || got[0].Content != "export function scim() {}\n" {
		t.Fatalf("context = %+v", got)
	}
}

func TestGuardContextStopsAtTheRequestLimits(t *testing.T) {
	// Arrange
	root := t.TempDir()
	var tracked []string
	var want []wire.SweepGuard
	for i := 0; i < wire.MaxSweepContextFiles+3; i++ {
		p := "g" + strings.Repeat("x", i) + ".ts"
		write(t, root, p, "ok\n")
		tracked, want = append(tracked, p), append(want, wire.SweepGuard{Path: p})
	}
	write(t, root, "big.ts", strings.Repeat("a", 64))
	tracked = append(tracked, "big.ts")

	// Act
	capped := GuardContext(root, want, nil, tracked, Read, limits.MaxReviewBytes)
	tooBig := GuardContext(root, guardsFor("big.ts"), nil, tracked, Read, 32)

	// Assert
	if len(capped) != wire.MaxSweepContextFiles {
		t.Fatalf("context files = %d, want %d", len(capped), wire.MaxSweepContextFiles)
	}
	if len(tooBig) != 0 {
		t.Fatalf("a file over the byte budget must not be sent, got %+v", tooBig)
	}
}

func TestWithGuardsFollowsAProtectionAcrossFilesBeforeAskingForAFinalVerdict(t *testing.T) {
	// Arrange
	answers := []wire.SweepResponse{
		{Unjudged: 1, NeedsContext: []string{"lib/orders.ts"}},
		{Disputed: 1},
	}
	var sent []wire.SweepRequest
	send := func(r wire.SweepRequest) (wire.SweepResponse, error) {
		sent = append(sent, r)
		next := answers[0]
		answers = answers[1:]
		return next, nil
	}
	fetch := func(need []wire.SweepGuard, _ []wire.ContextFile) []wire.ContextFile {
		out := []wire.ContextFile{}
		for _, g := range need {
			out = append(out, wire.ContextFile{Path: g.Path, Content: "x"})
		}
		return out
	}

	// Act
	resp, _, err := WithGuards(wire.SweepResponse{Unjudged: 1, NeedsContext: []string{"app/orders/actions.ts"}}, wire.SweepRequest{}, send, fetch, false)

	// Assert
	if err != nil || resp.Disputed != 1 || resp.Unjudged != 0 {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
	if len(sent) != 2 || sent[0].ContextSent || len(sent[0].Context) != 1 {
		t.Fatalf("the first round must not be final while a new file was added, got %+v", sent)
	}
	if len(sent[1].Context) != 2 || sent[1].Context[1].Path != "lib/orders.ts" {
		t.Fatalf("each round must carry every file sent so far, got %+v", sent[1].Context)
	}
}

func TestWithGuardsIsFinalWhenNothingNewCanBeRead(t *testing.T) {
	// Arrange
	var sent []wire.SweepRequest
	send := func(r wire.SweepRequest) (wire.SweepResponse, error) {
		sent = append(sent, r)
		return wire.SweepResponse{Real: 1}, nil
	}
	fetch := func([]wire.SweepGuard, []wire.ContextFile) []wire.ContextFile { return nil }

	// Act
	resp, _, _ := WithGuards(wire.SweepResponse{Unjudged: 1, NeedsContext: []string{".env"}}, wire.SweepRequest{}, send, fetch, false)

	// Assert
	if len(sent) != 1 || !sent[0].ContextSent || resp.Real != 1 {
		t.Fatalf("a file that cannot be read ends the rounds with a final request, got %+v", sent)
	}
}

func TestWithGuardsStopsAfterTheLastRound(t *testing.T) {
	// Arrange
	n := 0
	var sent []wire.SweepRequest
	send := func(r wire.SweepRequest) (wire.SweepResponse, error) {
		sent = append(sent, r)
		n++
		if r.ContextSent {
			return wire.SweepResponse{Real: 1}, nil
		}
		return wire.SweepResponse{Unjudged: 1, NeedsContext: []string{"f" + strings.Repeat("x", n)}}, nil
	}
	fetch := func(need []wire.SweepGuard, _ []wire.ContextFile) []wire.ContextFile {
		return []wire.ContextFile{{Path: need[0].Path, Content: "x"}}
	}

	// Act
	resp, _, _ := WithGuards(wire.SweepResponse{NeedsContext: []string{"f"}}, wire.SweepRequest{}, send, fetch, false)

	// Assert
	if len(sent) != MaxContextRounds || !sent[len(sent)-1].ContextSent || resp.Real != 1 {
		t.Fatalf("rounds = %d, last final = %v", len(sent), sent[len(sent)-1].ContextSent)
	}
}

func guardsFor(paths ...string) []wire.SweepGuard {
	out := make([]wire.SweepGuard, len(paths))
	for i, p := range paths {
		out[i] = wire.SweepGuard{Path: p}
	}
	return out
}

func TestGuardContextFindsAProtectionNamedByItsModuleThroughItsSymbol(t *testing.T) {
	// Arrange
	root := t.TempDir()
	write(t, root, "packages/auth/src/emailcodes.ts", "export async function verifyCode(email: string) {}\n")
	write(t, root, "packages/auth/src/emailcodes.test.ts", "export async function verifyCode() {}\n")
	write(t, root, "internal/reviewstore/mongoload.go", "package reviewstore\n\nfunc LoadFromMongo() {}\n")
	write(t, root, "web/app/caller.ts", "verifyCode(email)\n")
	tracked := []string{"packages/auth/src/emailcodes.ts", "packages/auth/src/emailcodes.test.ts", "internal/reviewstore/mongoload.go", "web/app/caller.ts"}
	want := []wire.SweepGuard{
		{Path: "@leoprevent/auth", Symbol: "verifyCode"},
		{Path: "leoprevent/internal/reviewstore", Symbol: "LoadFromMongo"},
		{Path: "server/internal/sca/validate.go", Symbol: "Validate"},
	}

	// Act
	got := GuardContext(root, want, nil, tracked, Read, limits.MaxReviewBytes)

	// Assert
	paths := []string{}
	for _, c := range got {
		paths = append(paths, c.Path)
	}
	if strings.Join(paths, ",") != "packages/auth/src/emailcodes.ts,internal/reviewstore/mongoload.go" {
		t.Fatalf("context = %v", paths)
	}
}

func TestGuardContextMatchesModuleHintsByWholePathSegment(t *testing.T) {
	// Arrange
	root := t.TempDir()
	write(t, root, "server/internal/sca/check.go", "package sca\n\nfunc Validate(req Request) error { return nil }\n")
	write(t, root, "server/internal/reposcan/scan.go", "package reposcan\n\nfunc Validate(out Output) {}\n")
	write(t, root, "server/internal/migrate/migrate.go", "package migrate\n\nfunc Validate(rec Record) error { return nil }\n")
	tracked := []string{"server/internal/sca/check.go", "server/internal/reposcan/scan.go", "server/internal/migrate/migrate.go"}
	want := []wire.SweepGuard{{Path: "server/internal/sca/validate.go", Symbol: "Validate"}}

	// Act
	got := GuardContext(root, want, nil, tracked, Read, limits.MaxReviewBytes)

	// Assert
	if len(got) != 1 || got[0].Path != "server/internal/sca/check.go" {
		t.Fatalf("context = %v", got)
	}
}

func TestWithGuardsKeepsEveryRoundsDismissalsWhenTheSourceSettlesThemAtOnce(t *testing.T) {
	// Arrange
	rounds := []wire.SweepResponse{
		{Checked: 8, Real: 4, Disputed: 3, Unjudged: 1, NeedsContext: []string{"b"}},
		{Checked: 5, Real: 4, Disputed: 1},
	}
	send := func(wire.SweepRequest) (wire.SweepResponse, error) {
		r := rounds[0]
		rounds = rounds[1:]
		return r, nil
	}
	fetch := func([]wire.SweepGuard, []wire.ContextFile) []wire.ContextFile {
		return []wire.ContextFile{{Path: "g.go", Content: "x"}}
	}
	first := wire.SweepResponse{Checked: 14, Real: 4, Disputed: 6, Unjudged: 4, NeedsContext: []string{"a"}}

	// Act
	resp, _, err := WithGuards(first, wire.SweepRequest{}, send, fetch, true)

	// Assert
	if err != nil || resp.Checked != 14 || resp.Disputed != 10 || resp.Real != 4 || resp.Unjudged != 0 {
		t.Fatalf("resp = %+v, err %v; want 14 checked, 10 disputed, 4 real", resp, err)
	}
}

func TestWithGuardsListsEveryDismissalItCounts(t *testing.T) {
	// Arrange: round one dismisses 2 and asks for context, round two dismisses 5 more.
	fp := func(n int) []wire.Finding {
		out := make([]wire.Finding, n)
		for i := range out {
			out[i] = wire.Finding{Rule: "fp-x", Location: fmt.Sprintf("a.go:%d", i+1)}
		}
		return out
	}
	rounds := []wire.SweepResponse{{ReviewID: "r2", Disputed: 5, Findings: fp(5)}}
	send := func(wire.SweepRequest) (wire.SweepResponse, error) {
		r := rounds[0]
		rounds = rounds[1:]
		return r, nil
	}
	fetch := func([]wire.SweepGuard, []wire.ContextFile) []wire.ContextFile {
		return []wire.ContextFile{{Path: "g.go", Content: "x"}}
	}
	first := wire.SweepResponse{ReviewID: "r1", Disputed: 2, Findings: fp(2), Unjudged: 5, NeedsContext: []string{"g.go"}}

	// Act
	resp, earlier, err := WithGuards(first, wire.SweepRequest{}, send, fetch, true)

	// Assert
	listed := len(resp.Findings)
	for _, e := range earlier {
		listed += len(e.Findings)
	}
	if err != nil || resp.Disputed != 7 || listed != 7 {
		t.Fatalf("disputed %d, listed %d, err %v; want 7 and 7", resp.Disputed, listed, err)
	}
	if len(earlier) != 1 || earlier[0].ReviewID != "r1" || resp.ReviewID != "r2" {
		t.Fatalf("each round's findings must keep the review id that dismissed them, got %+v", earlier)
	}
}

func TestWithGuardsKeepsNoEarlierRoundWhenTheSourceDoesNotSettle(t *testing.T) {
	// Arrange
	send := func(wire.SweepRequest) (wire.SweepResponse, error) { return wire.SweepResponse{Disputed: 1}, nil }
	fetch := func([]wire.SweepGuard, []wire.ContextFile) []wire.ContextFile {
		return []wire.ContextFile{{Path: "g.go", Content: "x"}}
	}
	first := wire.SweepResponse{Disputed: 1, Findings: []wire.Finding{{Rule: "fp-x"}}, NeedsContext: []string{"g.go"}}

	// Act
	_, earlier, _ := WithGuards(first, wire.SweepRequest{}, send, fetch, false)

	// Assert: an unsettled source judges the same findings again in the next round.
	if len(earlier) != 0 {
		t.Fatalf("earlier = %+v", earlier)
	}
}

func TestWithGuardsKeepsTheContextTheFirstRequestCarried(t *testing.T) {
	// Arrange
	var sent []wire.SweepRequest
	send := func(r wire.SweepRequest) (wire.SweepResponse, error) {
		sent = append(sent, r)
		return wire.SweepResponse{Disputed: 1}, nil
	}
	fetch := func(need []wire.SweepGuard, _ []wire.ContextFile) []wire.ContextFile {
		return []wire.ContextFile{{Path: need[0].Path, Content: "x"}}
	}
	first := wire.SweepRequest{Context: []wire.ContextFile{{Path: "ids.py", Content: "y"}}}

	// Act
	_, _, err := WithGuards(wire.SweepResponse{Unjudged: 1, NeedsContext: []string{"auth.py"}}, first, send, fetch, false)

	// Assert
	if err != nil || len(sent) != 1 || len(sent[0].Context) != 2 || sent[0].Context[0].Path != "ids.py" || sent[0].Context[1].Path != "auth.py" {
		t.Fatalf("a guard round must add to the files the dispute cited, got %+v", sent)
	}
	if len(first.Context) != 1 {
		t.Fatal("the first request must not be changed")
	}
}

func TestSettleDropsTheFindingFromEveryList(t *testing.T) {
	// Arrange
	f := wire.Finding{Rule: "r", Location: "a.go:1", SweepIssue: "41"}
	other := wire.Finding{Rule: "r", Location: "a.go:9"}
	st := State{
		Open:      []Open{{ReviewID: "rev", Findings: []wire.Finding{f, other}}},
		Confirmed: []Open{{ReviewID: "rev", Findings: []wire.Finding{f}}},
	}

	// Act
	st.Settle(f)

	// Assert
	if len(st.Confirmed) != 0 || len(st.Open) != 1 || len(st.Open[0].Findings) != 1 || st.Open[0].Findings[0].Location != "a.go:9" {
		t.Fatalf("state = %+v", st)
	}
}

func TestChangedTreatsALineEndingOnlyDifferenceAsUnchanged(t *testing.T) {
	// Arrange
	committed := map[string]string{"a.ts": "one\ntwo\n", "b.ts": "x\ny\n"}
	current := map[string]string{"a.ts": "one\r\ntwo\r\n", "b.ts": "x\r\nz\r\n"}
	before := func(_, rev, path string) (string, bool) {
		v, ok := committed[path]
		return v, ok && rev == "abc"
	}
	read := func(_, path string) (string, string) {
		return current[path], ""
	}
	o := Open{ReviewID: "r1", Commit: "abc", Findings: []wire.Finding{
		{Rule: "x", Location: "a.ts:1"}, {Rule: "x", Location: "b.ts:2"},
	}}

	// Act
	r := Changed("/repo", o, nil, before, read)

	// Assert
	if len(r.Unchanged) != 1 || r.Unchanged[0].Location != "a.ts:1" {
		t.Fatalf("a CRLF checkout of an unedited file is unchanged: %+v", r.Unchanged)
	}
	if len(r.Touched) != 1 || r.Touched[0].Location != "b.ts:2" {
		t.Fatalf("touched = %+v", r.Touched)
	}
	if r.Before[0].FullContent != "x\ny\n" || r.After[0].FullContent != "x\nz\n" {
		t.Fatalf("before and after are sent with the same line endings, so only the edit differs: %q %q", r.Before[0].FullContent, r.After[0].FullContent)
	}
}

func TestFixContextSendsCitedAndImportedFilesButNeverASecretOrAFlaggedFile(t *testing.T) {
	// Arrange
	files := map[string]string{"lib/subtype.ts": "export const cap = 60", "lib/db.ts": "db", "app/route.ts": "route"}
	read := func(_, path string) (string, string) {
		if path == ".env" {
			return "", SkipSecret
		}
		if v, ok := files[path]; ok {
			return v, ""
		}
		return "", SkipMissing
	}
	after := []wire.ChangedFile{{Path: "app/route.ts", FullContent: "route"}}
	imported := func(_ string, _ []wire.ChangedFile) []wire.ContextFile {
		return []wire.ContextFile{{Path: "lib/db.ts", Content: "db"}, {Path: ".env", Content: "KEY=1"}, {Path: "app/route.ts", Content: "route"}, {Path: "lib/subtype.ts", Content: "export const cap = 60"}}
	}

	// Act
	got := FixContext("/repo", after, []string{"lib/subtype.ts"}, []string{"lib/subtype.ts", "lib/db.ts", "app/route.ts"}, read, imported)

	// Assert
	if len(got) != 2 || got[0].Path != "lib/subtype.ts" || got[1].Path != "lib/db.ts" {
		t.Fatalf("context = %+v", got)
	}
}
