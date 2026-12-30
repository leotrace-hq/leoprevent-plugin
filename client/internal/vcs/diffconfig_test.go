package vcs

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// A developer's own diff configuration must never change what the plugin parses: a diff it
// cannot read leaves AddedLines nil, and every finding then counts as pre-existing.
func TestDiffIgnoresTheDevelopersDiffConfig(t *testing.T) {
	const before = "a = 1\n\nb = 2\n\nc = 3\n"
	const after = "a = 1\n\nb = 2\n\nc = 3\nd = 4\n"
	for name, setup := range map[string]func(t *testing.T, dir string){
		"defaults":      func(*testing.T, string) {},
		"diff.external": func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.external", "true") },
		"GIT_EXTERNAL_DIFF": func(t *testing.T, _ string) {
			t.Setenv("GIT_EXTERNAL_DIFF", "true")
		},
		"color.ui": func(t *testing.T, dir string) { gitRun(t, dir, "config", "color.ui", "always") },
		"textconv": func(t *testing.T, dir string) {
			gitRun(t, dir, "config", "diff.upper.textconv", "tr a-z A-Z <")
			writeFile(t, filepath.Join(dir, ".git", "info", "attributes"), "*.py diff=upper\n")
		},
		"-diff attribute": func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, ".git", "info", "attributes"), "*.py -diff\n")
		},
		"diff.noprefix":           func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.noprefix", "true") },
		"diff.mnemonicPrefix":     func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.mnemonicPrefix", "true") },
		"diff.context":            func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.context", "0") },
		"diff.interHunkContext":   func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.interHunkContext", "9") },
		"diff.renames":            func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.renames", "copies") },
		"diff.suppressBlankEmpty": func(t *testing.T, dir string) { gitRun(t, dir, "config", "diff.suppressBlankEmpty", "true") },
	} {
		t.Run(name, func(t *testing.T) {
			dir, session := initRepo(t)
			writeFile(t, filepath.Join(dir, "app.py"), before)
			gitRun(t, dir, "commit", "-qam", "base")
			setup(t, dir)
			if err := CaptureBaseline(dir, session); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "app.py"), after)

			got, ok, skip, err := ChangedFiles(dir, session)
			if err != nil || !ok {
				t.Fatalf("ok=%v skip=%q err=%v", ok, skip, err)
			}
			since := ChangesSince(dir, "HEAD")
			if len(got) != 1 || len(since) != 1 {
				t.Fatalf("got %d changes, %d since HEAD, want 1 each", len(got), len(since))
			}
			if got[0].AddedText != "d = 4\n" || !reflect.DeepEqual(got[0].AddedLines, []int{6}) {
				t.Errorf("ChangedFiles: AddedText=%q AddedLines=%v, want the one added line at 6", got[0].AddedText, got[0].AddedLines)
			}
			if since[0].AddedText != "d = 4\n" || !reflect.DeepEqual(since[0].AddedLines, []int{6}) {
				t.Errorf("ChangesSince: AddedText=%q AddedLines=%v, want the one added line at 6", since[0].AddedText, since[0].AddedLines)
			}
		})
	}
}

// The commits a mid-turn pull brought in are read from `git log -p`, whose file paths a prefix setting changes.
func TestImportedAdditionsIgnoreDiffPrefixConfig(t *testing.T) {
	for _, key := range []string{"diff.noprefix", "diff.mnemonicPrefix"} {
		t.Run(key, func(t *testing.T) {
			dir, _ := initRepo(t)
			base := strings.TrimSpace(gitOut(t, dir, "rev-parse", "HEAD"))
			writeFile(t, filepath.Join(dir, "b", "x.py"), "y = 2\n")
			gitRun(t, dir, "add", "-A")
			gitRun(t, dir, "commit", "-qm", "theirs")
			gitRun(t, dir, "config", key, "true")

			got := importedAdditions(dir, base, time.Now().Add(time.Hour).Unix())

			if got["b/x.py"]["y = 2"] != 1 {
				t.Errorf("imported = %v, want the line under b/x.py", got)
			}
		})
	}
}

// A binary file replaced by text must not put the old binary's bytes on the wire.
func TestTextOverBinarySendsNoBinaryContent(t *testing.T) {
	dir, session := initRepo(t)
	writeFile(t, filepath.Join(dir, "blob.py"), "\x00\x01secretbytes\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-qm", "base")
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "blob.py"), "x = 1\n")

	got, _, _, err := ChangedFiles(dir, session)

	if err != nil || len(got) != 1 {
		t.Fatalf("changes=%d err=%v", len(got), err)
	}
	if got[0].RemovedText != "" {
		t.Errorf("RemovedText = %q, want nothing from the binary", got[0].RemovedText)
	}
}

const plusPlusDiff = "diff --git a/f.c b/f.c\n--- a/f.c\n+++ b/f.c\n@@ -1,3 +1,3 @@\n int count;\n---count;\n+++count;\n+++ b;\n tail\n"

// Only the headers before a hunk are headers: `++count;` renders as `+++count;` inside one.
func TestAddedAndRemovedLinesThatLookLikeHeaders(t *testing.T) {
	if got, want := addedLines(plusPlusDiff), "++count;\n++ b;\n"; got != want {
		t.Errorf("addedLines = %q, want %q", got, want)
	}
	if got, want := addedLineNumbers(plusPlusDiff), []int{2, 3}; !reflect.DeepEqual(got, want) {
		t.Errorf("addedLineNumbers = %v, want %v", got, want)
	}
	if got, _ := removedLines(plusPlusDiff, 1000); got != "--count;\n" {
		t.Errorf("removedLines = %q, want %q", got, "--count;\n")
	}
}

// A pathspec naming a file that replaced a directory yields several files in one diff, and the
// second file's headers follow the first one's hunk.
func TestHeadersOfASecondFileAreNotContent(t *testing.T) {
	two := plusPlusDiff + "diff --git a/f.c/x b/f.c/x\n--- a/f.c/x\n+++ b/f.c/x\n@@ -1 +1 @@\n-old\n+new\n"
	if got, want := addedLines(two), "++count;\n++ b;\nnew\n"; got != want {
		t.Errorf("addedLines = %q, want %q", got, want)
	}
	if got, want := addedLineNumbers(two), []int{2, 3, 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("addedLineNumbers = %v, want %v", got, want)
	}
	if got, _ := removedLines(two, 1000); got != "--count;\nold\n" {
		t.Errorf("removedLines = %q, want %q", got, "--count;\nold\n")
	}
}

func TestImportedPatchLineThatLooksLikeAHeader(t *testing.T) {
	out := map[string]map[string]int{}
	addImportedPatch(out, "diff --git a/f.c b/f.c\n--- a/f.c\n+++ b/f.c\n@@ -1,0 +2,2 @@\n+++ count;\n+next;\n")
	want := map[string]map[string]int{"f.c": {"++ count;": 1, "next;": 1}}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("imported = %v, want %v", out, want)
	}
}

// An untracked file is reviewed when any of it changed, however far into the file the edit is.
func TestSameLengthEditDeepInAnUntrackedFileIsReviewed(t *testing.T) {
	for name, size := range map[string]int{
		"hashed whole": 100 * 1024,
		"over the cap": 2 * maxHashBytes,
	} {
		t.Run(name, func(t *testing.T) {
			dir, session := initRepo(t)
			body := strings.Repeat("x = 1\n", size/6)
			path := filepath.Join(dir, "big.py")
			same := filepath.Join(dir, "same.py")
			writeAged(t, path, body, time.Hour)
			writeAged(t, same, body, time.Hour)
			if err := CaptureBaseline(dir, session); err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, strings.TrimSuffix(body, "x = 1\n")+"y = 2\n")

			got := changedSet(t, dir, session)

			if !got["big.py"] {
				t.Error("a same-length edit past the first 64 KB was not reviewed")
			}
			if got["same.py"] {
				t.Error("an untouched file was reviewed")
			}
		})
	}
}

// A rewrite with the same bytes is not an edit, so a file small enough to hash whole is not judged on its mtime.
func TestTouchedUntrackedFileUnderTheCapIsNotReviewed(t *testing.T) {
	dir, session := initRepo(t)
	body := strings.Repeat("x = 1\n", 200*1024/6)
	path := filepath.Join(dir, "big.py")
	writeAged(t, path, body, time.Hour)
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	writeAged(t, path, body, 0)

	if got := changedSet(t, dir, session); got["big.py"] {
		t.Error("a file rewritten with identical content was reviewed")
	}
}

// Over the cap a new mtime is all that can show an edit, so the file is reviewed, but none of its
// lines may be claimed for the agent: they can all be the developer's.
func TestTouchedUntrackedFileOverTheCapClaimsNoLines(t *testing.T) {
	// Arrange
	dir, session := initRepo(t)
	body := strings.Repeat("x = 1\n", 2*maxHashBytes/6)
	path := filepath.Join(dir, "big.py")
	writeAged(t, path, body, time.Hour)
	if err := CaptureBaseline(dir, session); err != nil {
		t.Fatal(err)
	}
	writeAged(t, path, body, 0)

	// Act
	got, ok, _, err := ChangedFiles(dir, session)

	// Assert
	if err != nil || !ok || len(got) != 1 {
		t.Fatalf("ok=%v err=%v changes=%d, want the one file", ok, err, len(got))
	}
	if got[0].AddedLines != nil {
		t.Errorf("%d lines claimed for the agent, want none", len(got[0].AddedLines))
	}
}

// Git calls a file binary by its first 8,000 bytes or its attributes; a NUL past the changed lines
// still makes it one.
func TestBinaryWithItsNULFarFromTheChangeIsNotReadAsText(t *testing.T) {
	// Arrange
	dir, _ := initRepo(t)
	writeFile(t, filepath.Join(dir, ".git", "info", "attributes"), "*.dat binary\n")
	tail := strings.Repeat("pad\n", 4000) + "\x00\n"
	writeFile(t, filepath.Join(dir, "blob.dat"), "old secretbytes\n"+tail)
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-qm", "base")
	writeFile(t, filepath.Join(dir, "blob.dat"), "new\n"+tail)

	// Act
	diff, err := patchDiff(dir, "HEAD", "--", "blob.dat")

	// Assert
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(diff, "secretbytes") {
		t.Errorf("a binary's old bytes were read as removed code: %q", diff)
	}
}

func TestCommitRangeDiffIgnoresExternalDiff(t *testing.T) {
	dir, _ := initRepo(t)
	base := gitOut(t, dir, "rev-parse", "HEAD")
	writeFile(t, filepath.Join(dir, "app.py"), "import os\ny = 2\n")
	gitRun(t, dir, "commit", "-qam", "turn")
	tip := gitOut(t, dir, "rev-parse", "HEAD")
	gitRun(t, dir, "config", "diff.external", "true")

	cc := &changeCollector{decisions: wire.NewFileDecisions()}
	cc.fromCommitRange(dir, repoBaseline{}, strings.TrimSpace(base), turnCommit{sha: strings.TrimSpace(tip)}, map[string]bool{})

	if len(cc.changes) != 1 {
		t.Fatalf("changes = %v", cc.changes)
	}
	if c := cc.changes[0]; c.AddedText != "y = 2\n" || !reflect.DeepEqual(c.AddedLines, []int{2}) {
		t.Errorf("AddedText=%q AddedLines=%v", c.AddedText, c.AddedLines)
	}
}
