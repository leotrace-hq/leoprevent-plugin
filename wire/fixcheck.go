package wire

import (
	"slices"
	"strings"
	"unicode"

	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
)

// ForFixCheck is what a fix check (/outcome) gets of before, the code that was flagged, and of after,
// the turn's changed files as they are now: both without the files that a review skips, such as docs,
// a lockfile or a test (LEO-1381). The plugin asks it what to send, and the server what to keep of an
// older plugin's request, so both decide alike. What this gives up is in docs/models.md.
//
// It decides once per file, so a file is on both sides or on neither. One that a review skips for its
// name (pathgate.HoldsNoFix) still stays when:
//
//   - a finding is in it;
//   - it now holds a line or a key that a file with a finding lost. Without it, moving the flagged
//     code to a test, or a flagged key to .vscode/launch.json, would look like removing it, and the
//     finding would read as fixed.
//
// A secret file goes out first, so it never stays and no other file stays for what it held (LEO-1379).
// A check that an older plugin saved can hold one.
func ForFixCheck(findings []Finding, before, after []ChangedFile) (_, _ []ChangedFile) {
	secret := func(c ChangedFile) bool { return pathgate.IsSecretPath(c.Path) }
	before, after = slices.DeleteFunc(slices.Clone(before), secret), slices.DeleteFunc(slices.Clone(after), secret)
	stays := withFinding(findings, before, after)
	leftOut := func(c ChangedFile) bool { return pathgate.HoldsNoFix(c.Path) && !stays[c.Path] }
	lost := lostPieces(stays, before, after)
	for _, c := range after {
		if leftOut(c) && holdsOneOf(lost, c) {
			stays[c.Path] = true
		}
	}
	return slices.DeleteFunc(before, leftOut), slices.DeleteFunc(after, leftOut)
}

// withFinding names the files that a finding is in: the file with exactly the path that the finding gives,
// when the flagged code has it. Otherwise it can be any file that a review accepts for that path (MatchTier),
// because a judge can leave out the leading folders or name another one, and a review can have seen the file
// only through an import. They all stay, so a file that the fix adds never takes the flagged one's place.
func withFinding(findings []Finding, before, after []ChangedFile) map[string]bool {
	flagged := map[string]bool{}
	for _, f := range findings {
		cited := ParseLocation(f.Location).Path
		exact := slices.ContainsFunc(before, func(c ChangedFile) bool { return MatchTier(cited, c.Path) == 1 })
		for _, c := range slices.Concat(before, after) {
			if tier := MatchTier(cited, c.Path); tier == 1 || tier != 0 && !exact {
				flagged[c.Path] = true
			}
		}
	}
	return flagged
}

// lostPieces is what a flagged file holds fewer times than it did. It looks at each file on its own: a
// line that moved out of one is lost, also when another file, or another place in it, has the same line.
func lostPieces(flagged map[string]bool, before, after []ChangedFile) map[string]bool {
	lost := map[string]bool{}
	for p := range flagged {
		// The diff counts too: the text of a large file is cut, and a file that the review saw only
		// through an import is not in before.
		text, diff := map[string]int{}, map[string]int{}
		count := func(files []ChangedFile, by int) {
			for _, c := range files {
				if c.Path == p {
					countPieces(text, textOf(c), by)
					countPieces(diff, c.AddedText, by)
					countPieces(diff, c.RemovedText, -by)
				}
			}
		}
		count(before, 1)
		count(after, -1)
		for _, fewer := range []map[string]int{text, diff} {
			for piece, n := range fewer {
				if n > 0 {
					lost[piece] = true
				}
			}
		}
	}
	return lost
}

func holdsOneOf(lost map[string]bool, c ChangedFile) bool {
	if len(lost) == 0 {
		return false
	}
	has := map[string]int{}
	countPieces(has, c.FullContent, 1)
	countPieces(has, c.AddedText, 1)
	for piece := range has {
		if lost[piece] {
			return true
		}
	}
	return false
}

func textOf(c ChangedFile) string {
	if c.FullContent != "" {
		return c.FullContent
	}
	return c.AddedText
}

// countPieces adds by to the count of what can still be recognized of text after it moved to another
// file: its lines, and its words that look like a key, because a moved key gets a new line around it.
// A line with fewer than four letters and digits, such as "});" or "end", says too little.
func countPieces(count map[string]int, text string, by int) {
	letterOrDigit := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		size := 0
		for _, r := range line {
			if letterOrDigit(r) {
				size++
			}
		}
		if size >= 4 {
			count[line] += by
		}
		for _, w := range strings.FieldsFunc(line, func(r rune) bool { return !letterOrDigit(r) && r != '_' && r != '-' }) {
			if len(w) >= 8 && strings.ContainsFunc(w, unicode.IsLetter) && strings.ContainsFunc(w, unicode.IsDigit) {
				count[w] += by
			}
		}
	}
}
