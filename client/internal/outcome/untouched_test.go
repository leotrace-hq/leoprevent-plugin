package outcome

import (
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// An edit that only moves a line leaves the added and removed text as they were. It must still
// count as a change, or a real fix is recorded as no fix.
func TestWithoutUntouchedKeepsAnyRealChange(t *testing.T) {
	base := wire.ChangedFile{Path: "late.py", AddedText: "guard()", AddedLines: []int{1}, BlobSHA: "aaa"}
	noBlob := base
	noBlob.BlobSHA = ""
	with := func(f wire.ChangedFile, edit func(*wire.ChangedFile)) wire.ChangedFile { edit(&f); return f }
	for name, c := range map[string]struct {
		before, after wire.ChangedFile
		kept          int
	}{
		"untouched":              {base, base, 0},
		"untouched, no blob":     {noBlob, noBlob, 0},
		"same blob, sliced body": {base, with(base, func(f *wire.ChangedFile) { f.FullContent = "x" }), 0},
		"moved":                  {base, with(base, func(f *wire.ChangedFile) { f.AddedLines = []int{84}; f.BlobSHA = "bbb" }), 1},
		"moved, no blob":         {noBlob, with(noBlob, func(f *wire.ChangedFile) { f.AddedLines = []int{84} }), 1},
		"same blob, other text":  {base, with(base, func(f *wire.ChangedFile) { f.AddedText = "other()" }), 1},
		"deleted":                {base, with(base, func(f *wire.ChangedFile) { f.Deleted = true }), 1},
	} {
		p := Pending{Unreviewed: []string{"late.py"}, Before: []wire.ChangedFile{c.before}}
		b, a := p.WithoutUntouched([]wire.ChangedFile{c.after})
		if len(b) != c.kept || len(a) != c.kept {
			t.Errorf("%s: kept %d/%d, want %d on both sides", name, len(b), len(a), c.kept)
		}
	}
}
