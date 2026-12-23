package wire

import (
	"strings"
	"testing"
)

const (
	flaggedRoute = "import { db } from \"../lib/db\";\nexport async function GET(req) {\n  return db.query(\"select * from orders where id = \" + req.id);\n}\n"
	fixedRoute   = "import { db } from \"../lib/db\";\nexport async function GET(req) {\n  return db.query(\"select * from orders where id = $1\", [req.id]);\n}\n"
	// inventedKey is made up for this test.
	inventedKey = "inv_k3y_0000example0000"
)

func filePaths(files []ChangedFile) string {
	var out []string
	for _, c := range files {
		out = append(out, c.Path)
	}
	return strings.Join(out, " ")
}

func fixCheckPaths(findings []Finding, before, after []ChangedFile) string {
	_, after = ForFixCheck(findings, before, after)
	return filePaths(after)
}

func TestForFixCheckKeepsWhatAReviewSendsAndDropsWhatItSkips(t *testing.T) {
	// Arrange
	const route = "app/api/orders/route.ts"
	before := []ChangedFile{{Path: route, FullContent: "let key = \"" + inventedKey + "\";\n  });\n" + flaggedRoute}}
	files := []ChangedFile{
		// The import only moved within the file, so the file didn't lose it.
		{Path: route, FullContent: fixedRoute, AddedText: "import { db } from \"../lib/db\";\n",
			RemovedText: "import { db } from \"../lib/db\";\n  return db.query(\"select * from orders where id = \" + req.id);\n"},
		{Path: "lib/helper.ts", AddedText: "export const check = 1;\n"},
		// Where a key belongs, however the name is spelled.
		{Path: ".github/hooks/.ENV", AddedText: "KEY=" + inventedKey + "\n"},
		{Path: "src/.ENV", AddedText: "KEY=" + inventedKey + "\n"},
		// The flagged file lost this line too, but so short a line says nothing.
		{Path: "tests/loop.test.ts", AddedText: "  });\n"},
		{Path: "docs/notes.md", AddedText: "# Notes\nThe query uses a parameter now.\n"},
		// It shares lines with the flagged file, but only ones that file still has.
		{Path: "tests/route.test.ts", AddedText: "import { db } from \"../lib/db\";\nexport async function GET(req) {\n}\n"},
		{Path: "tests/old.test.ts", RemovedText: flaggedRoute, Deleted: true},
	}

	// Act
	got := fixCheckPaths([]Finding{{Rule: "sqli", Location: route + ":3"}}, before, files)

	// Assert
	if got != route+" lib/helper.ts" {
		t.Errorf("kept %q", got)
	}
}

func TestForFixCheckKeepsAFileWithAFindingHoweverItIsSpelled(t *testing.T) {
	files := []ChangedFile{{Path: "tests/seed.py", AddedText: "os.system(name)\n"}, {Path: "docs/notes.md", AddedText: "# Notes\n"}}
	for location, want := range map[string]string{
		"tests/seed.py:1":      "tests/seed.py",
		"tests/seed.py":        "tests/seed.py",
		"./tests/seed.py:1":    "tests/seed.py",
		"seed.py:1":            "tests/seed.py",
		"shop/tests/seed.py:1": "tests/seed.py",
		"lib/seed.py:1":        "tests/seed.py",
		"lib/other.py:1":       "",
		"":                     "",
	} {
		if got := fixCheckPaths([]Finding{{Rule: "cmdi", Location: location}}, nil, files); got != want {
			t.Errorf("%q kept %q, want %q", location, got, want)
		}
	}

	// With several repositories in one session, the file with exactly that path is the one. Without it,
	// any of them can be.
	files = []ChangedFile{{Path: "shop/tests/seed.py"}, {Path: "tests/seed.py"}, {Path: "build/seed.py"}}
	const all = "shop/tests/seed.py tests/seed.py build/seed.py"
	for location, want := range map[string]string{
		"tests/seed.py:1":        "tests/seed.py",
		"./shop/tests/seed.py:1": "shop/tests/seed.py",
		"api/tests/seed.py:1":    all,
		"seed.py:1":              all,
	} {
		if got := fixCheckPaths([]Finding{{Rule: "cmdi", Location: location}}, files, files); got != want {
			t.Errorf("%q kept %q, want %q", location, got, want)
		}
	}
}

// The flagged code and the files as they are now get one decision, so a file is on both sides or on
// neither.
func TestForFixCheckDecidesOnceForBothSides(t *testing.T) {
	const call = "os.system(name)\n"
	cases := map[string]struct {
		location      string
		before, after []ChangedFile
		want          string
	}{
		"a file that an older plugin still reviewed": {
			"app.py:1",
			[]ChangedFile{{Path: "app.py", FullContent: call}, {Path: "docs/export.json", AddedText: "{}\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "list_files()\n"}, {Path: "docs/export.json", AddedText: "{}\n"}},
			"app.py | app.py",
		},
		"the path in the finding is a little off, and the fix adds a file with exactly that path": {
			"tests/seed.py:1",
			[]ChangedFile{{Path: "shop/tests/seed.py", FullContent: call}},
			[]ChangedFile{{Path: "shop/tests/seed.py", FullContent: "list_files()\n"}, {Path: "tests/seed.py", FullContent: "pass\n"}},
			"shop/tests/seed.py | shop/tests/seed.py tests/seed.py",
		},
		"the same, when the review saw the file only through an import": {
			"tests/seed.py:1",
			[]ChangedFile{{Path: "app.py", FullContent: "import seed\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "import seed\n"}, {Path: "shop/tests/seed.py", FullContent: "list_files()\n"}, {Path: "tests/seed.py", FullContent: "pass\n"}},
			"app.py | app.py shop/tests/seed.py tests/seed.py",
		},
		"the file with the finding is on the other side only": {
			"tests/seed.py:1",
			[]ChangedFile{{Path: "tests/seed.py", FullContent: call}},
			[]ChangedFile{{Path: "app.py", FullContent: "list_files()\n"}},
			"tests/seed.py | app.py",
		},
		"a secret file with a finding, and notes that got a line of it": {
			"src/.ENV:1",
			[]ChangedFile{{Path: "app.py", FullContent: call}, {Path: "src/.ENV", FullContent: "KEY=" + inventedKey + "\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: call}, {Path: "src/.ENV", FullContent: "KEY=\n"}, {Path: "docs/notes.md", AddedText: "KEY=" + inventedKey + "\n"}},
			"app.py | app.py",
		},
		"a file that the flagged line moved to": {
			"app.py:1",
			[]ChangedFile{{Path: "app.py", FullContent: call}, {Path: "tests/seed.py", AddedText: "import os\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "import seed\n"}, {Path: "tests/seed.py", AddedText: "import os\n" + call}},
			"app.py tests/seed.py | app.py tests/seed.py",
		},
	}
	for name, tc := range cases {
		before, after := ForFixCheck([]Finding{{Rule: "cmdi", Location: tc.location}}, tc.before, tc.after)
		if got := filePaths(before) + " | " + filePaths(after); got != tc.want {
			t.Errorf("%s: kept %q, want %q", name, got, tc.want)
		}
	}
}

// Moving the flagged code or key into a file a review skips is not a fix, so the check has to see it.
func TestForFixCheckKeepsWhereTheFlaggedCodeWentTo(t *testing.T) {
	const route, moved = "app/api/orders/route.ts", "tests/orders/route.ts"
	at := func(paths ...string) (out []Finding) {
		for _, p := range paths {
			out = append(out, Finding{Rule: "r", Location: p + ":1"})
		}
		return out
	}
	cases := map[string]struct {
		findings      []Finding
		before, files []ChangedFile
	}{
		"a git rename, which arrives under the new path with only this turn's lines as added": {
			at(route),
			[]ChangedFile{{Path: route, FullContent: flaggedRoute}},
			[]ChangedFile{{Path: moved, AddedText: "import { db } from \"../../lib/db\";\n", FullContent: strings.Replace(flaggedRoute, "../lib", "../../lib", 1)}},
		},
		"a deleted file and a new one, when only the diff tells what the old one held": {
			at(route), nil,
			[]ChangedFile{{Path: route, RemovedText: flaggedRoute, Deleted: true}, {Path: moved, AddedText: flaggedRoute}},
		},
		"a function moved out of a file that stays": {
			at(route),
			[]ChangedFile{{Path: route, FullContent: flaggedRoute}},
			[]ChangedFile{{Path: route, FullContent: "export { GET } from \"../orders\";\n"}, {Path: moved, AddedText: "  // moved\n" + flaggedRoute}},
		},
		"one short call": {
			at("app.js"),
			[]ChangedFile{{Path: "app.js", FullContent: "run(x)\n"}},
			[]ChangedFile{{Path: "app.js", FullContent: "list()\n"}, {Path: moved, AddedText: "  run(x)\n"}},
		},
		"a line that another file with a finding still has": {
			at("app.py", "admin.py"),
			[]ChangedFile{{Path: "app.py", FullContent: "os.system(name)\n"}, {Path: "admin.py", FullContent: "os.system(name)\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "import moved\n"}, {Path: "admin.py", FullContent: "os.system(name)\n"}, {Path: moved, AddedText: "os.system(name)\n"}},
		},
		"a line that another file with a finding got as well": {
			at("app.py", "admin.py"),
			[]ChangedFile{{Path: "app.py", FullContent: "os.system(name)\n"}, {Path: "admin.py", FullContent: "eval(name)\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "import moved\n"}, {Path: "admin.py", FullContent: "eval(name)\nos.system(name)\n"}, {Path: moved, AddedText: "os.system(name)\n"}},
		},
		"one of two equal lines": {
			at("app.py"),
			[]ChangedFile{{Path: "app.py", FullContent: "os.system(name)\nlist_files()\nos.system(name)\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "list_files()\nos.system(name)\n"}, {Path: moved, AddedText: "os.system(name)\n"}},
		},
		"one of two equal lines, when only the diff tells what the file held": {
			at("app.py"), nil,
			[]ChangedFile{{Path: "app.py", FullContent: "list_files()\nos.system(name)\n", RemovedText: "os.system(name)\n"}, {Path: moved, AddedText: "os.system(name)\n"}},
		},
		"a line outside the part that is sent of a large file": {
			at("app.py"),
			[]ChangedFile{{Path: "app.py", FullContent: "import os\n", AddedText: "os.system(name)\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "import os\n"}, {Path: moved, FullContent: "import app\n", AddedText: "os.system(name)\n"}},
		},
		"a key that gets a new line around it": {
			at("app.py"),
			[]ChangedFile{{Path: "app.py", FullContent: "KEY = \"" + inventedKey + "\"\n"}},
			[]ChangedFile{{Path: "app.py", FullContent: "KEY = os.environ[\"KEY\"]\n"}, {Path: moved, AddedText: "{\"env\": {\"KEY\": \"" + inventedKey + "\"}}\n"}},
		},
	}
	for name, tc := range cases {
		if got := fixCheckPaths(tc.findings, tc.before, tc.files); !strings.HasSuffix(got, moved) {
			t.Errorf("%s: kept only %q", name, got)
		}
	}
}
