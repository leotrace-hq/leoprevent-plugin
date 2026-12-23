package sweep

import (
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/leotrace-hq/leoprevent-plugin/deps"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func DependencyFiles(root string,
	plan []wire.SweepFile,
	excluded []string) ([]wire.SweepDependencyFile, Withheld) {
	dirs := map[string][]string{}
	var order []string
	for _, f := range plan {
		rel := strings.TrimPrefix(filepath.ToSlash(f.Path), "/")
		dir := path.Dir(rel)
		if _, seen := dirs[dir]; !seen {
			order = append(order, dir)
		}
		dirs[dir] = append(dirs[dir], rel)
	}
	sort.Strings(order)
	out := make([]wire.SweepDependencyFile, 0, len(order))
	withheld := Withheld{}
	for _, dir := range order {
		if len(out) == wire.MaxSweepDependencyFiles {
			break
		}
		f, private := dependencyFile(root, dir, dirs[dir], excluded)
		if len(private) > 0 {
			withheld[f.Path] = private
		}
		out = append(out, f)
	}
	return out, withheld
}

// Withheld is, per dependency file sent, the names of the private packages kept back from it
// (lowercased). They never leave the machine: they let the sweep tell "the server found no such
// package" apart from "the package was never sent".
type Withheld map[string]map[string]bool

// Has reports a private package named pkg kept back from file.
func (w Withheld) Has(file, pkg string) bool {
	return w[file][strings.ToLower(pkg)]
}

func dependencyFile(root string,
	dir string,
	cited []string,
	excluded []string) (wire.SweepDependencyFile, map[string]bool) {
	unread := wire.SweepDependencyFile{Path: cited[0], Unread: true}
	for _, rel := range dependencyCandidates(dir, cited) {
		if !safeDependencyPath(root, rel, excluded) {
			continue
		}
		reading, reader, err := deps.All.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || reader == nil {
			continue
		}
		pkgs, private := dependencyVersions(reading.Dependencies)
		if len(pkgs) > wire.MaxSweepDependencyPackages {
			return wire.SweepDependencyFile{Path: rel, Unread: true}, nil
		}
		return wire.SweepDependencyFile{Path: rel, Ecosystem: reader.Ecosystem(), Packages: pkgs}, private
	}
	return unread, nil
}

func dependencyCandidates(dir string,
	cited []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range cited {
		if _, ok := deps.All.For(p); ok {
			add(p)
		}
	}
	for _, name := range deps.All.Files() {
		add(path.Join(dir, name))
	}
	return out
}

func safeDependencyPath(root string,
	rel string,
	excluded []string) bool {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if rel == "" || !filepath.IsLocal(clean) || pathgate.IsSecretPath(filepath.ToSlash(clean)) {
		return false
	}
	if _, ok := pathgate.ExcludedPath(excluded, rel); ok {
		return false
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer r.Close()
	if linked(r, clean) {
		return false
	}
	info, err := r.Lstat(clean)
	return err == nil && info.Mode().IsRegular()
}

// dependencyVersions is what is sent for one dependency file: every public package. The names of
// the private ones, kept back, come second.
func dependencyVersions(found []deps.Dependency) ([]wire.DependencyVersion, map[string]bool) {
	out := []wire.DependencyVersion{}
	var private map[string]bool
	for _, m := range deps.Collapse(deps.Unmarked(found)) {
		if m.Private {
			if private == nil {
				private = map[string]bool{}
			}
			private[strings.ToLower(m.Name)] = true
			continue
		}
		out = append(out, wire.DependencyVersion{Name: m.Name, Version: m.Version,
			DependencyContext: wire.DependencyContext{Indirect: m.Indirect, Dev: m.Dev, DevOptional: m.DevOptional}})
	}
	return out, private
}

type DependencyUnreadable struct {
	Finding DependencyFinding
	Reason  string
}

type DependencyRecheck struct {
	Send       []DependencyFinding
	Unreadable []DependencyUnreadable
	Later      []DependencyFinding
}

func DependencyPlan(open []DependencyOpen) []wire.SweepFile {
	seen := map[string]bool{}
	var out []wire.SweepFile
	for _, o := range open {
		for _, f := range o.Findings {
			p := wire.ParseLocation(f.Location).Path
			if p != "" && !seen[p] {
				seen[p] = true
				out = append(out, wire.SweepFile{Path: p, Issues: 1})
			}
		}
	}
	return out
}

func RecheckDependencies(o DependencyOpen,
	files []wire.SweepDependencyFile,
	withheld Withheld) DependencyRecheck {
	var r DependencyRecheck
	for _, f := range o.Findings {
		file, ok := dependencyFileIn(files, wire.ParseLocation(f.Location).Path)
		switch {
		case !ok:
			r.Later = append(r.Later, f)
		case file.Unread:
			r.Unreadable = append(r.Unreadable, DependencyUnreadable{Finding: f, Reason: SkipNoDepsFile})
		case f.Package == "" && len(withheld[file.Path]) > 0, f.Package != "" && withheld.Has(file.Path, f.Package):
			r.Unreadable = append(r.Unreadable, DependencyUnreadable{Finding: f, Reason: SkipPrivate})
		default:
			r.Send = append(r.Send, f)
		}
	}
	return r
}

func dependencyFileIn(files []wire.SweepDependencyFile,
	p string) (wire.SweepDependencyFile, bool) {
	dir := dependencyDir(p)
	for _, f := range files {
		if dependencyDir(f.Path) == dir {
			return f, true
		}
	}
	return wire.SweepDependencyFile{}, false
}

func dependencyDir(p string) string {
	return path.Dir(strings.TrimPrefix(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./"), "/"))
}
