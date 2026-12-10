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
	excluded []string) []wire.SweepDependencyFile {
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
	for _, dir := range order {
		if len(out) == wire.MaxSweepDependencyFiles {
			break
		}
		out = append(out, dependencyFile(root, dir, dirs[dir], excluded))
	}
	return out
}

func dependencyFile(root string,
	dir string,
	cited []string,
	excluded []string) wire.SweepDependencyFile {
	unread := wire.SweepDependencyFile{Path: cited[0], Unread: true}
	for _, rel := range dependencyCandidates(dir, cited) {
		if !safeDependencyPath(root, rel, excluded) {
			continue
		}
		reading, reader, err := deps.All.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || reader == nil {
			continue
		}
		pkgs := dependencyVersions(reading.Dependencies)
		if len(pkgs) > wire.MaxSweepDependencyPackages {
			return wire.SweepDependencyFile{Path: rel, Unread: true}
		}
		return wire.SweepDependencyFile{Path: rel, Ecosystem: reader.Ecosystem(), Packages: pkgs}
	}
	return unread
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
	if rel == "" || !filepath.IsLocal(clean) || pathgate.IsSecretPath(rel) {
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

func dependencyVersions(found []deps.Dependency) []wire.DependencyVersion {
	out := []wire.DependencyVersion{}
	for _, m := range deps.Collapse(deps.Unmarked(found)) {
		if m.Private {
			continue
		}
		out = append(out, wire.DependencyVersion{Name: m.Name, Version: m.Version,
			DependencyContext: wire.DependencyContext{Indirect: m.Indirect, Dev: m.Dev, DevOptional: m.DevOptional}})
	}
	return out
}
