// Package projectconfig reads the repository's explicit review opt-ins. It
// never reads database credentials or infers a database from dependencies.
package projectconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/pathgate"
)

const FileName = ".leoprevent.json"
const maxConfigBytes = 16 * 1024

type reviewConfig struct {
	SupabasePrismaMigrations []string `json:"supabase_prisma_migrations"`
}

// MigrationScopes returns, by repository root, the folders each changed repository
// opted in. They are in the same workspace-relative namespace as Change.FilePath,
// including a repository label on multi-repo turns. A missing, invalid or linked
// config grants no Prisma exception.
func MigrationScopes(changes []transcript.Change) map[string][]string {
	scopes := map[string][]string{}
	for _, change := range changes {
		root := change.RepoRoot
		if _, seen := scopes[root]; seen || root == "" {
			continue
		}
		dirs, err := read(root)
		if err != nil {
			slog.Warn("Supabase Prisma migration opt-in unavailable", "repo", change.RepoDir, "err", err)
		}
		if change.RepoDir != "" {
			for i, dir := range dirs {
				dirs[i] = change.RepoDir + "/" + dir
			}
		}
		scopes[root] = dirs
	}
	return scopes
}

func read(root string) ([]string, error) {
	repo, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer repo.Close()
	stat, err := repo.Lstat(FileName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > maxConfigBytes {
		return nil, fmt.Errorf("%s is not a regular config file under %d bytes", FileName, maxConfigBytes)
	}
	// Open only the fixed config name inside the repository root. Compare the
	// opened file with the lstat result so a symlink swap cannot redirect it.
	f, err := repo.Open(FileName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	openedStat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(stat, openedStat) {
		return nil, fmt.Errorf("%s changed while opening", FileName)
	}
	content, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxConfigBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", FileName, maxConfigBytes)
	}
	var cfg reviewConfig
	if err := json.Unmarshal(content, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.SupabasePrismaMigrations) > 16 {
		return nil, fmt.Errorf("too many supabase_prisma_migrations directories")
	}
	seen := map[string]bool{}
	var dirs []string
	for _, value := range cfg.SupabasePrismaMigrations {
		dir, ok := pathgate.NormalizePrismaMigrationDir(value)
		if !ok {
			return nil, fmt.Errorf("invalid supabase_prisma_migrations directory")
		}
		if !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, strings.TrimSuffix(dir, "/"))
		}
	}
	return dirs, nil
}
