package projectconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
)

func TestMigrationScopesPerRepository(t *testing.T) {
	shop := t.TempDir()
	billing := t.TempDir()
	if err := os.WriteFile(filepath.Join(shop, FileName), []byte(`{"supabase_prisma_migrations":["prisma/migrations/","prisma/migrations"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	changes := []transcript.Change{
		{RepoRoot: shop, RepoDir: "shop", FilePath: "shop/prisma/migrations/20260101_x/migration.sql"},
		{RepoRoot: billing, RepoDir: "billing", FilePath: "billing/prisma/migrations/20260101_x/migration.sql"},
	}
	if got, want := MigrationScopes(changes), (map[string][]string{shop: {"shop/prisma/migrations"}, billing: nil}); !reflect.DeepEqual(got, want) {
		t.Fatalf("scopes = %v, want %v", got, want)
	}
	if err := os.Remove(filepath.Join(shop, FileName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(billing, FileName), filepath.Join(shop, FileName)); err != nil {
		t.Fatal(err)
	}
	if got := MigrationScopes(changes)[shop]; len(got) != 0 {
		t.Fatalf("symlinked config granted scope: %v", got)
	}
}

func TestInvalidScopeGrantsNothing(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, FileName), []byte(`{"supabase_prisma_migrations":["prisma/migrations","../prisma/migrations"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := MigrationScopes([]transcript.Change{{RepoRoot: root}})[root]; len(got) != 0 {
		t.Fatalf("invalid config granted scope: %v", got)
	}
}

func TestLinkedConfigWithinRepositoryGrantsNothing(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "other.json")
	if err := os.WriteFile(other, []byte(`{"supabase_prisma_migrations":["prisma/migrations"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(root, FileName)); err != nil {
		t.Fatal(err)
	}
	if got := MigrationScopes([]transcript.Change{{RepoRoot: root}})[root]; len(got) != 0 {
		t.Fatalf("linked config granted scope: %v", got)
	}
}
