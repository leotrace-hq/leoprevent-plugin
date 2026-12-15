package pathgate

import "testing"

func TestIsLargeData_OnlyJSONOverTheLimit(t *testing.T) {
	// Arrange
	cases := []struct {
		path string
		size int
		want bool
	}{
		{"docs/evaluations/results.json", LargeDataBytes + 1, true},
		{"fixtures/EXPORT.JSON", 1_200_000, true},
		{"docs/evaluations/results.json", LargeDataBytes, false},
		{"package.json", 4_000, false},
		{"src/handler.ts", 2_000_000, false},
		{"config/policy.yaml", 2_000_000, false},
	}

	for _, c := range cases {
		// Act
		got := IsLargeData(c.path, c.size)

		// Assert
		if got != c.want {
			t.Errorf("IsLargeData(%q, %d) = %v, want %v", c.path, c.size, got, c.want)
		}
	}
}

func TestInertReason_DumpsAndSpecsButNotHandWrittenSQL(t *testing.T) {
	// Arrange
	cases := map[string]string{
		"infrastructure/database/archive/baseline-db-20261203152719.sql": "database dump",
		"scripts/pg_dump_prod.sql":                                       "database dump",
		"db/backups/2026-11-01.sql":                                      "database dump",
		"server/src/adapters/banking/yapily/api/openapi.json":            "API spec",
		"server/.api/apis/modulr/openapi.json":                           "API spec",
		"supabase/schema.sql":                                            "",
		"db/functions/check_access.sql":                                  "",
		"src/openapi.ts":                                                 "",
	}

	for path, want := range cases {
		// Act
		got := InertReason(path)

		// Assert
		if got != want {
			t.Errorf("InertReason(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestSizeReason_LargeDataBeforeTooLarge(t *testing.T) {
	// Arrange
	cases := []struct {
		path string
		size int
		want string
	}{
		{"public/maps/regions.js", TooLargeBytes + 1, SizeTooLarge},
		{"src/handler.ts", TooLargeBytes + 1, SizeTooLarge},
		{"src/handler.ts", TooLargeBytes, ""},
		{"fixtures/export.json", LargeDataBytes + 1, SizeLargeData},
		{"fixtures/export.json", TooLargeBytes + 1, SizeTooLarge},
		{"fixtures/export.json", TooLargeBytes, ""},
		{"src/handler.ts", 0, ""},
	}

	for _, c := range cases {
		// Act
		got := SizeReason(c.path, c.size)

		// Assert
		if got != c.want {
			t.Errorf("SizeReason(%q, %d) = %q, want %q", c.path, c.size, got, c.want)
		}
	}
}
