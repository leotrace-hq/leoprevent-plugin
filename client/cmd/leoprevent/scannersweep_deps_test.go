package main

import (
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/sweep"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// A finding the server judged absent is taken back to unjudged when its package was withheld from
// that file as private: the server never saw it (LEO-1271). Others stay absent.
func TestWithheldAbsentTakesBackWhatWasNeverSent(t *testing.T) {
	// Arrange
	resp := wire.SweepResponse{Absent: 3, Unjudged: 1, AbsentDependencies: []wire.SweepAbsentDependency{
		{File: "infra/package-lock.json", Package: "minimatch"},
		{File: "infra/package-lock.json", Package: "lodash"},
		{File: "web/package-lock.json", Package: "minimatch"},
	}}
	withheld := sweep.Withheld{"infra/package-lock.json": {"minimatch": true}}

	// Act
	absent, unjudged := withheldAbsent(resp, withheld)

	// Assert
	if absent != 2 || unjudged != 2 {
		t.Fatalf("absent, unjudged = %d, %d; want 2, 2", absent, unjudged)
	}
}
