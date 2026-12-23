package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/config"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/sweep"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// A batch that an older plugin saved can hold a finding in a file that counts as secret now. Its answer is
// not sent (LEO-1379), so the command must not say that it was recorded.
func TestAnAnswerThatIsNotSentIsNotCalledRecorded(t *testing.T) {
	for location, want := range map[string]struct{ exit, calls, left int }{
		"lib.py:1":                  {0, 1, 0},
		"config/credentials.json:1": {1, 0, 1},
	} {
		// Arrange
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/outcome" {
				calls++
			}
			_, _ = w.Write([]byte(`{"accepted":true,"scored":true}`))
		}))
		tmp := t.TempDir()
		restoreConfig, restoreSweep := config.SetUserConfigDirForTest(tmp), sweep.SetUserConfigDirForTest(tmp)
		t.Setenv("HOME", tmp)
		t.Setenv("LEOPREVENT_LOG", filepath.Join(tmp, "client.log"))
		t.Setenv("LEOPREVENT_SERVER_URL", srv.URL)
		t.Setenv("LEOPREVENT_LICENSE_KEY", "lp_live_test")
		t.Chdir(disputeRepoDir(t))
		if err := sweep.Save(sweep.State{Tool: "aikido", Repo: disputeRepo, Pending: []sweep.Pending{{ReviewID: "rev_1",
			Findings: []wire.Finding{{Rule: "x", Location: "app.py:1"}, {Rule: "y", Location: location}}}}}); err != nil {
			t.Fatal(err)
		}

		// Act
		code := runSweepAnswer(aikidoSweep, []string{"--review", "rev_1"}, strings.NewReader("app.py:1: agree\n"))

		// Assert
		state, _ := sweep.Load("aikido", disputeRepo)
		if code != want.exit || calls != want.calls || len(state.Pending) != want.left {
			t.Errorf("%s: exit %d, %d calls, %d batches left, want %+v", location, code, calls, len(state.Pending), want)
		}
		srv.Close()
		restoreSweep()
		restoreConfig()
	}
}
