package engine

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent/claude"
)

// metaCounter counts how often the turn's metadata is read from the transcript.
type metaCounter struct {
	*claude.Adapter
	reads atomic.Int32
}

func (m *metaCounter) TurnMeta(ev agent.Event) (agent.TurnMeta, error) {
	m.reads.Add(1)
	return m.Adapter.TurnMeta(ev)
}

// Each check used to read the whole transcript again, and run git again, for the same answer.
func TestATurnsMetadataIsReadOnceForAllItsChecks(t *testing.T) {
	const session = "engine-meta-once"
	dir := depRepo(t, session, map[string]string{"package-lock.json": npmLock("4.17.15"), "app.js": "fetch(url)\n"})
	a, r := &metaCounter{Adapter: claude.New()}, &depReviewer{}

	code, _, _ := runWith(a, r, fmt.Sprintf(`{"stop_hook_active":false,"hook_event_name":"Stop","cwd":%q,"session_id":%q}`, dir, session))

	if code != 0 || !r.called || len(r.depRequests) == 0 {
		t.Fatalf("both checks must run: exit %d, reviewed %v, %d dependency requests", code, r.called, len(r.depRequests))
	}
	if n := a.reads.Load(); n != 1 {
		t.Errorf("transcript read %d times for the turn's metadata, want once", n)
	}
	m := r.depRequests[0].Meta
	if m == nil || m.Agent != "claude" || m.Developer != r.gotMeta.Developer || m.Repo != r.gotMeta.Repo {
		t.Errorf("the dependency request must carry the review's identity: %+v vs %+v", m, r.gotMeta)
	}
}
