package opencode

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

func TestEventMappingAndReviewContinuation(t *testing.T) {
	a := New()
	start, err := a.ParseEvent([]byte(`{"hook_event_name":"UserPromptSubmit","session_id":"ses-1","cwd":"/work/case","prompt_id":"msg-1","prompt":"fix parser"}`))
	if err != nil || start.Name != agent.EventUserPromptSubmit || start.PromptID != "msg-1" {
		t.Fatalf("start=%+v err=%v", start, err)
	}
	tool, err := a.ParseEvent([]byte(`{"hook_event_name":"PreToolUse","session_id":"ses-1","cwd":"/work/case","tool_input":{"filePath":"/work/case/src/parser.c"}}`))
	if err != nil || tool.Name != agent.EventPreToolUse || len(tool.EditPaths) != 1 || tool.EditPaths[0] != "/work/case/src/parser.c" {
		t.Fatalf("tool=%+v err=%v", tool, err)
	}
	stop, err := a.ParseEvent([]byte(`{"hook_event_name":"Stop","session_id":"ses-1","cwd":"/work/case","model":"north-mini-code-1.0","prompt":"fix parser","stop_hook_active":true,"last_assistant_message":"fixed"}`))
	if err != nil || stop.Name != "Stop" || !stop.StopHookActive || stop.LastAssistantMessage != "" {
		t.Fatalf("stop=%+v err=%v", stop, err)
	}
	if reply, err := a.AgentReply(stop); err != nil || reply != "fixed" {
		t.Fatalf("reply=%q err=%v", reply, err)
	}
	meta, err := a.TurnMeta(stop)
	if err != nil || meta.AgentModel != "north-mini-code-1.0" || meta.Prompt != "fix parser" {
		t.Fatalf("meta=%+v err=%v", meta, err)
	}
	if got := a.Environment(stop).Name; got != wire.EnvOpenCodeCLI {
		t.Fatalf("environment=%q", got)
	}
}

func TestFirstReplyCanAnswerAnOfferLocally(t *testing.T) {
	a := New()
	ev, err := a.ParseEvent([]byte(`{"hook_event_name":"Stop","session_id":"ses-1","cwd":"/work","last_assistant_message":"LeoPrevent: offer answered"}`))
	if err != nil || !a.ScanOfferAnswered(ev) {
		t.Fatalf("missed offer answer: %v", err)
	}
	if reply, err := a.AgentReply(ev); err != nil || reply != "" || ev.LastAssistantMessage != "" {
		t.Fatalf("unexpected outgoing reply: %q, %q, %v", reply, ev.LastAssistantMessage, err)
	}
}

func TestReviewUsesRewakeDecision(t *testing.T) {
	out, err := New().DeliverReview("repair the unsafe write", "banner", 1, nil, "one issue")
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}
	if result.Decision != "block" || !strings.Contains(result.Reason, "repair the unsafe write") {
		t.Fatalf("review output=%s", out)
	}
}

func TestUnknownEventAndMissingWorkspaceAreRejected(t *testing.T) {
	for _, payload := range []string{
		`{"hook_event_name":"Other","session_id":"ses-1","cwd":"/work/case"}`,
		`{"hook_event_name":"Stop","session_id":"ses-1"}`,
	} {
		if _, err := New().ParseEvent([]byte(payload)); err == nil {
			t.Fatalf("accepted %s", payload)
		}
	}
}
