package opencode

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/leotrace-hq/leoprevent-plugin/client/internal/agent"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/review"
	"github.com/leotrace-hq/leoprevent-plugin/client/internal/transcript"
	"github.com/leotrace-hq/leoprevent-plugin/wire"
)

// Adapter accepts the small event envelope emitted by the OpenCode
// server plugin. OpenCode's experimental.idle hook can admit a synthetic message
// before the execution ends, which gives the Stop review an in-turn fix path.
type Adapter struct {
	model  string
	prompt string
	reply  string
}

func New() *Adapter           { return &Adapter{} }
func (*Adapter) Name() string { return "opencode" }
func (*Adapter) Environment(agent.Event) agent.Environment {
	return agent.Environment{Name: wire.EnvOpenCodeCLI}
}

func (a *Adapter) ParseEvent(stdin []byte) (agent.Event, error) {
	var p struct {
		Name                 string         `json:"hook_event_name"`
		SessionID            string         `json:"session_id"`
		Cwd                  string         `json:"cwd"`
		PromptID             string         `json:"prompt_id"`
		Prompt               string         `json:"prompt"`
		Model                string         `json:"model"`
		Tool                 string         `json:"tool_name"`
		Input                map[string]any `json:"tool_input"`
		StopHookActive       bool           `json:"stop_hook_active"`
		LastAssistantMessage string         `json:"last_assistant_message"`
	}
	if err := json.Unmarshal(stdin, &p); err != nil {
		return agent.Event{}, err
	}
	if p.SessionID == "" || p.Cwd == "" {
		return agent.Event{}, fmt.Errorf("OpenCode event needs session_id and cwd")
	}
	a.model, a.prompt, a.reply = p.Model, p.Prompt, ""
	ev := agent.Event{SessionID: p.SessionID, Cwd: p.Cwd}
	switch p.Name {
	case agent.EventUserPromptSubmit:
		ev.Name = agent.EventUserPromptSubmit
		ev.PromptID = p.PromptID
	case agent.EventPreToolUse:
		ev.Name = agent.EventPreToolUse
		ev.EditPaths, ev.TouchedPaths = toolPaths(p.Tool, p.Input)
	case "Stop":
		ev.Name = "Stop"
		ev.StopHookActive = p.StopHookActive
		// Keep the reply available for local offer tracking. Putting it in
		// ev.LastAssistantMessage would also send it as agent_note on /review.
		a.reply = p.LastAssistantMessage
	default:
		return agent.Event{}, fmt.Errorf("unsupported OpenCode event %q", p.Name)
	}
	return ev, nil
}

func toolPaths(tool string, input map[string]any) ([]string, []string) {
	if tool == "patch" || tool == "apply_patch" {
		patch, _ := input["patchText"].(string)
		paths := agent.PatchPaths(patch)
		return paths, paths
	}
	edits := agent.EditPathsFromToolInput(input)
	touched := agent.TouchedPathsFromToolInput(input)
	if dir, _ := input["workdir"].(string); tool == "shell" && dir != "" {
		// Keep the session cwd as the baseline key. Shell paths are relative
		// to workdir, which can itself name a different repository.
		for _, paths := range [][]string{edits, touched} {
			for i, path := range paths {
				if !filepath.IsAbs(path) {
					paths[i] = filepath.Join(dir, path)
				}
			}
		}
		// RecordEditedRepo takes the parent directory of each candidate.
		// A bare filename in the command yields no edit candidate on its own.
		edits = append(edits, dir+string(filepath.Separator))
	}
	return edits, touched
}

func (*Adapter) ChangedFiles(agent.Event) ([]transcript.Change, error) { return nil, nil }
func (a *Adapter) TurnMeta(agent.Event) (agent.TurnMeta, error) {
	return agent.TurnMeta{AgentModel: a.model, Prompt: a.prompt}, nil
}
func (a *Adapter) AgentReply(ev agent.Event) (string, error) {
	if !ev.StopHookActive {
		return "", nil
	}
	return a.reply, nil
}

func (a *Adapter) ScanOfferAnswered(agent.Event) bool {
	return transcript.SaysOfferAnswered(a.reply)
}

func (*Adapter) DeliverReview(prompt, banner string, fileCount int, findings []wire.Finding, summary string) ([]byte, error) {
	notice := review.ReviewContextMessageWith(summary, fileCount, findings, review.ForceFixedCount(findings))
	return review.RewakeJSON(prompt+"\n\n"+notice+"\n\nInclude the LeoPrevent notice above in your final, user-visible reply after any repair.", banner)
}
func (*Adapter) DeliverNotice(message string) ([]byte, error) {
	return review.NoticeJSON(message)
}
func (*Adapter) DeliverPromptNotice(message, context string) ([]byte, error) {
	text := strings.TrimSpace(context)
	if text == "" {
		text = strings.TrimSpace(message)
	}
	if text == "" {
		return nil, nil
	}
	return json.Marshal(map[string]string{"context": text})
}
func (*Adapter) WakeForDependencies(out []byte, prompt string) ([]byte, error) {
	merged, _, err := review.WithDependencyWake(out, prompt)
	return merged, err
}
func (*Adapter) RelayForDeveloper(out []byte, notice, markdown, before string) ([]byte, string, error) {
	merged, _, printed, err := review.WithDeveloperRelay(out, notice, markdown, before)
	return merged, printed, err
}
