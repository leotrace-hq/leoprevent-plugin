import { execFile } from "node:child_process"
import { fileURLToPath } from "node:url"
import { Plugin } from "@opencode/plugin"

const MAX_HOOK_BYTES = 1024 * 1024
const HOOK_TIMEOUT_MS = 300_000
// The Stop review ends itself at 570s (limits.HookReviewDeadline), so this must stay above that.
const STOP_TIMEOUT_MS = 600_000
const MAX_CONTINUATIONS = 3
const EDIT_TOOLS = new Set(["write", "edit", "patch", "apply_patch", "bash", "shell", "terminal"])

export function invoke(binary, payload) {
  return new Promise((resolve, reject) => {
    const input = JSON.stringify(payload)
    const child = execFile(binary, ["--agent=opencode"], {
      timeout: payload.hook_event_name === "Stop" ? STOP_TIMEOUT_MS : HOOK_TIMEOUT_MS,
      maxBuffer: MAX_HOOK_BYTES,
      encoding: "utf8",
    }, (error, stdout) => {
      if (error) {
        reject(new Error(`LeoPrevent hook failed (${error.code ?? error.signal ?? "unknown"})`))
        return
      }
      try {
        resolve(stdout.trim() ? JSON.parse(stdout) : {})
      } catch {
        reject(new Error("Invalid LeoPrevent hook response"))
      }
    })
    // A launcher that exits without reading the whole payload can emit EPIPE
    // on stdin independently of the child process's own error event.
    child.stdin.on("error", reject)
    child.stdin.end(input)
  })
}

async function finalReply(session, sessionID) {
  try {
    const messages = await session.context({ sessionID })
    const last = messages.findLast((message) => message.type === "assistant" || message.type === "user")
    if (last?.type === "assistant") {
      return last.content.filter((part) => part.type === "text").map((part) => part.text).join("\n")
    }
  } catch {
    // Both the review and the outcome still need the file changes.
    console.warn("LeoPrevent could not read the assistant reply")
  }
  return ""
}

// The optional runner is injected only by tests. A failed hook always lets
// OpenCode continue; it must never strand a prompt, tool call, or idle turn.
export function createPlugin(runHook = invoke) {
  return Plugin.define({
    id: "leoprevent",
    async setup(ctx) {
      const binaryName = process.platform === "win32" ? "leoprevent-plugin.exe" : "leoprevent-plugin"
      const binary = ctx.options.binary ?? process.env.LEOPREVENT_PLUGIN_BIN ?? fileURLToPath(new URL(`./bin/${binaryName}`, import.meta.url))
      const sessions = new Map()
      const safeRun = async (payload) => {
        try {
          return await runHook(binary, payload)
        } catch (error) {
          console.warn(`LeoPrevent skipped: ${error.message}`)
          return {}
        }
      }
      const details = async (sessionID) => {
        const session = await ctx.session.get({ sessionID })
        return { session_id: sessionID, cwd: session.location.directory }
      }

      await ctx.session.hook("prompt", async (event) => {
        const state = { prompt: event.prompt.text, model: "", continuations: 0, reviewing: false }
        sessions.set(event.sessionID, state)
        try {
          const base = await details(event.sessionID)
          if (sessions.get(event.sessionID) !== state) return
          const output = await safeRun({ ...base, hook_event_name: "UserPromptSubmit",
            prompt_id: event.messageID, prompt: state.prompt })
          if (typeof output.context === "string" && output.context.trim()) {
            event.prompt.text += `\n\n${output.context}`
          }
        } catch (error) {
          if (sessions.get(event.sessionID) === state) sessions.delete(event.sessionID)
          console.warn(`LeoPrevent baseline skipped: ${error.message}`)
        }
      })

      await ctx.session.hook("context", (event) => {
        const state = sessions.get(event.sessionID)
        if (state) state.model = event.model.id
      })

      await ctx.tool.hook("execute.before", async (event) => {
        if (!EDIT_TOOLS.has(event.tool)) return
        try {
          const base = await details(event.sessionID)
          await safeRun({ ...base, hook_event_name: "PreToolUse",
            tool_name: event.tool, tool_input: event.input })
        } catch (error) {
          console.warn(`LeoPrevent repo discovery skipped: ${error.message}`)
        }
      })

      await ctx.session.hook("experimental.idle", async (event) => {
        if (event.background.some((job) => job.sessionID === event.sessionID)) return
        const state = sessions.get(event.sessionID)
        if (!state || state.reviewing) return
        state.reviewing = true
        try {
          const base = await details(event.sessionID)
          const active = state.continuations > 0
          const reply = await finalReply(ctx.session, event.sessionID)
          if (sessions.get(event.sessionID) !== state) return
          const output = await safeRun({ ...base, hook_event_name: "Stop",
            model: state.model, prompt: state.prompt,
            stop_hook_active: active, last_assistant_message: reply })
          if (sessions.get(event.sessionID) !== state) return
          if (state.continuations < MAX_CONTINUATIONS && output.decision === "block" &&
              typeof output.reason === "string" && output.reason.trim()) {
            state.continuations++
            await ctx.session.synthetic({ sessionID: event.sessionID, text: output.reason, resume: true })
            state.reviewing = false
          } else if (typeof output.systemMessage === "string" && output.systemMessage.trim()) {
            console.info(output.systemMessage)
          }
        } catch (error) {
          console.warn(`LeoPrevent review skipped: ${error.message}`)
        } finally {
          // Only a successful continuation needs this prompt at the next idle.
          if (state.reviewing && sessions.get(event.sessionID) === state) sessions.delete(event.sessionID)
        }
      })
    },
  })
}

export default createPlugin()
