---
name: leoprevent-login
description: Sign in to LeoPrevent in your browser without copying a license key
---
Run shell commands with run_command. LeoPrevent's binary is not on PATH: it is `bin/leoprevent-plugin` (Windows: `bin\leoprevent-plugin.exe`) in this plugin's directory, the directory two levels above this SKILL.md. Run it by that absolute path whenever the instructions below call leoprevent-plugin. `$ARGUMENTS` means what the user asked for that led you to this skill, not a shell environment variable.

Run `leoprevent-plugin login --agent=antigravity` in the terminal. If it is not on PATH, locate the installed
plugin and run its `bin/leoprevent-plugin login --agent=antigravity` (Windows: `bin\leoprevent-plugin.exe login`).
Use `login --no-browser` only when the user requests it or the session is remote/headless.
A local terminal session supports opening the browser normally.

Show the verification URL and code while waiting for approval. Keep the command running
and collect its final result. Never request or print a persistent license key.
After exit code 0, reply with the command's LeoPrevent block as markdown: the line
`> 🛡️ **LeoPrevent** · Connected`, verbatim. Only if the
command's output tells you to repeat the whole block, repeat every `> ` line of it verbatim,
welcome included. In Claude Code, if the welcome was not printed, add one line after Connected.
"Run `/leoprevent:test` to check that LeoPrevent catches a sample flaw and your agent fixes it."
Do not ask for an arbitrary message or run the test yourself.
If the command reports an environment override or an app-return failure, include that
specific notice. Do not append a generic setup checklist or claim hooks were verified.
On failure, report the error instead of a success message.
