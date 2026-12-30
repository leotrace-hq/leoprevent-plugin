---
name: leoprevent-findings
description: List your open LeoPrevent findings, or ignore, resolve, accept the risk of or reopen one
---
Run shell commands with run_command. LeoPrevent's binary is not on PATH: it is `bin/leoprevent-plugin` (Windows: `bin\leoprevent-plugin.exe`) in this plugin's directory, the directory two levels above this SKILL.md. Run it by that absolute path whenever the instructions below call leoprevent-plugin. `$ARGUMENTS` means what the user asked for that led you to this skill, not a shell environment variable.

Work with the user's open LeoPrevent findings by running `leoprevent-plugin findings` with
the Bash/terminal tool. Translate `$ARGUMENTS` into one of these:

```
leoprevent-plugin findings [--scope team] [--repo NAME] [--rule ID] [--limit N] [--after CURSOR] [--all] [--days N]
leoprevent-plugin findings ignore <id> --reason "<why it is safe to leave>" [--scope team]
leoprevent-plugin findings resolve <id> --reason "<how it was handled>" [--scope team]
leoprevent-plugin findings accept <id> --reason "<why the risk is acceptable>" [--until YYYY-MM-DD] [--scope team]
leoprevent-plugin findings reopen <id> [--scope team]
```

With no subcommand it lists **open** findings nobody has ignored or resolved, across all
time, critical first, then high, medium and low, newest first within each. By default every
critical and high finding comes back, plus others up to 20 in all; `--limit N` (up to 1000)
returns exactly the worst N instead. `severe` counts the critical and high ones. `--all` lists every finding, open or not, over the
last 30 days, newest first. Use `--scope team` ONLY when the user asked about their team rather than
themselves, or names a finding a teammate's turn produced: it covers everyone on the account
and is refused unless they are an admin on it.

If the shell reports **command not found** (agents other than Claude Code don't put the
plugin's bin dir on PATH), locate the installed plugin dir and run `bin/leoprevent-plugin`
from it (`bin\leoprevent-plugin.exe` on Windows) with the same arguments. On any other
error, report what the command said and stop. It names the reason and what to do.

**Listing.** The output is the dashboard's JSON. Each finding carries an `id`: that is the
id `ignore`, `resolve` and `reopen` take. `origin` is `new` (written during a turn) or
`existing` (already in the code). Summarise the list in a few lines, highest severity first,
naming each finding's id, rule, repository and location. Do not print the JSON back.
A finding with `"source": "flawzero"` is from a Flaw Zero scan of the repository, not from a
turn; it has no developer. `ignore <id>` dismisses it as a false positive on its scan (same rules
as below; it needs a Security tools role, an admin today) and `reopen <id>` undoes that. It cannot
be resolved by hand: once the code is fixed, run `/leoprevent:sweep flawzero`, whose re-check
marks it fixed.
`accept <id>` records that the user accepts the risk of a real Flaw Zero finding they will not fix
now (a deliberate trade-off, or a fix that needs a release they cannot ship yet). It is only for
Flaw Zero findings and needs Security tools Manage (an admin today). The finding leaves the open
count and is listed as an accepted risk; it is never deleted. `--until YYYY-MM-DD` (within two
years) sets the day it counts as open again; without it, it stays accepted until someone reopens
it. Only add `--until` when the user named a date. `reopen <id>` undoes it.
`matched` is the total. When `truncated` is true, more follow: say "N of `matched`", and if the
user wants the rest, run the same command again with `--after <nextCursor>` until `truncated`
is false.

**Ignoring, resolving or accepting a risk is a decision a person owns.** It is recorded against the key's
owner, with the reason, in the account's audit log, and the finding drops out of the open
list until it is detected again.

- Only ignore, resolve or accept the risk of a finding when the user explicitly asked you to,
  naming that finding. Never do it on your own initiative, and never to make a review or a list go
  quiet. Arguing a finding away is not a decision the user made.
- The reason is required. Use the user's own words; if they gave none, ask for one rather
  than writing it yourself.
- `resolve` means the flaw was dealt with outside the code LeoPrevent re-checked (fixed
  elsewhere, mitigated upstream). If the code itself was fixed, the next review records that
  on its own; do not resolve it by hand.
- After the call, say what was recorded and that `reopen <id>` undoes it.
