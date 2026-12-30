---
name: leoprevent-sweep
description: Sweep this repository's open Aikido, Snyk, Sonar, GitHub code scanning, GitHub issue, Veracode, GitLab or Flaw Zero findings and clear the false positives you agree with
---
Run shell commands with run_command. LeoPrevent's binary is not on PATH: it is `bin/leoprevent-plugin` (Windows: `bin\leoprevent-plugin.exe`) in this plugin's directory, the directory two levels above this SKILL.md. Run it by that absolute path whenever the instructions below call leoprevent-plugin. `$ARGUMENTS` means what the user asked for that led you to this skill, not a shell environment variable.

This sweeps one scanner's open findings (Aikido, Snyk, Sonar, GitHub code scanning, scanner findings
filed as GitHub issues, Veracode, GitLab security findings, or a Flaw Zero scan) in the current repository. LeoPrevent
judges each one, you check the ones it thinks are false positives, and your answers are
recorded. Work through it in these steps.

**Pick the scanner first.** The first word of `$ARGUMENTS` names it: `aikido`, `snyk`, `sonar`, `github`,
`github-issues`, `veracode`, `gitlab` or `flawzero`, in any case. Everything after that word is the *request* the steps below read. When the first word is
none of them, or `$ARGUMENTS` is empty, ask the user one question with a question tool if you have one
(such as AskUserQuestion), otherwise in one line and end your turn there: "Which scanner's findings
do you want to sweep?", with the options **Aikido**, **Snyk**, **Sonar**, **GitHub code
scanning**, **GitHub issues**, **Veracode**, **GitLab** and **Flaw Zero**. Then all of `$ARGUMENTS` is the
request. Ask nothing else until it is answered. Below, `<scanner>` is `aikido`, `snyk`, `sonar`, `github`,
`github-issues`, `veracode`, `gitlab` or `flawzero`, the one chosen.

**GitHub issues** sweeps the repository's open issues whose body names a file and a line in the
repository (a scanner such as Semgrep filing its findings as issues). LeoPrevent reads them through
the account's GitHub connection. By default it reads only issues opened by a bot. If the request
names a label or an author (for example `github-issues label semgrep`), pass it on every sweep
run as `--label <name>` or `--author <login>`.

**Flaw Zero** sweeps the open findings of the newest finished Flaw Zero scan of this repository,
a whole-repository review LeoTrace runs for the account. Its findings came from a first pass and
need this second opinion. Flaw Zero has no tool of its own: the false positives you agree with are
marked dismissed in Flaw Zero, and the fixes `resolve` records are marked fixed there, so neither
comes back in a later sweep.

**0. Count first and ask how to sweep**, unless the request is `all`, `next`, `resolve`, or asks
only for a count or a plan (`all` means the user already chose **All at once**). Run the sweep with `--plan` (step 1): it sends no code. Print its block,
then ask the user one question with a question tool if you have one (such as AskUserQuestion),
otherwise in one line and end your turn there. Name the total in the question, from `issues` and
`files`, and the scanner, for example "Sweep the 96 open Snyk findings in 41 files in batches
of 25, or all at once?". The options are **Batches of 25** (first) and **All at once**. When `issues` is 0, ask
nothing and stop. When `issues` is 25 or fewer, ask nothing either: one batch covers them, so
carry on from the intro block below with `--all`, as for **All at once**. On the answer, carry on from the intro block below, adding `--all` to the sweep
for **All at once**.

**Before sweeping, print this block**, exactly as written, before the sweep's tool call. For
Aikido:

> 🛡️ **LeoPrevent** · Aikido sweep
> 
> Running the sweep sends the full contents of every file with an open Aikido code finding to LeoPrevent for judging. For an Aikido or Flaw Zero dependency finding, only the names and versions of the packages in its dependency file are sent, never the file. A file with a leaked secret finding is never sent whole: only the flagged lines are, with every value masked on this machine first. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For Snyk:

> 🛡️ **LeoPrevent** · Snyk sweep
> 
> Running the sweep sends the full contents of every file with an open Snyk finding to LeoPrevent for judging. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For Sonar:

> 🛡️ **LeoPrevent** · Sonar sweep
> 
> Running the sweep sends the full contents of every file with an open Sonar finding to LeoPrevent for judging. A file with a leaked secret finding is never sent whole: only the flagged lines are, with every value masked on this machine first. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For GitHub code scanning:

> 🛡️ **LeoPrevent** · GitHub code scanning sweep
> 
> Running the sweep sends the full contents of every file with an open GitHub code scanning finding to LeoPrevent for judging. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For GitHub issues:

> 🛡️ **LeoPrevent** · GitHub issues sweep
> 
> LeoPrevent reads this repository's open GitHub issues through your GitHub connection. Running the sweep sends the full contents of every file an open issue points at to LeoPrevent for judging. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For Veracode:

> 🛡️ **LeoPrevent** · Veracode sweep
> 
> Running the sweep sends the full contents of every file with an open Veracode finding to LeoPrevent for judging. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For GitLab:

> 🛡️ **LeoPrevent** · GitLab sweep
> 
> LeoPrevent reads this repository's open GitLab SAST and secret detection findings through your GitLab connection. Running the sweep sends the full contents of every file with an open GitLab finding to LeoPrevent for judging. A file with a secret detection finding is never sent whole: only the flagged lines are, with every value masked on this machine first. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

For Flaw Zero:

> 🛡️ **LeoPrevent** · Flaw Zero sweep
> 
> LeoPrevent reads the open findings of this repository's newest Flaw Zero scan. Running the sweep sends the full contents of every file with an open Flaw Zero finding to LeoPrevent for judging. When a verdict rests on a check in another file, that file is sent too. Secret files and symlinks are never sent. If you dispute a finding LeoPrevent confirmed as real, your reason and the files you name for it are sent too.

**Notices.** The commands below print a LeoPrevent block above their JSON, a quoted block
opening with the shield. Print each one to the user as soon as the command returns, exactly
as it is (every `> ` line, as markdown), never in your own words. Follow every block with at
least one line of your own before any other block, so two blocks never sit back to back.

**1. Run the sweep** with the Bash/terminal tool, from inside the repository:

```
leoprevent-plugin sweep <scanner> --agent antigravity
```

If the request asks only for a count or a plan, add `--plan --summary`: it lists the files holding
the scanner's open findings, one line each, and sends no code. Reply with its block, exactly as it is (or the
counts, when it has none), and stop.

If the user chose **All at once**, add `--all`: one run sweeps every open finding, batch after
batch.

If the request is `next`, add `--next`: it sweeps the batch after the last run's.

If the request is `resolve`, skip the sweep: run step 8 alone and report what it says.

If the shell reports **command not found** (agents other than Claude Code don't put the
plugin's bin dir on PATH), locate the installed plugin dir and run `bin/leoprevent-plugin`
from it (`bin\leoprevent-plugin.exe` on Windows) with the same arguments. On any other
error, report what the command said and stop. It names the reason and what to do.

**2. Print the sweep's block at once**, then one line saying you are now checking the disputed
findings. Do this before you read any code.

**Read the JSON.** `checked` is how many findings were judged. `disputed` are the ones
LeoPrevent thinks are false positives, listed per batch under `batches`. `real` are the ones
it agrees are real flaws: LeoPrevent records them as its own findings, they stay open in
the scanner, and they are listed under `real_findings` with what is wrong (`issue`) and the fix.
A real finding with a `review_id` can be disputed (step 5).
`already_answered` counts findings you agreed were false positives in an earlier sweep in the
last day: they were left out, and the scanner may not show them as ignored yet. `absent` were not
found in the code as it is now. `unjudged` and `failed_batches` were not
judged and stay open. `skipped` lists files that were not sent, with the reason. `withheld`
counts findings in files holding a leaked secret: those files are never sent whole, so their
other findings are not swept. `unplaced` (GitHub issues only) counts open issues whose body names
no file and line in the repository: they were not swept, so say how many. A leaked secret finding was judged from its masked lines only; to
check one, open the file at its `location` here, on this machine. When
`complete` is false, the scanner returned more findings than one read covers, so say the sweep
covered part of the backlog. One run judges about 25 findings (whole files, so a file with more
is judged alone), or every finding with `--all`; `remaining_findings` and `remaining_files` are the ones left for a later run.

**3. Check every disputed finding yourself.** For each one, open the file at its `location`
and decide whether LeoPrevent's reason (in `issue`) holds: is the flagged code really not
exploitable here? Read the surrounding code. A dependency finding (its `location` is a
dependency file with no line, its `name` a package and version) is disputed only because the
package looks development-only: check the dependency file and its lockfile to confirm nothing
installed for production depends on it. Do not edit any code during the sweep.

**4. Answer each batch** by piping your answer into the answer step, one batch at a time:

```
leoprevent-plugin sweep <scanner> answer --review <review_id> --agent antigravity <<'EOF'
<location>: agree, false positive. <one sentence why>
<location>: disagree, this is real. <one sentence why, and the fix>
EOF
```

Give one line per finding in that batch, naming its `location`. For a dependency finding, name
its package and version too (`package.json (minimatch 3.0.4): agree, ...`), since several can
share one location. Say plainly whether you
agree it is a false positive. If you are not sure, say so rather than agreeing: only a clear
agreement is acted on.

**5. Sort the real findings.** For each entry in `real_findings`, open the code and decide
whether it is a **small fix**: confined to one file, a few lines, and no change to an API, a
data shape or behaviour anyone relies on (adding a check, escaping a value, using the safe
call). A dependency finding (Aikido or Flaw Zero, located at a dependency file with no line) is a small
fix when its fix is a patch or minor version upgrade of that package; one whose fix says it is a
major upgrade, or names no fixed version, or a malicious package, needs a person. Anything larger,
or that you are unsure about, **needs a person**. Do not fix any of
them yet.

**Dispute a real finding you can show is a false positive.** If, reading the code, you find
that a real finding cannot happen (the input is checked first, the code never runs in
production, the value is a constant), dispute it. Only one with a `review_id` can be. Name every
file your reason rests on with `--context` (at most 16); they are sent with the finding's file:

```
leoprevent-plugin sweep <scanner> dispute --review <review_id> --location <location> --context <file> --agent antigravity <<'EOF'
<two or three sentences: why it cannot be exploited, naming the files and checks that show it>
EOF
```

Add `--rule <rule>` when two real findings share the location. LeoPrevent judges the finding again
with your reason as a claim to test against the code, and checks any protection it rests on. Its
`verdict` is `false_positive` (it is dismissed in the scanner, recorded as your dispute: Flaw Zero
marks it dismissed, the other scanners ignore it as any agreed false positive), `real` (it stays
open; `reason` says why your argument does not hold, and you do not dispute it again), `absent` or
`unjudged` (it stays open). `context_not_sent` lists files you named that could not be sent. When
`recorded` is false, the dismissal was judged but not recorded: say so. Never dispute a leaked
secret, or a finding only to avoid fixing it: when unsure, it needs a person.

**6. Report back.** You printed the sweep's block in step 2; do not repeat it. In a few lines,
say how many you agreed were false positives, how many are real
(the small fixes and the ones that need a person, by location), which real ones you disputed
and the verdict on each, and what was skipped.
`real_not_tracked` counts real findings in files that had uncommitted changes during the sweep,
and dependency findings `resolve` cannot recheck; `not_tracked` lists each with its `reason`.
A fix to those cannot be recorded by `resolve`, only by the next sweep, so say so by location.
A file whose only difference from the last commit is its line endings counts as unchanged. A real leaked secret is never a small
fix: the secret has to be rotated, so it always needs a person, and `resolve` does not track it.

**7. Ask what to do next.** Only after the report is written, ask the user one question with a question tool if you have one
(such as AskUserQuestion), otherwise in one line, and end your turn. Its options are:

- **Fix the small real flaws**, when there are any (at most 10; the highest severity first).
- **Sweep the next batch**, when `remaining_findings` is above 0.

If only one applies, offer it with a "Stop here" option. If neither applies, ask nothing. Never
start or offer a new session for either, and never act without the user's answer.

On **fix**: fix exactly the small fixes you listed, here, and change nothing else. Say which ones
you could not fix safely. Then run step 8 to record the fixes, and when `remaining_findings` is
above 0, ask again whether to sweep the next batch.

On **next batch**: run the sweep again with `--next` added and work through steps 2 to 7 for
that batch.

**8. Recording fixes** (`resolve`). Run, from inside the repository:

```
leoprevent-plugin sweep <scanner> resolve --agent antigravity
```

Run it as a command of its own, never chained with another `leoprevent-plugin` command: each
block says which command printed it, and only that command's result is in it. The fixed files
are sent with the local files they import; when a fix, or the reason a finding was safe, rests on
another unchanged file the import does not reach, or on a changed one that a review skips (in
`build/`, `vendor/` or `tests/`), add `--context <file>` for it (at most 16).

It re-checks the real findings from this repository's last sweep when their files, or any other
file that a review reads (so not docs, tests or lockfiles), changed since, including a file you deleted to
fix one, and the real dependency findings against the lockfiles as they are now, and records the
ones that are gone as fixed. `fixed` lists them, `still_open` the ones still present, `unchanged`
the ones not re-checked because no such file changed, and `not_checked` any the
server could not check this time (run it again later). `unreadable` lists the findings whose file
can no longer be sent from here (now a symlink, too large, on an excluded path, missing, the swept
commit is gone, a private package that is never sent, or no dependency file there can be read),
each with its `reason`: they were not checked and stay open. Print its block first (or those
counts in a line, when it has none), then name the fixed and still open findings by
location, and any unreadable one with its reason. Do not mention ignoring findings in the scanner: the command only records your answer.
For Flaw Zero, the fixed findings are marked fixed in Flaw Zero.
`judged_from` says the fixes were read, never built, run or tested: when a fix is in code you could
not build or run here, say so beside it.
