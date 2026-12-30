# LeoPrevent

Security review built into **Claude Code**, **Codex**, and **GitHub Copilot**. When the agent finishes a turn,
LeoPrevent reviews what it just wrote, and if there's a security issue it sends the agent back
to fix it before you see "done."

> **The client is open source** (Apache-2.0), and this repo carries its complete Go source next to the
> binaries it ships. You can read exactly what leaves your machine, and compile it yourself: clone,
> run `./build.sh` (needs only the Go toolchain named in `go.mod`), and the hashes match the shipped
> binaries byte-for-byte. Details: [Verify the binary matches this
> source](#verify-the-binary-matches-this-source).

## Claude Code

LeoPrevent works across Claude Code's supported environments, but each installs differently, so pick your
section: the **[terminal CLI](#terminal-cli)** (slash commands), the **[desktop app](#desktop-app-code-tab)**
/ Code tab (a UI), **[VS Code](#vs-code-claude-code-extension)**, or **[on the web](#on-the-web-claudeaicode)** at claude.ai/code (environment config).

### Install with one command

With [Node.js](https://nodejs.org) 18 or later, run this in your terminal:

```bash
npx leotrace
```

It finds the coding tools on your computer, asks which ones to set up, then opens your browser to connect
your account. It covers Claude Code (the terminal, desktop app and VS Code share one install), Codex,
GitHub Copilot, Cursor and Devin CLI, plus Gemini CLI, Antigravity and Hermes on macOS and Linux. It
finishes by telling you what to restart or approve in each tool. For Claude Code on the web, use
[its own section](#on-the-web-claudeaicode).

### Install from your shell or ask your agent

For the terminal and local desktop Code tab, the source is
[leotrace-hq/leoprevent-plugin](https://github.com/leotrace-hq/leoprevent-plugin).
[Claude Code's plugin documentation](https://code.claude.com/docs/en/discover-plugins)
describes marketplace installation. Run `claude plugin --help` to check your installed CLI.

If Claude hesitates, run these commands yourself, in order, in your terminal:

```bash
claude plugin marketplace add leotrace-hq/leoprevent-plugin
claude plugin install leoprevent@leotrace
```

Then reload plugins in your terminal Claude Code session with `/reload-plugins`, or restart
the desktop app. In your Claude Code session, run:

```text
/leoprevent:login
```

Approve the browser sign-in and wait for **LeoPrevent · Connected**. Browser login saves
the credential locally: no licence key needs to be copied, requested, pasted, or printed in
the conversation. The developer handles command permissions, plugin trust, browser approval,
and any restart the agent cannot perform.

Verify with a real turn and confirm that turn appears in the LeoPrevent dashboard. The hook
fails open, so manually running it successfully does not prove Claude invokes it. If the
agent cannot check the dashboard, it must report verification as pending.

### Terminal (CLI)

Install with the `/plugin` slash commands, **one at a time**, since each opens its own prompt:
```
/plugin marketplace add leotrace-hq/leoprevent-plugin
```
```
/plugin install leoprevent@leotrace
```
Recent versions report **Plugin is now active** and need nothing further. Only if
`/leoprevent:login` reads as an unknown command, reload (or just start a new session):
```
/reload-plugins
```
It shows up under `/plugin` (Installed plugins) and adds the `/leoprevent:login` command; its
review runs as a `Stop` hook, which you can see in `/hooks`.

Your coding assistant needs its own working sign-in before any of this: connecting to
LeoPrevent does not sign you in to Claude, and an assistant that cannot run cannot set this up
for you.

Connect with browser login:
```
/leoprevent:login
```
Sign in, confirm the email and account, and choose **Link installation**. Keep the command
running until it says **LeoPrevent · Connected.**

To update: open `/plugin`, refresh the `leotrace` marketplace, then update **leoprevent** to the
latest version. Updates are **not** applied automatically: a fresh install or a plain restart uses
whatever version your local marketplace index last cached, so refresh the marketplace first to be sure
you're on the latest. Your license key survives the update.

_Optional, to get updates automatically:_ in `/plugin`, open the **Marketplaces** tab, select
`leotrace`, and enable auto-update. Claude Code then refreshes the marketplace in the background at
session start and prompts `/reload-plugins` when a newer **leoprevent** is available, so you don't have
to refresh by hand. (Off by default for third-party marketplaces like this one.)

### Desktop app (Code tab)

There's **no `/plugin` command** in the desktop app, so add the marketplace through the UI instead:

1. In the message box, open the **`+`** menu → **Add plugins…**. This opens the plugin **Directory**.
2. Click the **`+`** in the Directory's top-right toolbar, paste
   `https://github.com/leotrace-hq/leoprevent-plugin`, and add it. (A trust warning appears, which is expected
   for a third-party marketplace.)
3. Open the **Code** tab in the Directory, find **leoprevent**, and **install** it. Then **restart the
   app**: plugins load at startup, so the hook and the `/leoprevent:login` command aren't active
   until you restart.

Connect with browser login **after** the restart above:
```
/leoprevent:login
```
Sign in, confirm the email and account, and choose **Link installation**. Wait for
**LeoPrevent · Connected.** Before restarting, the command may be unknown because the plugin
is not loaded yet. Manual setup remains available under [Set your license key](#set-your-license-key).

To update manually: open **Customize** → **Plugins** → **Browse** → **Code**, open the `leotrace`
three-dots menu, and choose **Check for updates**. Your license key survives the update.

Third-party marketplaces do not update automatically by default. To receive future updates in the
background, enable auto-update from that same `leotrace` menu. Claude checks after a session starts;
an updated plugin is used by the next session. The background check can take up to ten minutes.

### VS Code (Claude Code extension)

Install the **Claude Code** extension by **Anthropic**, then open your repository.
In the Command Palette, choose `Claude Code: Open in New Tab` and sign in to Claude
if prompted. If Restricted Mode disables the extension, trust the repository only
if you trust its contents. This is separate from GitHub Copilot's chat panel.

In the Claude Code panel, run `/plugins`. If **leoprevent** is already installed
and enabled, keep that installation. Otherwise add `leotrace-hq/leoprevent-plugin`
in **Marketplaces**, then find **leoprevent** in **Plugins** and install it for you
or this project. Start a new conversation afterwards.

Run `/leoprevent:login` if this installation is not already connected. Complete
browser approval and wait for **LeoPrevent · Connected**. Verify with a real
file-editing turn and confirm its activity in the LeoPrevent dashboard.

To reinstall, use `/plugins`, then start a new conversation. Your existing
connection survives. To update, refresh the **leotrace** marketplace in `/plugins`,
update **leoprevent**, then start a new conversation.

### On the web (claude.ai/code)

Cloud sessions have no `/plugin` command and don't inherit CLI/desktop installs, so you set it up
through the environment settings. All three steps live in the **three-dots menu (⋮)** → **Edit
environment**:

1. **Install it from the setup script:** scroll down to **Setup script** and append these lines (keep
   whatever's already there):
   ```bash
   # LeoPrevent security review hook
   CLAUDE_BIN="$(command -v claude || ls -d "$HOME"/.local/bin/claude "$HOME"/.claude/local/claude \
     /usr/local/bin/claude /opt/node*/bin/claude 2>/dev/null | head -1)"
   CLAUDE_BIN="${CLAUDE_BIN:-claude}"
   "$CLAUDE_BIN" plugin marketplace add leotrace-hq/leoprevent-plugin \
     --sparse .claude-plugin .agents/plugins || true
   "$CLAUDE_BIN" plugin install leoprevent@leotrace \
     || echo "leoprevent: install failed, reviews will not run" >&2
   "$CLAUDE_BIN" plugin list || true   # confirms in the setup log that it landed
   ```
   Every line tolerates failure independently, so this is safe to append to a script that uses
   `set -e`.
2. **Set your license key:** add `LEOPREVENT_LICENSE_KEY` as an environment variable.
3. **Allow the server:** under **Network access**, choose **Custom**, tick **"Also include default
   list of common package managers"** (keeps everything Trusted allows), and add `api.leotrace.io`
   to **Allowed domains**. Without this the hook can't reach the server and the review is skipped
   (fail-open).

All three apply to **new** sessions only.

**Verify in a new session:** check the setup log for the `claude plugin list` output, or ask Claude to
run it. It should show `leoprevent@leotrace … enabled`. (Nothing in the script exits non-zero on
failure, deliberately: a bad install must never break the rest of your setup or block your session. The
cost is that a failure is quiet unless you look, so if a review never fires, read the setup log for
`leoprevent: install failed, reviews will not run`, or for `claude: command not found` if the CLI
couldn't be resolved, before assuming the plugin is broken.)

**Which version you get, and how to update.** The setup script runs when the environment's filesystem
cache is built, not on every session, so you're on whatever release was current at that point (the
cache rebuilds roughly weekly). To pull a newer LeoPrevent, change the setup script or the allowed
hosts: either forces a rebuild. Editing an environment variable does not. That's also the fix if an
install ever fails: the failure gets snapshotted too, so it won't clear itself on the next session.

## Codex

Install with one command, using [Node.js](https://nodejs.org) 18 or later, then
[trust the hooks](#trust-the-codex-hooks):

```bash
npx leotrace
```

Or install it yourself:
```bash
codex plugin marketplace add leotrace-hq/leoprevent-plugin
codex plugin add leoprevent@leotrace
```

Open a new Codex session after installing, then verify the active installation:

```bash
codex plugin list --marketplace leotrace
```

It should show `leoprevent@leotrace` as installed and enabled.

In the app, add a local project folder before opening hook settings.

`npx leotrace` installs the `leoprevent-auto` package and adds the three hooks to your
own `~/.codex/hooks.json`. You approve them once. **After that, Codex runs each new LeoPrevent version
without asking you again.** If you would rather review every update, install it yourself with the commands
above. Use one way or the other: with both, each hook runs twice.

To remove a `npx leotrace` install, run `codex plugin remove leoprevent-auto@leotrace`, then delete the three
LeoPrevent entries from `~/.codex/hooks.json` and the `~/.codex/leoprevent` folder.

### Trust the Codex hooks

**Review and trust the hooks before using the plugin.** In the new CLI session, run `/hooks`
and review and trust each LeoPrevent hook: **UserPromptSubmit**, **PreToolUse**, and **Stop**.
In the app, select **Review hooks** in the composer or open **Settings → Hooks**.
An installed, enabled plugin (including a green tick) can still have untrusted hooks and perform
no reviews. Do not add `trusted_hash` values by hand; let Codex record trust after your review.

If you installed the plugin yourself, Codex skips its hooks after every update until you trust them again. See
[OpenAI's hook-trust documentation](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks).


Connect with [browser login](#browser-login). Ask Codex to run the installed plugin's
`bin/leoprevent-plugin login` and keep it running while you approve in your browser.
Wait for **LeoPrevent · Connected.** Manual keys remain available.

To update, run `npx leotrace` again. If you installed it yourself and want to keep it that way:

```bash
codex plugin marketplace upgrade leotrace
codex plugin add leoprevent@leotrace
```

The first command refreshes the marketplace snapshot; it does not replace the installed plugin by
itself. The second command installs the latest version from that snapshot. Open a new Codex session
afterward so its hooks load the updated version. Use `/hooks` to review and trust any new or changed
LeoPrevent hooks. Your license key survives the update.

## GitHub Copilot (VS Code)

> Agent hooks are a Preview feature in VS Code. If a review ever doesn't fire, it fails open
> (never blocks you).

Install:
1. Open the Command Palette (`Cmd/Ctrl+Shift+P`) → run **"Chat: Install Plugin from Source"** → paste:
   ```
   https://github.com/leotrace-hq/leoprevent-plugin
   ```
2. **Restart the extension host when prompted** ("Restart Extensions", or reload the window). The plugin
   only activates after this.
3. Connect with browser login. Send this to Copilot chat:
   ```text
   Run LeoPrevent login using the installed plugin binary and wait for completion.
   ```
   Copilot should locate the installed plugin and run `bin/leoprevent-plugin login`
   (Windows: `bin\leoprevent-plugin.exe login`); the binary may not be on PATH.
   Sign in, confirm the email and account, and choose **Link installation**. Keep the command
   running until it says **LeoPrevent · Connected.** Manual keys remain available under
   [Set your license key](#set-your-license-key).

The review then runs as a `Stop` hook.

To update: Command Palette → **"Chat: Update Plugins"** (or the documented equivalent
**"Extensions: Check for Extension Updates"**), then reload the window. (Re-running
"Chat: Install Plugin from Source" does **not** update an existing install.)

## See what it has caught

Ask your agent for a summary of your own review activity:

```
/leoprevent:stats
```

It reports the period's figures (turns, reviews, how many flaws were caught and how many were
fixed) and the most recent flaws behind them. Add a window, a repository, or a longer list in
plain English, for example "in the last 7 days" or "in leoprevent"; your agent turns that into
the right flags. Everything it reports is your own activity by default.

## Work through your open findings

```
/leoprevent:findings
```

It lists the findings that are still open and that nobody on your team has ignored or resolved,
each with an id. Ask your agent to ignore or resolve one by that id and give the reason, for
example "ignore <id>, it is a test fixture". The decision is recorded against you, with your
reason, in your account's audit log and on the finding in the dashboard, and "reopen <id>" undoes
it. Add "the team" to work across everyone's findings if you are an admin on the account.

## See your project's dependency issues

```
/leoprevent:sca
```

LeoPrevent checks your project's dependency files (`package-lock.json`, `npm-shrinkwrap.json`,
`pnpm-lock.yaml`, `go.mod`) for high and critical vulnerabilities and malware, shows what it found,
and offers to fix what has a fix on the same major version. Nothing changes unless you say yes. It
sends package names and versions, never code. You also hear about a dependency file when your agent
changes code it covers.

## Try it on a planted flaw

```
/leoprevent:test
```

Your agent writes a small scratch file with one deliberate flaw, LeoPrevent flags it, the agent fixes
it, and the finding appears in your dashboard. The finding is a real record and counts in your totals.
The scratch file is removed on your next message.

The command sends **no code and no prompt**. It sends your license key, a view name and a few
filters, and reads back the same figures your dashboard shows.

Claude Code and Copilot pick this up from the plugin (Copilot spells it `/leoprevent stats`,
with a space). On Codex, which cannot contribute slash commands, run the installed plugin's
`bin/leoprevent-plugin stats` and ask Codex to summarise it.

## Set your license key

Applies to **Codex** (and works as a fallback for Copilot; Claude Code uses `/leoprevent:set-license`
and Copilot `/leoprevent set-license` instead). Your key is a small JSON file in your user config
dir. Create it once; it survives plugin updates. Replace `lp_live_your_key_here` with your key.

**macOS:**
```bash
mkdir -p "$HOME/Library/Application Support/leoprevent"
echo '{"license_key":"lp_live_your_key_here"}' > "$HOME/Library/Application Support/leoprevent/license.json"
```

**Ubuntu / Linux:**
```bash
mkdir -p "$HOME/.config/leoprevent"
echo '{"license_key":"lp_live_your_key_here"}' > "$HOME/.config/leoprevent/license.json"
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force "$env:AppData\leoprevent" | Out-Null
'{"license_key":"lp_live_your_key_here"}' | Out-File -Encoding ascii "$env:AppData\leoprevent\license.json"
```

## Reinstalling, or setting up a second machine

Most of the first-time steps are not repeated:

- **The marketplace stays registered.** Adding it again is harmless and reports that it is already
  there.
- **Your connection survives a same-version reinstall.** The credential lives in your user config
  dir, outside the plugin, so reinstalling does not disconnect you. A reinstalled plugin has been
  verified running a real review on the saved connection with no second login.
- **Codex hook trust survives a same-version reinstall.** After an update, Codex asks again and performs
  no reviews until you answer, unless `npx leotrace` set it up.
- **A new machine is a new connection.** Run `login` there; it does not take a key away from any
  machine you already use.
- **A cloud session is the exception.** Its credential lives on the remote filesystem, so run
  `login` again whenever that environment is recreated.

However you got here, the check is the same: work in a git repo, finish a turn, and confirm the
review ran. An uninvoked hook looks exactly like a quiet turn, so a hook you ran by hand is not
evidence that your client is firing it.

## Good to know

- After installing, **open a new session** and work in a **git repo**, which is what the review runs against.
- Your license key is saved to your user config dir (`~/Library/Application Support/leoprevent/` on
  macOS, `~/.config/leoprevent/` on Linux, `%AppData%\leoprevent\` on Windows), outside the plugin, so
  it **survives updates**.
- If the server is unreachable or your key isn't set, the review is simply skipped. It never blocks you.
- **Windows:** works with Claude Code and Codex (the plugin ships a Windows binary). Claude Code
  covers PowerShell, cmd, and Git Bash; Codex runs the hook from PowerShell.

## Verify the binary matches this source

This repo contains the **complete source** of the client binary it ships, and the build is
**reproducible**, so you don't have to take our word that the two belong together. Rebuild it and
compare:

```bash
./build.sh
shasum -a 256 bin/leoprevent-plugin .agents/plugins/leoprevent/bin/leoprevent-plugin-darwin-arm64
```

The two hashes must be identical (use the `-darwin-amd64` or `-linux-amd64` binary to match your
platform). `build.sh` needs nothing but a Go toolchain; the module is self-contained.

**Build with the Go version named in `go.mod`.** Go bakes toolchain details into the binary, so a
different Go release produces a different (still perfectly valid) hash. If your hashes don't match,
check `go version` first.

What you can confirm from the source: exactly what leaves your machine, when a review is skipped, and
that the client contains no rule content of its own (it asks the server).

## About this repository

This repo is a **published mirror** of the plugin source, regenerated from our internal repo on every
release, and the whole tree is replaced each time. Two consequences worth knowing before you spend time:

- **Pull requests can't be merged here.** A merge would be overwritten by the next release, silently.
  If you have a fix or an idea, email it to **info@leotrace.io** and we'll apply it upstream with
  credit.
- **Issues aren't tracked here.** Bugs go to the same address; security reports follow
  [SECURITY.md](SECURITY.md).

The source is published so you can verify what the client does and that the binary matches, not
because development happens here. Licensed under Apache-2.0 (see [LICENSE](LICENSE)).


## Browser login

Run `leoprevent-plugin login` after installation, or run the installed plugin's
`bin/leoprevent-plugin login` directly if it is not on PATH. Windows uses
`bin\leoprevent-plugin.exe login`. Claude Code also exposes `/leoprevent:login`.

For Codex on macOS or Linux, use the full installed path because the binary may not be on PATH:

```bash
~/.codex/plugins/cache/leotrace/leoprevent/<version>/bin/leoprevent-plugin login
```

Replace `<version>` with the installed version; use your configured Codex home if it differs.
Keep the command running until it prints **LeoPrevent · Connected.**

Sign in at the displayed URL, check the email and account,
and choose **Link installation**. For a remote terminal, use `leoprevent-plugin login --no-browser` and
open the URL on another device. No persistent key needs to be copied. Failed login
preserves the saved credential and successful login preserves other installations.

The credential survives plugin updates. Environment-provided `LEOPREVENT_LICENSE_KEY`
still overrides it, and the command warns when this applies. Authentication success
only verifies your credential: approve the hooks and start a new agent session.
To confirm protection end to end, run `/leoprevent:test` (see
[Try it on a planted flaw](#try-it-on-a-planted-flaw)). The existing
`set-license` path remains available.

Successful login says **LeoPrevent · Connected.** Local macOS sessions return to the
initiating Claude Desktop, Codex Desktop, VS Code, Terminal, or iTerm2 app when identified.
Remote/headless and other platforms use the text confirmation.

**Cloud sessions are the exception: use a license key, not browser login.** The credential login
saves lives on the remote filesystem, which is rebuilt, so login is a step you would have to
notice and repeat every time, with an unconnected hook failing open in between. Set
`LEOPREVENT_LICENSE_KEY` as an environment variable instead, as under
[On the web](#on-the-web-claudeaicode); the rebuild carries it. (If you do run login there, allow
`prevent.leotrace.io` as well as `api.leotrace.io`: that is where the device flow starts and
polls. Reviews themselves only ever talk to `api.leotrace.io`.)

## Cursor and Devin

Additional packages live in `cursor/leoprevent` and `devin/leoprevent`. Cursor passed a live
review/repair/outcome test with a local test package, as did Devin CLI 3000.11.3. Devin targets
the local CLI; Cursor targets local Agent chat.
Devin's native Stop feedback and Cursor's automatic follow-up have different guarantees.
For Devin, sign in with `devin auth login`, then install with
`devin plugins install --local leotrace-hq/leoprevent-plugin#devin/leoprevent`.
For Cursor, until LeoPrevent is listed in the Cursor Marketplace (as `leoprevent`, and
`leoprevent-windows` for Windows), copy `cursor/leoprevent` into `~/.cursor/plugins/local/leoprevent`,
reload Cursor, and check Customize. On Windows, copy `cursor-windows/leoprevent` instead: its hooks name
`bin/leoprevent-plugin.exe`, because Cursor cannot vary a hook command by OS. Sign in to
LeoPrevent separately by asking the agent to run the installed `bin/leoprevent-plugin login`
(`bin\leoprevent-plugin.exe login` on Windows). A successful login does not verify the hooks.
Both require a git baseline; transcript-only edits and complete agent usage analytics are unavailable.

## Gemini CLI

On macOS and Linux, download the plugin repository and link the Gemini extension from it.

```bash
git clone --depth 1 https://github.com/leotrace-hq/leoprevent-plugin ~/.gemini/leoprevent-source
gemini extensions link ~/.gemini/leoprevent-source/gemini/leoprevent
~/.gemini/leoprevent-source/gemini/leoprevent/bin/leoprevent-plugin login --agent=gemini
```

Review and approve the extension when prompted. In a new Gemini CLI session, make a small code change
and check Plugin setup for the completed turn. To update the linked extension, pull the repository
and restart Gemini CLI:

```bash
git -C ~/.gemini/leoprevent-source fetch --depth 1 origin main
git -C ~/.gemini/leoprevent-source reset --hard FETCH_HEAD
```

## Google Antigravity

On macOS and Linux, download the plugin repository. The `antigravity/leoprevent` package holds the
binaries, `leoprevent.json` and the plugin's `hooks.json`.

```bash
git clone --depth 1 https://github.com/leotrace-hq/leoprevent-plugin ~/.gemini/leoprevent-source
```

For the Antigravity app, copy the package into Antigravity's plugins folder, then restart the app:

```bash
mkdir -p ~/.gemini/config/plugins/leoprevent
cp -R ~/.gemini/leoprevent-source/antigravity/leoprevent/. ~/.gemini/config/plugins/leoprevent/
```

For the Antigravity CLI, install it with `agy` instead:

```bash
agy plugin install ~/.gemini/leoprevent-source/antigravity/leoprevent
agy plugin list
```

Then connect it:

```bash
~/.gemini/config/plugins/leoprevent/bin/leoprevent-plugin login --agent=antigravity
```

Start a new conversation in a git repository, make a small code change and check Plugin setup for
the completed turn. Antigravity has no slash commands for plugins, so LeoPrevent's commands ship as
skills: ask in plain words, for example "what are my open LeoPrevent findings?" or "show my
LeoPrevent stats", and the agent runs the matching skill. To update, pull the repository and copy or install the package again:

```bash
git -C ~/.gemini/leoprevent-source fetch --depth 1 origin main
git -C ~/.gemini/leoprevent-source reset --hard FETCH_HEAD
```

## OpenCode

OpenCode 2.5.1 can load LeoPrevent's V2 plugin from the `opencode/leoprevent`
folder. Clone the plugin repository, then set the package to its **absolute**
directory path in the `plugins` array of your `opencode.json`:

```sh
git clone --depth 1 https://github.com/leotrace-hq/leoprevent-plugin ~/.opencode/leoprevent-source
```

```json
{
  "plugins": [
    { "package": "/absolute/path/to/.opencode/leoprevent-source/opencode/leoprevent" }
  ]
}
```

Keep any other OpenCode settings in the same file. Connect LeoPrevent with
`~/.opencode/leoprevent-source/opencode/leoprevent/bin/leoprevent-plugin login --agent=opencode`.
Start a new OpenCode session in a git repository and make a small code change.
The plugin reviews the complete turn just before OpenCode goes idle and can
continue the same turn to repair a finding. To update, pull the plugin repository
and start a new session.

```sh
git -C ~/.opencode/leoprevent-source fetch --depth 1 origin main
git -C ~/.opencode/leoprevent-source reset --hard FETCH_HEAD
```

The `experimental.idle` API is version sensitive, so keep OpenCode at 2.5.1 for
a measured benchmark run. A skipped review is logged in the OpenCode process;
OpenCode does not yet give this plugin a guaranteed visible notice for a
nonblocking skip.

## Hermes Agent

The `hermes/leoprevent` package holds the binaries, `leoprevent.json` and `hooks.yaml`. Download
the repository and copy the package:

```sh
git clone --depth 1 https://github.com/leotrace-hq/leoprevent-plugin ~/.hermes/leoprevent-source
mkdir -p ~/.hermes/leoprevent
cp -R ~/.hermes/leoprevent-source/hermes/leoprevent/. ~/.hermes/leoprevent/
```

Install and enable the commands plugin:

```sh
mkdir -p ~/.hermes/plugins/leoprevent
cp -R ~/.hermes/leoprevent/commands-plugin/. ~/.hermes/plugins/leoprevent/
hermes plugins enable leoprevent
```

Restart Hermes and start a new session. Typing `/leoprevent:` offers `login`, `set-license`,
`stats`, `sweep`, `sca` and `test` in CLI, TUI and desktop autocomplete. These are plugin
skills; the shell hooks below run reviews separately. Messaging menus do not expose these
namespaced plugin skills.

Add the hooks. This appends them when `~/.hermes/config.yaml` has no `hooks:` block; if it has
one, add the three entries from `~/.hermes/leoprevent/hooks.yaml` to it instead:

```sh
grep -q '^hooks:' ~/.hermes/config.yaml || cat ~/.hermes/leoprevent/hooks.yaml >> ~/.hermes/config.yaml
```

Start a new `hermes chat` and approve the three LeoPrevent hooks when it asks. Check them with:

```sh
hermes hooks list
```

Connect LeoPrevent:

```sh
~/.hermes/leoprevent/bin/leoprevent-plugin login --agent=hermes
```

Hermes reviews a turn only when it edited files with `write_file` or `patch`. To update:

```sh
git -C ~/.hermes/leoprevent-source fetch --depth 1 origin main
git -C ~/.hermes/leoprevent-source reset --hard FETCH_HEAD
cp -R ~/.hermes/leoprevent-source/hermes/leoprevent/. ~/.hermes/leoprevent/
mkdir -p ~/.hermes/plugins/leoprevent
cp -R ~/.hermes/leoprevent/commands-plugin/. ~/.hermes/plugins/leoprevent/
hermes plugins enable leoprevent
```

Then restart Hermes and start a new session.

### Manual Cursor setup

Download the repository and copy the local package:

```sh
git clone --depth 1 https://github.com/leotrace-hq/leoprevent-plugin ~/.cursor/leoprevent-source
mkdir -p ~/.cursor/plugins/local/leoprevent
cp -R ~/.cursor/leoprevent-source/cursor/leoprevent/. ~/.cursor/plugins/local/leoprevent/
```

On Windows, download it and copy the Windows package instead:

```powershell
git clone --depth 1 https://github.com/leotrace-hq/leoprevent-plugin "$HOME\.cursor\leoprevent-source"
New-Item -ItemType Directory -Force "$HOME\.cursor\plugins\local\leoprevent" | Out-Null
Copy-Item -Recurse -Force "$HOME\.cursor\leoprevent-source\cursor-windows\leoprevent\*" "$HOME\.cursor\plugins\local\leoprevent\"
```

Reload Cursor and confirm LeoPrevent appears in Customize, then connect:

```sh
~/.cursor/plugins/local/leoprevent/bin/leoprevent-plugin login --agent=cursor
```

```powershell
& "$HOME\.cursor\plugins\local\leoprevent\bin\leoprevent-plugin.exe" login --agent=cursor
```

For an update, refresh the source, copy the package again and reload Cursor:

```sh
git -C ~/.cursor/leoprevent-source fetch --depth 1 origin main
git -C ~/.cursor/leoprevent-source reset --hard FETCH_HEAD
cp -R ~/.cursor/leoprevent-source/cursor/leoprevent/. ~/.cursor/plugins/local/leoprevent/
```

```powershell
git -C "$HOME\.cursor\leoprevent-source" fetch --depth 1 origin main
git -C "$HOME\.cursor\leoprevent-source" reset --hard FETCH_HEAD
Copy-Item -Recurse -Force "$HOME\.cursor\leoprevent-source\cursor-windows\leoprevent\*" "$HOME\.cursor\plugins\local\leoprevent\"
```

### Manual Devin CLI setup

After the Devin package is published, sign in and install the local plugin:

```sh
devin auth login
devin plugins install --local leotrace-hq/leoprevent-plugin#devin/leoprevent
devin plugins list
```

Send this to Devin chat to connect LeoPrevent:

```text
Run the installed LeoPrevent binary with login --agent=devin and wait for completion.
```

The explicit agent flag lets the browser approval page name Devin CLI. To update:

```sh
devin plugins update leoprevent
```

Start a new session after updating. Both setup options have agent-assisted prompts, manual
steps and update instructions in the customer dashboard. Their reporting status uses
`cursor-ide` and `devin-cli`; older builds reporting `unknown` remain listed separately.
