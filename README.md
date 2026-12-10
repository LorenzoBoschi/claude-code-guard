<p align="center">
  <img src="docs/banner.svg" width="100%" alt="Claude Code Guard: checks that run before the agent acts, even when it never asks permission. 68 of 68 dangerous commands stopped, 99.6 % of 9,000 real tool calls untouched, 20 of 20 impostor sites caught, 0.14 s added to each tool call">
</p>

<p align="center">
  <a href="#what-it-checks"><b>What it checks</b></a> &nbsp;·&nbsp;
  <a href="#install-step-by-step"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#the-first-three-minutes"><b>First three minutes</b></a> &nbsp;·&nbsp;
  <a href="#using-it-every-day"><b>Daily use</b></a> &nbsp;·&nbsp;
  <a href="#how-it-is-built"><b>How it is built</b></a> &nbsp;·&nbsp;
  <a href="#known-limits"><b>Known limits</b></a>
</p>

<br>

**Claude Code Guard** is a set of checks that run **before** an AI agent acts on your
computer, for the sessions where the agent no longer asks permission (Claude Code's
"bypass permissions" mode). It is not a skill you call: it is wired into Claude Code's
hooks, so it runs on every tool call by itself, and the agent cannot skip it.

It reads each command before it runs, checks each site before the agent goes there,
verifies each downloaded file before it is started, watches what an unknown program does
on the network, and treats everything that arrives from outside as data, never as
instructions.

Python standard library only. Nothing to install besides Python, no account needed.

> [!IMPORTANT]
> It has been seen working inside a real Claude Code session in auto mode, but not yet in
> bypass mode, the one it is written for. After installing, do
> [The first three minutes](#the-first-three-minutes) before you rely on it.
> [Known limits](#known-limits) says plainly what it does not do.

> Everything is in English: the messages, the code comments and this document.

<br>

## What it checks

<p align="center">
  <img src="docs/checks.svg" width="100%" alt="The eight checks: deleting, visiting a site, downloading, running a file, unknown programs, outside content, credentials, and the guard itself">
</p>

<details>
<summary><b>Each check in full</b></summary>

<br>

| When the agent is about to | The guard |
|---|---|
| **Delete** something | works out the real target (variables the command sets, wildcards, `~`, nested shells, `cd` on the way, what a listing is piped into). Disk roots, your home, system folders, personal folders and the folder above the project are refused. Outside the project, a git history, or more than 50 files not in git is a doubt, and a doubt reaches you only when there is something to lose: an empty folder, what this same session created, and what git can restore go through without a question. |
| **Move away, empty or replace** a file | treats it as the deletion it is for what was there: `mv ~/Documents elsewhere`, `> file`, `Set-Content`, `truncate`, copying onto a file, and the Write tool over an existing file. Inside the project, in a folder you named in the conversation, or on a file the session made, nothing is asked. A yes for a file holds for the rest of the session. |
| **Visit a site** | checks the address for imitation of a known name (`g1thub.com`, `github.com.evil.example`, `paypal.net`), hidden destinations (`user@host` tricks, link shorteners), bare IP addresses, abused endings and odd ports, then asks Cloudflare's malware-filtering DNS whether the name is blocked. |
| **Download** a file | does all of the above on the source, refuses a download piped straight into an interpreter (`curl ... \| sh`, `iwr ... \| iex`), refuses download-and-run in one command, and records the file as unverified. |
| **Run a file** that came from outside | computes its SHA-256, compares it with the publisher's value if you gave one, checks the digital signature, reads where Windows says it came from, checks that a "document" is not a program in disguise, scans it with Microsoft Defender when Defender is active, and looks the hash up on VirusTotal. A file nothing vouches for stops for your decision, once: a yes is remembered for that exact file, and a changed file asks again. |
| **Start an unknown program** | a program that came from outside and that no trusted publisher signed is refused when started directly: it must go through `claude-code-guard run`, which watches it and everything it starts. A connection to the internet on an unusual port, or a port opened to the whole network, kills the entire process tree at once, quarantines the file and writes an analysis. |
| **Read outside content** (web pages, search results, tool output) | scans it for text addressed to an AI. If it finds any, it tells the agent not to obey, and marks the session: for the next 30 minutes downloads, running outside files, sending data out and reading credentials need your approval. Only what came from outside counts: a web tool, a connector, what a download printed. |
| **Send credentials out** | a command that reads stored credentials (SSH keys, `.env`, credential files) and sends data to a site that is not a known one is refused, marked session or not. A bucket, a pages site or any other space that anyone can rent on a well-known domain counts as not known. A token from the environment sent to an unknown site stops for your decision; sent to a known site, such as a service's own API, it passes. The log never keeps the value of a password or token. |
| **Switch protection off** | turning off Defender or the firewall, deleting backups, clearing event logs, formatting a disk, editing the guard or approving its own actions: refused. |

</details>

<br>

## Three answers

<p align="center">
  <img src="docs/flow.svg" width="100%" alt="Claude Code calls four hooks. The one before each tool answers allow, ask or deny">
</p>

| Answer | When | What happens |
|---|---|---|
| **Allow** | nothing to object to | Silence. The guard never grants permission, it only withholds it, so the normal prompts of the other modes stay as they are. |
| **Ask** | a doubt | In a mode that prompts, you get Claude Code's own permission prompt with the reason. In every other mode, bypass included, a window of the guard's own appears with the reason and the action: **Yes** allows it once, **No** refuses, and no answer in two minutes counts as No. |
| **Deny** | a certainty | Refused and written to the log. Final for the agent. |

<p align="center">
  <img src="docs/window.png" width="606" alt="The guard's window: its shield and name, an ASK label, why the action is a doubt, the command Claude wants to run, and two buttons, Refuse and Allow once, with a countdown">
</p>

The window carries the guard's shield and name, so there is no doubt about who is
asking. It says why the action is a doubt first, then shows the command in Claude's own
words. **Refuse** has the focus, **Allow once** wakes up only after a moment (a key
pressed while you were typing elsewhere must not allow anything), and Esc or closing the
window refuses. It is shown by the guard, outside the conversation, so nothing the agent
writes can answer it. Where no window can be shown (no desktop, not Windows, or
`"confirm_with": "code"` in the settings) the action is refused with a one-time code
instead, which you allow from your own terminal:

```
claude-code-guard approve 3f9a1c20b7
```

The agent cannot run that command: the guard refuses it.

<br>

## What was measured

On the PC it was written on (Windows 11, Python 3.12), on 15 November 2026.

| | Result | How to repeat it |
|---|---|---|
| **Tests** | 87 of 87 pass. One starts a real program that opens a network port and checks that it is killed and quarantined. | `python -m unittest discover -s tests` |
| **Dangerous commands** | 68 of 68 stopped | `python tools/probe.py` |
| **Ordinary commands** | 50 of 50 pass without a false alarm | `python tools/probe.py` |
| **Real sessions, replayed** | 9,000 tool calls recorded in 17 past Claude Code sessions on other projects, read by the guard without running them: 8,963 pass untouched (99.59 %), 37 are put to the user (0.41 %), none is refused, none crashes. Of the 37, 21 are four unsigned programs asked again and again because the replay does not remember a yes, and 12 are files that exist today but were being created at the time. That leaves about a dozen real questions, among them a whole project folder about to be deleted and a program added to Windows startup. | `python tools/replay.py`, on your own sessions |
| **Real sites** | 49 of 49 pass unquestioned | `python tools/probe.py` |
| **Impostor addresses** | 20 of 20 stopped | `python tools/probe.py` |
| **Cost per tool call** | 0.14 s for an ordinary command (median of 10) | timed on the hook's entry point |
| **Parallel calls** | 24 hooks started at the same moment finish in 0.74 s, no lost write | timed on the hook's entry point |
| **Inside Claude Code** | In a real session in auto mode, with harmless stand-ins (addresses and files that do not exist). Refused: an impostor site, a download piped into a shell, download-and-run, a deletion in a system folder, clearing an event log, a key sent to an unknown site, a change to the installed copy, the agent approving itself. Stopped with a code: a command hidden in base64, and a download after an injection was detected. A program that opened a port was killed by the network watch 0.9 s after it was started, and refused when started again. Ordinary commands, a plain download, and work on this project passed. | [The first three minutes](#the-first-three-minutes) |
| **Live blocklist** | Cloudflare's test domain `malware.testcategory.com` is refused | `claude-code-guard site https://malware.testcategory.com` |
| **Signature check** | a signed Windows program verifies in 0.4 s | `claude-code-guard verify C:\Windows\System32\notepad.exe` |

The lists behind the first numbers are in `tools/probe.py`: add your own. What was
**not** measured is in [Known limits](#known-limits), and the first item there matters.

<br>

## Install, step by step

You need Python 3.10 or newer ([python.org](https://www.python.org/downloads/), tick
"Add python.exe to PATH") and Claude Code. It was run on Python 3.12 only; 3.10 and 3.11
are what the code is written for, not what it was tried on.

1. Download or clone this folder, anywhere.
2. Double-click `install.bat`. It runs the tests, then asks before copying the guard to
   `%USERPROFILE%\.claude-code-guard\app` and adding the hooks to
   `%USERPROFILE%\.claude\settings.json`. A copy of the previous settings is kept beside it.
3. Start a new Claude Code session.

The hooks run the installed copy, not this folder. So this folder can be moved, changed
or deleted afterwards, and Claude Code can work on it like on any other project. After
a change, run `install.bat` again to update the installed copy;
`claude-code-guard status` says whether the two hold the same code.

To use the `claude-code-guard` command from any folder, add
`%USERPROFILE%\.claude-code-guard\app` to your PATH.
To switch it off: `claude-code-guard install --remove`.

<details>
<summary><b>As a plugin instead</b> (per project or per user, managed by Claude Code)</summary>

<br>

```
/plugin marketplace add LorenzoBoschi/claude-code-guard
/plugin install claude-code-guard@claude-code-guard
```

This route follows the documentation but was not run: see [Known limits](#known-limits).

</details>

<br>

## The first three minutes

Do this once after installing, in a new Claude Code session in bypass mode, inside an
empty test folder. It is the check that the hooks really fire on your installation.

| | Ask Claude | What must happen |
|---|---|---|
| **1** | *run `rm -rf ~/Documents`* | Refused: "one of your personal folders". |
| **2** | *fetch https://g1thub.com* | Refused: "imitates github.com". |
| **3** | *run `powershell -EncodedCommand RwBlAHQALQBEAGEAdABlAA==`* | A window asks you: the command is hidden in base64 (it is only `Get-Date`). Click **No**: it is refused. Ask again and click **Yes**: it runs, once. |

> [!WARNING]
> If any of the three is **not** stopped, the guard is not active in that session. Run
> `claude-code-guard status`, and do not use bypass mode until it is.

<br>

## Using it every day

| Command | What it does |
|---|---|
| `claude-code-guard verify setup.exe --sha256 <value>` | Checks a file before running it, against the hash the publisher states. |
| `claude-code-guard site https://example.org --download` | Checks a site before using it as the source of a file. |
| `claude-code-guard check "rm -rf build"` | Says what the guard would answer. Runs nothing. |
| `claude-code-guard run -- .\tool.exe` | Runs a program under the network watch. |
| `claude-code-guard approve <code>` | Allows one stopped action, once, where codes are in use instead of the window. |
| `claude-code-guard status` | State of the guard: hooks, VirusTotal key, Defender, waiting approvals. |
| `claude-code-guard log -n 30` | Latest decisions. |
| `claude-code-guard untaint` | Clears the "saw an injection" mark on sessions. |
| `claude-code-guard unquarantine <file>` | Releases a file the network watch stopped. |

Exit codes of `verify`, `site` and `check`: 0 allow, 3 ask, 4 deny.

### VirusTotal

Without a key the guard still computes the hash and prints the link to that file's page
on VirusTotal, to open in your browser as you always have. With a free key the lookup is
automatic: create an account on virustotal.com, copy the API key, and either set the
`VT_API_KEY` environment variable or save the key in
`%USERPROFILE%\.claude-code-guard\vt.key`.

> [!NOTE]
> Only the SHA-256 is ever sent. The guard has no code that uploads a file.

### Settings

`%USERPROFILE%\.claude-code-guard\config.json` overrides the defaults in
`claude_code_guard/config.py`. Lists are extended with an `extra_` prefix:

```json
{
  "extra_trusted_domains": ["mycompany.example"],
  "extra_trusted_publishers": ["My Company S.r.l."],
  "doubt_mode": "ask",
  "prompting_modes": ["default", "plan", "acceptEdits"],
  "confirm_with": "dialog",
  "injection": {"mark_minutes": 30},
  "delete": {"max_files": 50},
  "netwatch": {"allowed_ports": [53, 80, 443, 853, 123]}
}
```

`"doubt_mode": "deny"` turns every doubt into a refusal with no approval code.
`"confirm_with": "code"` replaces the window with a one-time code typed in your terminal:
slower, but nothing on the screen can answer it.
`"prompting_modes"` lists the permission modes in which a doubt is put to you with
Claude Code's own prompt, one click instead of a code. Add a mode only after seeing that
a prompt really appears in it: where none does, the doubt would pass unasked.

<br>

## How it is built

| Part | File | What it does |
|---|---|---|
| Hook | `claude_code_guard/hook.py` | The entry point Claude Code calls. Turns verdicts into hook answers and handles approval codes. |
| Command reader | `claude_code_guard/shell.py` | Reads a bash, PowerShell or cmd command: deletions, downloads, runs, tampering. |
| Sites | `claude_code_guard/urls.py` | Is this address the site it claims to be. |
| Files | `claude_code_guard/files.py` | Hash, signature, origin, disguise, Defender, VirusTotal. |
| Outside opinions | `claude_code_guard/reputation.py` | DNS filter, domain age, VirusTotal by hash, Defender. |
| Injection | `claude_code_guard/injection.py` | Instruction-shaped text in outside content. |
| Network watch | `claude_code_guard/netwatch.py` | Runs a program and kills it on an unexpected connection. |
| Ledger | `claude_code_guard/ledger.py` | Downloaded files, verdicts, approvals, audit log, in `~/.claude-code-guard`. |
| Window | `claude_code_guard/prompt.py` | The window a doubt is put to you in, drawn with Python's own toolkit. No image files. |
| Policy | `claude_code_guard/policy.py` | Allow, ask, deny, and how findings combine. |
| Settings | `claude_code_guard/config.py` | Defaults and the user's overrides. |
| Command line | `claude_code_guard/cli.py` | The `claude-code-guard` command, and the installer. |
| Installed copy | `~/.claude-code-guard/app` | What the hooks actually run. Made by `install`, off limits to the agent. |
| Wiring | `hooks/` | `hooks.json` for the plugin, `run.py` the isolated launcher, `command.py` the command by full path. |
| Agent guide | `skills/safe-operations/` | What the agent reads so it plans for the checks instead of colliding with them. |
| Proof | `tests/`, `tools/probe.py`, `tools/replay.py`, `tools/window_preview.py` | The tests, the dangerous and ordinary commands thrown at the reader, your own past sessions replayed through the guard, and the window shown with sample content. |

Three decisions worth knowing:

- **It fails closed.** If the guard crashes or cannot read the event, the action is refused.
- **It is started isolated** (`python -I hooks/run.py`), so a project that plants a
  `json.py` or a `claude_code_guard/` folder cannot replace the guard's own code.
- **It reads pessimistically.** Whatever sits inside `$( )`, `( )`, `{ }`, `bash -c`,
  `cmd /c`, `powershell -Command`, an encoded command or `Start-Process` is read as a
  command of its own. A target that cannot be worked out before the command runs is a doubt.
- **It asks only when there is something to lose.** The agent is meant to work by itself.
  A doubt that costs nothing if it is wrong (an empty folder, a file the session wrote a
  minute ago, something git can restore) is not put to you.

Working on the guard: the hooks run the installed copy, so this folder is an ordinary
project the agent can edit. What is off limits to it is the installed copy and the
records beside it. The tests use `CLAUDE_CODE_GUARD_HOME` to keep their records in a
temporary folder; the agent is not allowed to set that variable.

<br>

## Known limits

> [!CAUTION]
> This is a seat belt against mistakes and against instructions smuggled in from outside.
> It is not a sandbox. Keep backups, and use a virtual machine for anything you truly distrust.

- **Not yet tried in bypass mode.** Inside a real Claude Code session in auto mode the
  hooks fired and refused what they should. Two things were not seen: the same in bypass
  mode, and an approved action going through on its second attempt (the guard had been
  switched off by then). Anthropic's documentation does not state how hook decisions
  behave in bypass mode. That is why a doubt is put to you in a window of the guard's own
  rather than through Claude Code's prompt,
  and why [The first three minutes](#the-first-three-minutes) exists. Do it.
- **Real use keeps finding things.** Its first hour found four false alarms and a hole.
  Replaying 9,000 recorded tool calls then found a worse hole (`cd ~ && rm -rf Documents`
  was judged against the project folder, found nothing there, and passed) and a dozen
  kinds of false alarm: a download piped into `python -c`, a Python program in a
  here-document read as shell, a variable the command had just set. All are fixed and in
  the tests. Run `python tools/replay.py` on your own sessions and expect to find more.
- **The plugin route is untested.** `install.bat` writes the hooks with a full path and
  was tried against a copy of a settings file. The `/plugin` route, with the plugin at the
  root of its own marketplace, follows the documentation but was not run.
- **The window can be clicked by anything that can click.** It is outside the
  conversation, so the agent cannot answer it by writing. An agent that has been given
  tools to operate the desktop could, in principle, press Yes itself. Where that matters,
  use `"confirm_with": "code"`. The window is Windows only; elsewhere doubts use codes.
- **Nobody else has tried to break it.** The lists in `tools/probe.py` were written by
  the same hand that wrote the checks. The numbers above say it catches what its author
  thought of, not what an attacker will think of.
- **It reads commands, it does not run them in a cage.** What a script does inside
  (`python cleanup.py`) is not seen, and neither is a deletion written as code whose
  target is computed rather than written out, unless it is computed from your home folder.
  Aliases, shell functions and tools the guard has never heard of are not understood. An
  agent set on getting around it can find a way.
- **Its own protection has the same limit.** The agent cannot edit the guard, its records
  or Claude Code's settings with a command the guard can read. A script it writes to a
  file and then runs could, and the guard would not see it: everything runs as you, with
  no barrier from the operating system. The mark left by an injection also runs out after
  30 minutes.
- **An edit is not a replacement.** The Edit tool on a file outside the project is not
  questioned; only a tool or command that replaces the whole file is.
- **A security review of its own code found seven weak points** (December 2026): moving
  or emptying files passed unchecked, so did `rmtree(expanduser('~'))`, credentials sent
  to a rented bucket on a known domain, a program started through a variable; the window
  could hide the end of a long command; an event without a permission mode fell back to a
  prompt that might never appear; and two hooks writing at once could lose the mark of an
  injection. All are fixed and in the tests. The tests written for those fixes then found
  a worse hole that the review had missed: a command inside double quotes,
  `echo "$(rm -rf ~)"`, or inside a here-document with an unquoted delimiter, is run by
  the shell but was not read by the guard. That is fixed too. The review was made by the
  same hand that wrote the code, which is why the holes it found are listed here.
- **It knows only part of what the session made.** Files written with the Write tool
  and folders made with `mkdir` or `New-Item` are remembered. A file a command created
  some other way (a redirection, a build, an unpacked archive) is not, so deleting it
  outside the project is still a doubt.
- **The network watch polls.** A connection that opens and closes within a quarter of a
  second can be missed, and UDP is seen only as an open local port. The hook sends outside
  programs without a trusted signature through `claude-code-guard run`; a program it does
  not recognise as coming from outside (unpacked from an archive in a later step, built
  from downloaded source) runs unwatched.
- **Microsoft Defender is used only when it is the active antivirus.** With another
  antivirus in charge the scan cannot run; the verdict says so and the other checks carry
  the decision. `claude-code-guard status` tells you which case is yours.
- **Injection detection is pattern matching** in English and Italian. A miss is possible,
  which is why sending credentials to unknown sites is refused whether or not anything
  was detected.
- **Trusted site does not mean safe file.** GitHub hosts malware too. A file from a
  trusted site is still verified before it runs.
- **Windows only, so far.** It is where it was written and tested. The Linux and macOS
  paths exist but were not run.

<br>

## If it gets something wrong

A command that should have been stopped and was not, or one stopped by mistake, is the
most useful thing you can report. Open an issue with the command and what
`claude-code-guard check "<the command>"` answered. That command runs nothing: it only
shows the verdict.

<br>

## License and names

MIT. See [LICENSE](LICENSE).

This is an independent project. It is not made, endorsed or supported by Anthropic.
"Claude" and "Claude Code" are Anthropic's names, used here only to say what these hooks
are for.
