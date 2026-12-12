# <img src="branding/icon.svg" width="40" height="40" alt="" align="top"> code-sbx

[![Latest release](https://img.shields.io/github/v/release/skttr87/code-sbx)](https://github.com/skttr87/code-sbx/releases)
[![Licence: FCL-1.0-ALv2](https://img.shields.io/badge/licence-FCL--1.0--ALv2-blue)](LICENSE)
[![Platform: Windows 11 x64](https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4)](#requirements)
[![CI](https://github.com/skttr87/code-sbx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/skttr87/code-sbx/actions/workflows/ci.yml)

**Give AI agents room to work, not your whole PC.**<br>
*A VSCodium-based IDE in a native Windows AppContainer sandbox. No virtual machine, no admin prompt.*

Source-available under [FCL-1.0-ALv2](LICENSE) (each version becomes Apache-2.0 two years after its release). Created by Ihsan.

[Install](#install) | [Why I built code-sbx](#why-i-built-code-sbx) | [Quick start](#quick-start) | [Troubleshooting](#troubleshooting) | [Known limits](#known-limits) | [Your projects](#your-projects) | [Daily use](#daily-use) | [What code-sbx changes on your PC](#what-code-sbx-changes-on-your-pc) | [Performance](#performance) | [Privacy](#privacy) | [Reporting a bug](#reporting-a-bug) | [Licence](#licence)

![code-sbx demo: inside the sandbox, listing C:\Users and writing to C:\ are refused; example.com answers 200 and the private address 10.0.0.1 is refused by the proxy](branding/demo.gif)

- The whole IDE runs inside the sandbox: the VSCodium server, extensions, terminals, Git, Python, build tools and AI coding agents such as Claude Code and Google Antigravity, in a Less Privileged AppContainer (LPAC) with a restricted token, a job object with memory and process limits, and its own desktop.
- Designed to keep your other files and drives, services on your PC, your screen and your clipboard out of reach of programs inside. Your project appears as its own drive letter (normally `X:`). Every launch first runs an isolation self-test from inside the sandbox and does not start if it fails (see [Daily use](#daily-use)).

> [!WARNING]
> code-sbx is designed to reduce what AI agents and other programs inside can reach, but it cannot guarantee to protect your PC, your data or confidential information. Keep backups, and don't keep secrets in your projects that you can't afford to lose. See [Known limits](#known-limits) and [SECURITY.md](SECURITY.md).

<br>

## Why I built code-sbx

Lately, AI coding agents seem to make more unpredictable, sometimes hallucinated decisions. Maybe it's just what I see, maybe it's happening everywhere. My projects share a drive with my personal files, and I didn't want to give up near-native speed by working inside a VM. So I built code-sbx: the agent gets my project, not my whole PC.

<br>

## Quick start

### Install

1. Download the release zip from the [latest release](https://github.com/skttr87/code-sbx/releases/latest).

> [!NOTE]
> Extract it into a folder on a drive other than `C:`, for example `D:\code-sbx` or `E:\code-sbx` (not directly into `D:\`; see [Where to install](#where-to-install)).

2. One-time setup only: double-click `setup.bat`. Setup asks `Proceed? [y/N]:`. Type `y` and press Enter. If you only press Enter, that means No and setup stops. Setup then downloads the parts it needs. At the end it prints "Setup finished. You can now open code-sbx.exe."

> [!NOTE]
> If Windows shows a SmartScreen warning (code-sbx.exe is not code-signed yet), click "More info", then "Run anyway".

3. Double-click `code-sbx.exe`. The IDE opens in its own window every time you want to start the app.

### Open a project

1. Put your project in the `workspace\` folder next to `code-sbx.exe`. Make a new folder there, or **copy** (do not cut and paste) or `git clone` an existing project into it.
2. Open it from PowerShell in the code-sbx folder: `.\code-sbx.exe open <name>`, where `<name>` is the folder name in `workspace\`.
3. Or, when the IDE is already open, use File, Open Folder. The dialog starts at `X:\`, which is the `workspace\` folder, so pick the project folder there.
4. Double-clicking `code-sbx.exe` (or `.\code-sbx.exe open` with no name) opens the project you used last. If there is none, it opens `workspace\` itself.

More in [Your projects](#your-projects).

### Everyday tips

- **Copy and paste in the terminal.** It is recommended to copy and paste using Ctrl+C then Ctrl+V. The right-click menu, then Copy and Paste, may not work because the app inside the container cannot read your clipboard. In the terminal, right-clicking still pastes the text you copied.
- **Python packages.** pip refuses to install outside a virtual environment. In the IDE terminal (PowerShell), make one in your project and activate it, then install:
  ```powershell
  python -m venv .venv
  .venv\Scripts\Activate.ps1
  pip install <package>
  ```
  Without activating, this also works: `.venv\Scripts\python.exe -m pip install <package>`.
- **Git.** Use HTTPS remotes (`https://...`). `ssh` does not start inside the sandbox, so `git@...` remotes do not work.
- **node and npm.** npm is not shipped. The terminal's PATH holds Git, Python and Windows folders only, so `node`, `npm` and `rg` are not found by name there.
- **Agents.** Install an agent extension (for example Claude Code or Antigravity) from Open VSX in the IDE's Extensions view and sign in with the paste-code flow (the sign-in page opens in your normal browser after you confirm).
- **One window at a time.** Only one code-sbx session runs at a time. Close the window to end the session; everything inside is ended with it.
- **Limits.** By default a warning appears when everything inside uses 50% of your PC's memory (at least 2560 MB) or when 150 processes run. A program that asks for more than 75% of your memory (at least 4096 MB) gets an out-of-memory error, and no new program starts while 500 processes run. You can change this in `sandbox.local.toml` (see [Settings](#settings)).

### Troubleshooting

| Problem | Likely cause | What to do |
| :--- | :--- | :--- |
| "code-sbx is already running in this session" | A session is still open; only one runs at a time. | Close the other code-sbx window, then start again. |
| "code-sbx couldn't start. Restarting Windows usually fixes this." | Something in Windows was not ready (for example Windows' background window station for this sign-in, which exists only while some program holds it; code-sbx creates it itself at the start when it is missing, and refuses only if that fails). code-sbx already tried again for about a minute, quietly, before it showed this. | Press **Try again**, or restart Windows. If it keeps happening, press **Details** and see "A calm message instead of an error box" below. |
| `setup.bat` ends right away, or says "Setup did not finish" | You pressed Enter at `Proceed? [y/N]:`; Enter alone means No ("Host AppContainer registration declined by user"). | Run `setup.bat` again, type `y` and press Enter. |
| pip refuses to install | pip is set to refuse installs outside a virtual environment. | `python -m venv .venv`, activate it, then `pip install` (see Everyday tips). |
| `npm`, `node` or `rg` not found in the terminal | npm is not shipped, and those tools are not on the terminal's PATH. | Use Python and Git, which are on the PATH. |
| `git push` or `git clone` over ssh fails | `ssh` does not start inside the sandbox. | Use an HTTPS remote. |
| A site or a local address (LAN, `localhost` model server on your PC) is refused | On Public networks traffic goes only through code-sbx's proxy, which refuses local network addresses. | See [Network](#network). Run a model server inside the sandbox instead. |
| A moved project folder does not work | A cut-and-pasted folder keeps its old permissions. | Copy it again to a new name (see [Your projects](#your-projects)). |
| "code-sbx did not open because a safety check did not pass." | The launch self-test found that one of its isolation checks did not pass. code-sbx never retries this and never starts the IDE after it. | Restart Windows. If it keeps happening, press **Details**, write the report and see [Reporting a bug](#reporting-a-bug). |
| code-sbx does not start and shows nothing | Rare: the start failed before any window could show. | Run `.\code-sbx.exe report` and see [Reporting a bug](#reporting-a-bug). |

**Repairs happen by themselves.** Before every start code-sbx quietly repairs what an earlier crash (power loss, a killed process) may have left: the window-station access entry, a stale drive letter and label, and stale crash files. You do not need to run anything. It writes what it found only to `data\security.log` and shows nothing, apart from the start screen's "checking previous session" line. It never removes the AppContainer profile; only `cleanup-host --profile` does.

**A calm message instead of an error box.** If a start fails, code-sbx first retries a temporary problem (for example Windows' window station that is missing for a moment, or a local port or the proxy that did not start) by itself for up to about a minute; the start screen says "waiting for Windows". Only a problem that stays gets one dialog with plain words and three buttons:

- **Try again** runs the whole start again.
- **Details** shows the technical text (failing step, error codes, the path of `data\security.log`) and offers **Write report**, which writes `data\report-<time>.txt` and opens it in Notepad (the same as `.\code-sbx.exe report`; nothing is sent anywhere).
- **Close** ends it.

A failed launch self-test (a safety check that did not pass) is never retried into a launch and never bypassed; it shows its own message ("code-sbx did not open because a safety check did not pass"). A problem that is not clearly temporary is not retried either.

### Known limits (read first)

- It shares the Windows kernel with your PC. It is not a virtual machine.
- On Public networks (the Windows default) programs inside are designed to reach the internet only through code-sbx's proxy, which refuses local network addresses. On Private or company (Domain) networks they have direct internet access, and some private ranges stay reachable (see [Network](#network)).
- Your Windows account name and computer name are visible inside.
- Files written in the sandbox are untrusted outside it.
- There is no isolation between projects in `workspace\`.
- Preview: tested so far on one PC (Windows 11 24H2).

The [full list](#known-limits) and [SECURITY.md](SECURITY.md) have the details.

> [!IMPORTANT]
> Preview: bugs are expected; report them as GitHub issues (see [Reporting a bug](#reporting-a-bug)). Report suspected security problems privately with GitHub private vulnerability reporting (see [SECURITY.md](SECURITY.md)), not in a public issue.
> Provided as is, without warranty.

---

<br>

## Requirements

- Windows 10 or 11 x64: designed for both; tested so far only on Windows 11 IoT Enterprise LTSC 2024 (24H2, build 26100).
- No admin rights needed by design (standard-user verification pending).
- The Microsoft Edge WebView2 Runtime (included in Windows 11; on Windows 10 install it from Microsoft if code-sbx says it is missing).
- Internet: setup follows the Windows proxy setting for its downloads. Company proxies are not supported for the agents and tools inside; see [Network](#network).
- code-sbx.exe is not code-signed yet, so Windows SmartScreen may warn on the first run.

<br>

## Where to install

Unpack the release zip into a folder you own on a local NTFS drive, for example `D:\code-sbx`. Prefer a short path without your user name: Python virtual environments and some tools print the real host path of the workspace and the sandbox home.

- Not the root of a drive (`D:\` is refused).
- A network location (UNC path or network drive) and the `Program Files`, `Program Files (x86)` and Windows folders are refused.
- A OneDrive-synced folder gives a warning (sign-in tokens would sync to the cloud; move the folder). So does a folder path longer than 120 characters.
- FAT32 and exFAT drives are refused. ReFS is untested.
- Start code-sbx once right after unzipping (setup does this): until then the folder keeps the permissions of its parent folder.

<br>

## First start

1. Double-click `setup.bat` in the code-sbx folder, or open PowerShell there and run:
   ```powershell
   .\code-sbx.exe setup
   ```
2. Setup first asks once for permission to register a per-user Windows AppContainer profile (`CodeSbx.Cmd`, in your HKCU registry; no administrator rights). The prompt is `Proceed? [y/N]:`. Type `y` and press Enter; pressing Enter alone means No and setup stops. Add `--accept-host-changes` to agree without the prompt. This is recorded in `data\host-changes.log`, and `cleanup-host --profile` removes it. The question is asked once; if the profile already exists but the log was lost, code-sbx records it again without asking.

   Each session also makes temporary changes while it runs; see [What code-sbx changes on your PC](#what-code-sbx-changes-on-your-pc).
3. Setup then downloads six components (plus Node's licence file) from their publishers, checks each file against a SHA-256 value fixed in code-sbx, and installs them into `tools\`:
   - the VSCodium reh-web IDE server (after the hash check, code-sbx applies small compatibility patches to it),
   - Node.js (a code-sbx build of Node.js with one libuv fix; not an official Node.js release) and its licence file,
   - the Microsoft WebView2 loader,
   - MinGit (Git for Windows, busybox variant),
   - Python (python-build-standalone),
   - ripgrep.

   None of these is included in the code-sbx zip. Their versions, licences and sources are listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

   `setup --cache-dir <folder>`: files in that folder are used when they are present under their exact pinned file names; anything missing is downloaded. A file with the wrong hash is an error.

<br>

## Your projects

Projects must live in `<code-sbx folder>\workspace\`. Folders elsewhere, and links or junctions that point outside `workspace\`, are refused.

1. **Start a new project.** Make a new folder in `workspace\`, then open it:

   ```powershell
   mkdir workspace\my-project
   .\code-sbx.exe open my-project
   ```

   - `open` does not create the folder. If the name does not exist in `workspace\`, it stops with an error and changes nothing.
   - `.\code-sbx.exe open` with no name opens the project you used last. If there is none (or it is gone), it opens `workspace\` itself.
   - With `workspace\` open you can also make a new folder inside the IDE. It is an ordinary folder in `workspace\`, so you can open it later with `open <name>`.

2. **Bring in an existing project.** **Copy** it, or `git clone` it, into `workspace\<name>`, then open it:

   ```powershell
   git clone <url> workspace\my-project
   .\code-sbx.exe open my-project
   ```

   - Do not cut and paste (move) a folder on the same drive. A moved folder keeps its old permissions, and the sandbox may not be able to use it. On every start, code-sbx only clears the "do not inherit" flag on the project folder. If a moved folder still does not work, copy it again to a new name.
   - A Python virtual environment (`.venv`) or `node_modules` that you made outside code-sbx is not rewritten when you open the project, and code-sbx has no test for it. Delete them and make them again inside (for example `python -m venv .venv`, `npm ci`).

3. **Switch between projects.** Only one session runs at a time. Close the code-sbx window, then open the other project:

   ```powershell
   .\code-sbx.exe open other-project
   ```

   If a session is still running, a second `open` stops with "code-sbx is already running in this session".

4. **Take your work out.** `git push` from inside and make a fresh clone on the host, or copy only the files you need. Do not use the project folder itself outside code-sbx (see [SECURITY.md](SECURITY.md)).

5. **Good to know.** The project appears as its own drive letter: the one used last if it is free, else `X:`, else the first free letter from `Z:` down to `D:`. You also see that drive in Explorer during the session. Everything inside can read, change and delete the project. Use Git and backups.

<br>

## Daily use

| Command | What it does |
| :--- | :--- |
| `.\code-sbx.exe` or `.\code-sbx.exe open [name]` | Starts the IDE in the sandbox and opens its window. `name` is a project folder in `workspace\` (default: the last one used, else `workspace\` itself). Closing the window ends every program inside and undoes the host changes of the session. |
| `diagnose.bat` or `.\code-sbx.exe diagnose [name]` | The same as `open`, with extra logging for a bug report (see "Reporting a bug"). The window title says "diagnose mode". The sandbox itself is unchanged. |
| `.\code-sbx.exe report [--isolation]` | Writes a redacted text report to `data\report-<time>.txt` and opens it in Notepad. `--isolation` also runs the isolation self-test (only when no session runs). Nothing is sent anywhere. |
| `.\code-sbx.exe shell [--workspace <path>]` | A PowerShell 5.1 console inside the sandbox. `exit` or Ctrl+C ends it. |
| `.\code-sbx.exe log [--all]` | Shows where the logs are, their sizes, what they hold, and the last 40 lines of `data\security.log` (`--all`: the whole file). |
| `.\code-sbx.exe self-test` | Runs the checks that need no sandbox session (`--host` adds a reversible HKCU test). |
| `.\code-sbx.exe self-test --isolation` | Starts a short sandbox session, runs the isolation and IDE checks, and prints a report. Exit code 0 means every item passed. |
| `.\code-sbx.exe cleanup-host [--dry-run] [--profile] [--workspace <path>]` | Removes what a crashed session left behind (window-station access entry, stale drive letter and label). `--dry-run` only reports. `--profile` also removes the AppContainer profile and `host-changes.log`. Nothing is removed while a session runs. |
| `.\code-sbx.exe logout` | Deletes a fixed list of sign-in files in the sandbox: the Claude and Gemini/Antigravity tokens and the IDE's stored state and secret files. Other tokens (for example gh, npm or Git credentials) stay. code-sbx does not store sign-ins in your host Credential Manager, so `logout` does not touch it. |
| `.\code-sbx.exe about` | Version, licence and disclaimer. |
| `.\code-sbx.exe help` | All commands and options. |

`--accept-host-changes` works with `open`, `shell`, `setup` and `self-test --isolation` and gives the one-time HKCU consent without a prompt.

Every start runs crash recovery and a launch self-test first. The self-test checks from inside the sandbox that opening your window station and desktop, reading the clipboard (including the route through a terminal console that has received a focus report), and reading a test file outside the sandbox all fail. If one of them works, or the clipboard route check cannot run, code-sbx does not start (and does not retry).

**After a crash** (power loss, a killed process): nothing to do. The next start repairs the leftovers automatically (see [Troubleshooting](#troubleshooting)). `.\code-sbx.exe cleanup-host` does the same by hand, and `--dry-run` shows what it would remove.

**Agent sign-ins** use the paste-code flow: the sign-in page opens in your normal browser (code-sbx asks first), and you paste the code back into the IDE.

<br>

## Settings

`sandbox.toml` in the code-sbx folder lists every setting with its default. Put your changes in `sandbox.local.toml` next to it (create it if it does not exist); updates never overwrite that file. Use the same section names, for example:

```toml
[agents]
environment_facts = false
```

Changes apply at the next start.

| Setting | Default | What it does |
| :--- | :--- | :--- |
| `[agents] environment_facts` | `true` | At every start, code-sbx gives the AI agents a short list of facts about the sandbox (for example that "Access is denied" outside the workspace drive is expected, that the clipboard cannot be read, and how to install tools). Claude Code and Cline read it from their own rules files (`~/.claude/rules` and `~/.cline/rules`), Antigravity and Gemini CLI from a marked block in their `GEMINI.md`; your own text there stays unchanged. In a test with Claude Code, the agent explained sandbox errors correctly in 35 of 35 runs with the facts and in 15 of 35 without, at about the same token use. Set to `false` to turn it off; the file and the block are removed at the next start. |
| `[identity] git_name`, `git_email` | empty | The name and email that Git uses for your commits inside the sandbox. Empty: Git's own setting applies. |
| `[workspace] drive_letter` | `"X"` | The drive letter of your workspace inside the sandbox. If it is in use, code-sbx tries `Z:` and then letters downward. |
| `[window] title_bar` | `"auto"` | Title bar colours: `"auto"` (follows the IDE theme), `"dark"`, `"light"` or `"system"`. |
| `[watcher] end_repeat_offenders` | `true` | A program inside that opens a second system message box within 60 seconds is ended. Set to `false` to only show the warning. |
| `[compat] cmd_shim` | `true` | Works around a `cmd.exe` crash inside the sandbox when Node, npm and similar tools redirect output. Set to `false` if a tool misbehaves with it. |
| `[limits] memory_warn`, `memory_max`, `processes_warn`, `processes_max` | `"50%"`, `"75%"`, `150`, `500` | Memory and process limits for everything inside the sandbox together (see "Limits" in [Everyday tips](#everyday-tips)). Memory takes MB (`8192`) or a percentage in quotes (`"50%"`); `0` turns a limit off. |

An unknown or misspelled setting is ignored with a warning.

<br>

## Network

How it works:

- On Public networks (the Windows default) the sandbox is designed to have no direct network access. Traffic goes through code-sbx's proxy on your PC, which refuses local network addresses (your LAN, private ranges reached through a VPN, and the PC itself).
- The session sets `HTTPS_PROXY` and `HTTP_PROXY`. Tools that honour them work: curl, git, pip, npm, Node, Python, Claude Code, Antigravity and extension installs. PowerShell in the IDE terminal gets the proxy through its own terminal profile, "PowerShell (code-sbx)". Inside the sandbox, git and curl accept a certificate when its revocation status cannot be fetched; through the proxy this is always the case, so a revoked certificate can be accepted.
- On Private or company (Domain) networks, and only when no Public network is connected, the sandbox has direct internet access. Windows blocks your own subnet, but other private ranges (for example reached through a VPN) stay reachable for programs that do not use the proxy. code-sbx picks the mode at launch and shows no warning.
- If the network type changes during a session, the mode stays as launched until the next start. For example, a session started on Public that moves to Private can reach that network's own subnet.

Limits:

- DNS lookups from inside still work.
- Tools that ignore proxy settings cannot connect on Public networks.
- PowerShell that an agent or a tool starts directly (for example `powershell.exe` run by Claude Code) gets no proxy; use curl or another tool that honours the proxy variables, or the IDE terminal. If you already set your own default terminal profile or profile list in the IDE, code-sbx leaves it alone and PowerShell in that terminal has no proxy.
- A terminal tab restored from an earlier session keeps its earlier profile and gets no proxy; open a new terminal.
- Company networks and VPNs that Windows marks Private were not measured.
- Claude Code's proxy use was checked with version 2.1.337 only.

Local model servers: the sandbox cannot reach model servers on your PC (for example Ollama at `localhost:11434`) or on other machines in your network. You can run one inside the sandbox instead; see [Local AI models (Ollama)](#local-ai-models-ollama).

<br>

## Local AI models (Ollama)

A portable Ollama can run inside the sandbox. Tools and extensions inside (for example Cline) then use it on `127.0.0.1`. This was checked with Ollama 0.40.6 and Cline on one PC.

1. **Copy** (do not move) the portable Ollama folder into `workspace\`, for example `workspace\ollama-dist`. You can do this while code-sbx is open. A folder moved on the same drive keeps its old permissions, and the sandbox may not be able to run it.
2. Open the whole workspace (`.\code-sbx.exe open` without a name), so that `X:\` is `workspace\` and every project sees Ollama.
3. In an IDE terminal, start the server with the models on `X:`:
   ```powershell
   $env:OLLAMA_MODELS = "X:\ollama-dist\models"
   $env:OLLAMA_NO_CLOUD = "1"
   & "X:\ollama-dist\bin\ollama.exe" serve
   ```
   Keep this terminal open. Hiding the panel is fine; closing this terminal or the code-sbx window stops Ollama.
4. In a second terminal: `& "X:\ollama-dist\bin\ollama.exe" pull <model>`, then `run <model>` or `ls`.
5. In Cline: API provider **Ollama**, Base URL `http://127.0.0.1:11434` (with `http://`; without it Cline reports "Invalid URL"). Turn on **Use Compact Prompt** (Cline settings, Features) for small models.

Notes:

- Keep the models on `X:`. In the default place (`data\sandbox-home\.ollama`), saving a model can fail with "Access is denied" on the code-sbx folder.
- `OLLAMA_NO_CLOUD=1` turns off Ollama's cloud models; `pull` still downloads models. Ollama still contacts ollama.com for downloads and model recommendations, through code-sbx's proxy.
- GPU: CUDA, Direct3D 12 and OpenCL were measured working inside the sandbox on one PC (NVIDIA RTX 3050 Ti and AMD Radeon). NVIDIA Vulkan was not available. Ollama's `serve` output shows which GPU it uses.
- Context length: on a GPU with little memory Ollama picks a short context (4,096 tokens on 4 GB), which is too short for agent tools like Cline. Set `$env:OLLAMA_CONTEXT_LENGTH` (for example `16384`) before `serve`; a longer context needs more memory and can be slower.
- Memory: the sandbox memory limit counts Ollama too. A large model may need a higher `memory_max` (see [Settings](#settings)).
- Ollama creates its own key in `data\sandbox-home\.ollama\` on first start. `logout` does not remove it; delete it by hand before you pass the folder on.

<br>

## Folders and logs

All paths are inside the code-sbx folder:

- `workspace\`: your projects. Programs inside can read, change and delete everything here.
- `data\sandbox-home\`: the sandbox's own home (IDE settings, extensions, agent sign-ins and caches). Sign-in tokens are stored here as plain files; do not sync this folder to cloud storage, and run `logout` before you pass the folder on.
- the rest of `data\`: host-only files of code-sbx (logs, last workspace). Their permissions are set so that the sandbox cannot read them.
- `tools\`: the installed components (read-only for the sandbox).
- `.cache\`: the downloaded archives (kept, so setup can reinstall without downloading).
- `branding\`: icon and brand files.
- `sandbox.toml`: settings. Put your own changes in `sandbox.local.toml`; updates never overwrite it (see [Settings](#settings)).

Logs:

- `data\security.log`: security events, resource use and limits.
- Network logs are written only in diagnose mode; a normal run writes none and keeps no network traffic record. An `ide-net.log` left by an older version is not touched.
- `data\ide-net.log` (diagnose runs only): IDE network decisions; the two previous diagnose launches are kept as ide-net.log.1 and .2.
- `data\host-changes.log`: the host changes code-sbx made.
- `data\sandbox-home\code-sbx\mcp-shell.log`: commands that Antigravity's agent ran through code-sbx's `sbx-shell` tool.
- Diagnose runs write their extra logs and report into `data\diagnose\<time>\`, including `net-broker.log` (one line per network broker decision: time, ALLOW or REFUSE (or ERROR and similar), host and port, the reason of a refusal; no paths, headers, bodies or resolved addresses). The newest 3 folders are kept, none older than 7 days; `report` writes `data\report-<time>.txt` (the newest 5 are kept).
- The raw logs in a diagnose folder are not redacted; only its `report.txt` is. Host names stay in `report.txt`, including the refused ones from `net-broker.log`.
- Run `.\code-sbx.exe log` for the sizes and what each log holds and never holds. You can delete the logs while code-sbx is closed.

<br>

## What code-sbx changes on your PC

Everything below is done for your user only, without administrator rights.

- **AppContainer profile `CodeSbx.Cmd`** (HKCU), recorded in `data\host-changes.log`: **remains** after the window closes. Removed by `cleanup-host --profile`.
- **Permissions and integrity labels on code-sbx's own folders** (`workspace\`, `tools\`, `data\`, `data\sandbox-home\` and the files in the code-sbx folder): set on every start, **remain**. They are only inside the code-sbx folder; deleting the folder removes them. `cleanup-host` does not revert them.
- **Workspace drive letter** (normally `X:`, mapped for your user): **undone when the window closes**; by `cleanup-host` after a crash.
- **Explorer label and icon for that drive** (`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\<letter>`): **undone when the window closes**; by `cleanup-host` or the next launch after a crash.
- **One access entry on the session's Windows window station, and the sandbox's own desktop `code-sbx-<id>`**: **undone when the window closes** (the station is checked to be as before); by `cleanup-host` after a crash. Your own desktop and `WinSta0` are not changed.
- **The session's background window station itself, when it is missing**: Windows does not create it on its own; browsers and editors built on Chromium (Edge, Chrome, VSCodium, WebView2) create it when they start. If none is running, code-sbx creates it the same way, with a copy of `WinSta0`'s access list (never a default one). It exists only in memory and **disappears by itself** once no program uses it.
- **Network proxy and its named pipe** (`codesbx-net-<id>`, local to your PC): exist only for the session and **end with it**. Nothing is written to disk for them.
- **Credential Manager:** code-sbx does not use it, so nothing is left there.

Known gap: when Windows logs off or shuts down while a session is open, the sandbox programs are ended, but the drive label can **remain** until your next code-sbx launch or `cleanup-host`.

<br>

## Reporting a bug

1. Double-click `diagnose.bat` (or run `.\code-sbx.exe diagnose`). It starts code-sbx as usual, with extra logging. The window title says "diagnose mode".
2. Do what went wrong, then close the window.
3. code-sbx opens `report.txt` in Notepad. Read it. Your user name, computer name, the code-sbx folder path, e-mail addresses and similar are replaced by placeholders such as `<user>`, `<pc>`, `<install>` and `<email>`, but host names and IP addresses (for example of a company network) stay in the report, so read it before you attach it. You decide what leaves your PC.
4. Attach only `report.txt` to a new GitHub issue (the bug report template asks for it); the other files in the diagnose folder are raw logs and are not redacted. Nothing is uploaded automatically.

If the problem is that code-sbx does not start, run `.\code-sbx.exe report` instead; with `--isolation` it also runs the isolation self-test.

Do not attach `mcp-shell.log` or any file from `data\sandbox-home\`: they can hold commands you typed, sign-in files and other private data. Do not paste tokens into an issue. A suspected security problem goes to the private channel in [SECURITY.md](SECURITY.md), not into a public issue.

<br>

## Updates

- code-sbx does not update itself or its components from upstream. They change only through a new code-sbx release that has already been tested.
- IDE update checks, extension update checks, automatic extension updates and telemetry are off by default in the IDE. They are defaults, not locks: you can change them in Settings, and if you turn on Auto Update on one extension's page, that extension is updated from the extension gallery.
<br>

## Performance

Measured on 2026-12-12 on one PC: AMD Ryzen 7 5800H (8 cores), 16 GB RAM, NVMe SSD, Windows 11 24H2 (build 26100). An empty project, no agent extension installed. Medians of 5 runs. Your numbers will differ.

| What | Result |
| :--- | :--- |
| Start until the IDE page has loaded | about 5.8 s; the window is visible after about 5.0 s (median of 10 warm starts, release build, same PC and conditions as above; v0.1.2 needed about 8.1 s). What changed: the start-up checks now run partly in parallel and one wait was shortened. All safety checks still run on every start. About 4.2 s of the time is the launch self-test, which checks the isolation before anything runs. Extensions can still be starting after the page has loaded. |
| Close until a new session can start | about 2.8 s |
| Python CPU benchmark, inside the sandbox vs directly on the PC | 5.58 s vs 5.55 s (+0.5 %) |
| 2,000 small files (4 KB each), inside vs directly: write / read | +6 % / +3 % |
| One 200 MB file, inside vs directly: write / read | about the same / +3 % |
| Deleting 2,000 small files, inside vs directly | 0.20 s vs 0.16 s (+29 %, about 0.02 ms more per file; median of 12 runs) |
| Deleting one 200 MB file, inside vs directly | about the same (12 ms) |
| Memory at idle (private) | about 270 MB for the programs inside the sandbox, about 400 MB for the IDE window (WebView2), about 7 MB for `code-sbx.exe` itself |
| Disk | 0.7 MB zip. About 450 MB after setup (IDE server 200 MB, Node.js 89 MB, Git 83 MB, Python 62 MB); the IDE's profile and state add about 60 MB with use. |

<br>

## Privacy

- code-sbx never sends any usage data.
- Its own network use is the setup downloads from pinned URLs on `github.com` and `www.nuget.org`, each checked against a fixed SHA-256 value. Network use by programs inside the sandbox is described in [Network](#network).
- Logs stay on your PC; network logs are written only in diagnose mode (see [Folders and logs](#folders-and-logs)).
- `report` redacts names and paths and sends nothing; you decide what leaves your PC.
- IDE telemetry and update checks are off by default (see [Updates](#updates)).

<br>

## Known limits

code-sbx is a best-effort sandbox. These limits are known today (details in [SECURITY.md](SECURITY.md)):

#### Security and isolation

- Programs inside can learn some details of your PC and session: the host path of the workspace and of the sandbox home (which can contain your user name), the computer name, your Windows account name (for example `whoami` or `WindowsIdentity` show it, although the `USERNAME` variable is empty), the MachineGuid, parts of your HKCU registry (including recent documents), the wallpaper path, and listings of System32 and Program Files.
- A program inside can make Windows show a system message box on your desktop. code-sbx warns about it and logs it, and may end a program that repeatedly causes boxes.
- Network: what programs inside can reach depends on the network type; see [Network](#network).
- Links opened from inside go to your normal browser only after you confirm. A confirmed link can reach your local network (LAN) through your browser.
- Clipboard commands and programs inside the sandbox do not work: `Get-Clipboard`, `Set-Clipboard` and programs that read or write the clipboard (for example .NET `Clipboard` calls) fail there. Pasting into the IDE with Ctrl+V and copying out of the IDE work, because the code-sbx window handles them on your side (tested for the editor and the terminal).
- Anything you paste into code-sbx (Ctrl+V, or a right-click paste in the terminal) becomes visible to the programs inside.
- Company proxies are not supported for the agents and tools inside: code-sbx's proxy connects to the internet directly from your PC.
- There is no isolation between projects: every project in `workspace\` is readable and writable by any program or agent inside, and `X:\` is the whole workspace. Keep anything an agent must not touch outside `workspace\`.
- Files written in the sandbox are untrusted outside it (git hooks and config, `.vscode\`, build scripts can run code with your rights on the host). Work on these projects only inside code-sbx; see [SECURITY.md](SECURITY.md).

#### Tools inside the sandbox

- Browsers inside: only headless Chromium (for example Playwright's default) works. Headed browsers, full Chrome and Firefox fail to start.
- Windows programs with a window (GUI programs) started inside are invisible, and code-sbx asks their windows to close after a few seconds.
- Tools that start `C:\Windows\System32\cmd.exe` by its full path (instead of `cmd`) can crash when cmd redirects output; code-sbx's cmd shim only helps callers that find cmd by name or through `COMSPEC`.
- `cmd /c <full path>.exe`, `where`, and `dir` on `C:\Windows\...` fail inside; bare names, PowerShell and `X:\` paths work.
- Git over SSH does not work (use HTTPS); `ssh` does not start inside the sandbox; `git clone file:///X:/...` fails (use a plain path).
- Git and some other tools show the host path of the workspace instead of `X:\`.
- `tasklist` does not work inside (it fails, and in a terminal it may hang until Ctrl+C); use `Get-Process` in PowerShell.
- Windows Credential Manager cannot be used inside; tools must store sign-ins in files.
- Antigravity's built-in command runner does not work inside; code-sbx gives its agent the `sbx-shell` tool instead. A vendor update could change this.
- Antigravity's panel is a page served by its own local program. So that this page can show inside the code-sbx window, code-sbx adds the window's local address to one display header of that page (the list of windows allowed to show it). The Antigravity program, its sign-in and its traffic to Google are not changed. Google's Antigravity terms ask users not to modify or bypass the Antigravity runtime; whether this header change counts is not settled. If that matters to you, use Antigravity outside code-sbx.
- Java, MSBuild, Docker CLI and WSL are untested inside.

#### Window, paste and sign-in

- code-sbx creates the session's window station itself when no browser or editor has created it yet (tested on one PC, Windows 11 24H2, with and without a restart). If code-sbx still refuses to start with a window-station message, run `diagnose.bat` or `.\code-sbx.exe report` and report it.
- Explorer may show the code-sbx drive (`X:`) with the label of the host volume (for example `Data`): Windows uses the host volume label for such drives, and our label shows only when that volume has none. Cosmetic.
- Sign-ins that need a localhost callback do not work; the paste-code flow does. Token refresh after expiry is untested.
- If the IDE server stops, the window shows a message and the session ends (no automatic restart).
- The WebView2 right-click menu and DevTools are off. In extension panels, paste with Ctrl+V; paste from their own right-click menus is blocked. The editor's context-menu Paste is blocked too.
- File downloads and file pickers of the browser view are blocked; "Show Local" in Open Folder does not work.
- Crash recovery: if code-sbx itself crashes, the next start repairs the leftovers by itself; `cleanup-host` does the same by hand (see above).

<br>

## Licence

code-sbx is licensed under the Fair Core License, Version 1.0, ALv2 Future License (FCL-1.0-ALv2). In plain words:

- You may use, copy and change code-sbx for free, including at work, inside your company.
- You may not use it to offer a competing commercial product or service (one that substitutes for code-sbx or offers the same or similar functionality).
- Two years after each version is released, that version also becomes available under the Apache License 2.0.

This summary is not the licence. The [LICENSE](LICENSE) file is the binding text; [NOTICE](NOTICE) has the copyright and trademark notes.

<br>

## Forks and branding

All rights to the code-sbx name, logo, icon, and Ihsan branding are reserved and excluded from the FCL-1.0-ALv2 licence. Any permitted redistribution of a modified version must remove this branding by replacing `product_name`, `company_name`, and `icon.ico` in `branding\brand.toml` and rebuilding from source, so it cannot be confused with an official release.

<br>

## Third-party software

code-sbx is an independent project by Ihsan and is not affiliated with, sponsored or endorsed by Anthropic, Google, Microsoft or the VSCodium project. code-sbx installs no extensions. Extensions you install from Open VSX (including the Claude Code and Antigravity agents) are used under their publishers' own terms. See [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

Claude and Claude Code are trademarks of Anthropic, PBC. Google Antigravity is a trademark of Google LLC. Visual Studio Code is a trademark of Microsoft Corporation. VSCodium is a community project.
