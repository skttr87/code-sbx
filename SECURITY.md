# Security

> **Disclaimer:** best-effort user-mode sandbox. Not a virtual machine. Provided as is, without warranty. You are responsible for your data and backups.

code-sbx is designed to reduce the harm that code run by AI agents, extensions, build tools or untrusted repositories can do to your PC, your files and your sign-ins. It uses standard Windows user-mode features. It is not a virtual machine and does not use a kernel driver. Bugs in Windows or in code-sbx can weaken it. The statements below describe the design and what we observed in our tests, not a promise.

---

## 1. What is isolated, and how

Everything that runs "inside" (the VSCodium IDE server on code-sbx's own Node.js, its extension host, terminals, agents, Git, Python and any program they start) runs under these layers:

- **Less Privileged AppContainer (LPAC) + restricted token.** Every process inside runs in the per-user AppContainer `CodeSbx.Cmd` as a Less Privileged AppContainer (it opts out of the ALL APPLICATION PACKAGES group) with the `internetClient` capability and a short fixed list of further capabilities (registry read and the LPAC groups `lpacAppExperience`, `lpacCom`, `lpacCryptoServices`, `lpacEnterprisePolicyChangeNotifications`, `lpacIdentityServices`, `lpacInstrumentation`, `lpacMedia`, `lpacPnPNotifications`, `lpacPrinting`, `lpacServicesManagement`, `lpacSessionManagement`, `lpacWebPlatform`), but not the LPAC clipboard capability, under a token where your logon SID is deny-only. Access to your files, registry keys and objects is designed to be limited to what code-sbx grants explicitly: the workspace, the sandbox home and read access to `tools\`.
- **One job object.** All processes inside belong to one Windows job. Closing the window (or the end of the session) ends every one of them. The job also sets UI limits (no reading or writing of the clipboard, no global atoms, no changing system or display settings, no switching desktops, no logoff or shutdown, no use of window handles from outside the job) and a hard-error mode so that crashes inside are meant not to show dialogs on your desktop.
- **Own desktop.** Programs inside run on a separate desktop in a non-interactive window station, not on your desktop. Their windows are invisible to you, and code-sbx asks stray visible windows there to close after a few seconds (logged).
- **Launch self-test.** Before each session, code-sbx checks from inside the sandbox that opening your window station and desktop (`WinSta0\Default`), reading the clipboard, and reading a test file outside the sandbox all fail. It also starts a terminal console of its own inside the sandbox, sends it a focus report and checks that the Windows clipboard call (OLE) fails: without LPAC that route gave programs inside a way to read your clipboard. If one of them works, or the clipboard route check cannot run, code-sbx refuses to start.
- **Project on its own drive letter.** Your project folder is mapped to a drive letter for the session: the last one used if free, else `X:`, else the first free letter from `Z:` down to `D:`. The IDE opens it as the root.
- **Network.** Internet access is allowed (directly, no company proxy). The internet and the local network are both reachable from inside. Loopback to services on the PC is blocked, and loopback inside the sandbox itself works (measured). A Private Windows network blocks part of this, with side effects (see section 2). The IDE window talks to the IDE server only through a bridge that checks a per-session token on every request.
- **IDE window.** The IDE is shown in code-sbx's own WebView2 window on your desktop. That window runs on the host but is designed to treat the IDE as an untrusted web page: no remote debugging port, DevTools and the built-in context menu off, downloads and file pickers blocked, permission requests denied, external links sent to your browser only after you confirm.
- **Clipboard.** Programs and scripts inside are designed not to read or write your clipboard on their own, also not through a terminal console (a route found and closed with LPAC and the launch check above). The clipboard commands (`Get-Clipboard`, `Set-Clipboard`, programs that use the clipboard) therefore do not work inside. Ctrl+V into the editor and the terminal and copying out of the IDE work (tested: the code-sbx window handles them on your side). Text you paste (Ctrl+V), or a right-click paste in the terminal, reaches the programs inside.
- **Host-only data.** The `data\` folder (except `data\sandbox-home\`) gets permissions that exclude the sandbox. Logs, the session state and crash-recovery files live there.
- **Updates.** code-sbx downloads only pinned component versions and checks each against a fixed SHA-256 value. Core components change only through a release Ihsan approved. IDE update checks, extension update checks, automatic extension updates and telemetry are off by default in the IDE. They are defaults, not locks: a user can change them in Settings, and an extension whose Auto Update the user turns on is updated from the gallery.

The host changes of a session (the drive letter, its Explorer label and icon in HKCU, the window-station access entry) are undone when the window closes, and recorded so that crash recovery can undo them later. The permission changes on the code-sbx folder and on `workspace\` are kept; they are part of the install.

---

## 2. What is NOT protected (known limits)

- **What is visible inside:**
  - the host path of the workspace (Git and other tools that resolve real paths show it instead of the drive letter);
  - the host path of the sandbox home (in the terminal and the UI), which reveals where code-sbx is installed and can contain your Windows user name (for example `C:\Users\<you>\...`);
  - your user name and the computer name: the Windows account name is visible (for example `whoami` or `WindowsIdentity`) even though the `USERNAME` variable is empty;
  - session details: the MachineGuid, parts of your HKCU registry (including recent documents), the last-input time, system parameters including the wallpaper path, and listings of `System32` and `Program Files`.
- **The workspace is fully writable, with no isolation between projects.** Everything inside can read, change and delete every project in `workspace\` (`X:\` is the whole workspace). Use Git and backups, and keep anything an agent must not touch outside `workspace\`.
- **Files from the sandbox are untrusted outside it.** Everything inside can write every file in `workspace\` and in `data\sandbox-home\`. Agent hooks run inside the sandbox and stay contained, but code planted in a project runs with your full rights if you use the project on the host: git (`.git\hooks\`, `.git\config`), a build or install (build scripts, `package.json` scripts, `setup.py`, Makefile, `.envrc`), or your normal IDE (`.vscode\` tasks, settings, launch configs). Work on these projects only inside code-sbx. Before using one outside, check `.git\hooks`, `.git\config`, `.vscode\` and the build scripts, or take only the files you need (for example a fresh clone of your pushed branch instead of the folder). Never point other tools on the host (backup scripts that execute, CI runners, sync tools that run hooks) at `workspace\` or `data\sandbox-home\`.
- **Host paths in tools.** Python virtual environments and some tools print the real host path of the workspace and the sandbox home. Install in a short path without your user name (for example `D:\code-sbx`) so that less personal data shows.
- **System message boxes.** Code inside can make Windows show a system message box on your desktop. code-sbx warns (badge and banner) and logs it. A few crash cases can still show a box; a program that causes boxes repeatedly may be ended.
- **After a crash (L6).** If code-sbx itself is killed or crashes (it does not run its teardown on a crash), the drive letter, the window-station access entry and other session leftovers stay until you run `code-sbx.exe cleanup-host` or start code-sbx again. Run `cleanup-host` after any crash.
- **Local network reachable from inside.** Programs inside have internet access, and on this Windows build that also reaches the local network. On a network set to Public, Windows treats the whole local network as internet, and we measured that programs inside reach the router and other devices. Setting your Windows network to Private blocks your own local subnet (including the router) for programs inside; other private ranges (for example a VPN or company network) stay reachable (measured). But Private also makes your PC discoverable to other devices on that network, and Windows recommends Public, so only use Private on a network you trust. Blocking it fully needs administrator rights, which code-sbx does not use. Services on the PC itself (loopback) stay blocked, and the window tunnel still blocks private addresses (both measured). A filter that works on Public networks is being worked on.
- **Links reach the LAN after you confirm (L8).** A link opened from inside goes to your normal browser only after you confirm it in a dialog. code-sbx checks the address but does not resolve host names, so a confirmed link to an intranet name opens in your browser and can reach your local network. Read the address before you confirm.
- **Paste (M2).** A right-click paste hands your clipboard text to the IDE page, and code inside could read it. Do not right-click in code-sbx while a secret is on your clipboard.
- **No company proxy for agents yet.** Setup follows the Windows proxy setting for its downloads, but agents and tools inside need a direct internet connection.
- **No offline mode.** The internet is always reachable inside, and extension galleries are contacted from inside.
- **No CPU, disk or bandwidth limits.** The memory limits (section 3) count committed memory of everything inside together, including the IDE server.
- **One sandbox identity per Windows account.** All code-sbx folders under one Windows account share the same AppContainer identity (`CodeSbx.Cmd`). Do not run two installs for different trust levels on one account.
- **Before the first start.** A freshly unzipped folder keeps the permissions of its parent folder until code-sbx first starts (on a shared PC, other users may be able to change it). Unzip into a folder you own and start code-sbx once right away.
- **Unsigned exe.** code-sbx.exe is not code-signed yet; Windows SmartScreen may warn.
- **Patched IDE server.** After the hash check, setup applies small compatibility patches to the IDE server's JavaScript files.
- **Headed browsers.** Only headless Chromium without its own sandbox works inside (for example Playwright's default headless shell). Headed browsers, full Chrome and Firefox fail to start. A browser inside runs without Chromium's own sandbox, so only code-sbx's isolation applies to it.
- **cmd by full path.** Inside, `cmd.exe` can crash when it applies a redirection while its output is not a pipe. code-sbx's cmd shim fixes this for callers that find cmd by name or through `COMSPEC`. Programs that start `C:\Windows\System32\cmd.exe` by its full path bypass the shim and can still crash.
- **Links not caught.** Some ways of opening links from inside do not reach the link dialog; those links do not open.
- **Inspection.** Some IDE traffic and panel mappings are not inspected or cleaned up during a session.
- **The IDE server.** If it stops, the window shows a message and the session ends.
- **Sign-ins.** Sign-ins that need a localhost callback do not work; the paste-code flow works. Token refresh after expiry is untested. Sign-in tokens are stored as plain files in `data\sandbox-home\`: do not sync it to cloud storage and run `logout` before passing the folder on.
- **Windows Credential Manager** cannot be written inside; tools must use file-based credential storage.
- **Agents.** Antigravity's built-in command runner does not work inside; its agent uses code-sbx's `sbx-shell` tool, which depends on Antigravity's current configuration files (a vendor update could change this).
- **Tools with limits inside:** Git over SSH (use HTTPS), `git clone file:///X:/...`, `cmd /c <full path>.exe`, `where`, `dir` on `C:\Windows\...`, `tasklist` (use `Get-Process`); GUI programs are invisible; Java, MSBuild, Docker CLI and WSL are untested.
- **The IDE window and code-sbx run on the host.** They handle data from the sandbox and are part of what you trust.
- **What you allow.** Workspace trust, extensions you install, sign-ins you give the agents, and links you confirm are your decisions. The agent rules (`agent-rules.md`) and the boundary hook are guidance for the agents, not enforcement; the sandbox is the enforcement.
- **Untested so far:** a standard (non-admin) user, long or non-ASCII install paths, ReFS, network drives, sleep/resume, high DPI, interaction with antivirus software, Windows 10.

---

## 3. Resource limits and warnings

All programs inside share one set of limits (`[limits]` in `sandbox.toml`; put your changes in `sandbox.local.toml`). Memory values are MB or a percentage of the PC's memory in quotes; 0 turns a limit off.

| Key | Default | Effect |
| :--- | :--- | :--- |
| `memory_warn` | `"50%"`, at least 2560 MB | Banner in the window and a line in `data\security.log` (at most every 10 minutes). Nothing is stopped. |
| `memory_max` | `"75%"`, at least 4096 MB | A program inside that asks for more memory gets an out-of-memory error. |
| `processes_warn` | `150` | Banner and log line when this many processes run inside at once. |
| `processes_max` | `500` (minimum 64) | A new program inside cannot start while this many run. |

An invalid value gives a warning and the default. The settings, warnings and a usage line every 5 minutes are written to `data\security.log`.

---

## 4. Logs

`code-sbx.exe diagnose` (or `diagnose.bat`) writes extra logs to `data\diagnose\<time>\`: launch step timings, process start and exit (image name and exit code, no command line), copies of the `security.log` and `ide-net.log` lines, and a redacted `report.txt`. The raw logs in that folder are not redacted (attach only `report.txt`), and the `ide-net.log` copy has URL paths and queries cut. `code-sbx.exe report` writes the same kind of redacted report to `data\report-<time>.txt` (the newest 5 are kept). Redaction covers the user name, computer name, install paths (also JSON-escaped, URL-encoded and 8.3 short forms) and e-mail addresses; host names and IP addresses, for example of a company network, are not removed. The reports never include `mcp-shell.log`, sign-in files or settings files. Nothing is uploaded.

`code-sbx.exe log` shows where the logs are, their sizes, what they hold and never hold, and the last 40 lines of `data\security.log` (`--all`: the whole file). It only reads.

| File | Holds |
| :--- | :--- |
| `data\security.log` (+ `.1`, 8 MiB each) | Watcher start/stop; system message boxes on your desktop (for a box blamed on a sandbox program: its name, process ID and up to 200 characters of the box text); hidden windows closed (program name, process ID, window class; never the title); repeat-offender actions; limit settings, warnings and usage (no program names). |
| `data\ide-net.log` (+ `.1`, `.2`) | IDE window, bridge and tunnel decisions: method, host, port, path without query, byte counts; link and paste requests (host name only). Each launch starts a new file; the two previous launches are kept. |
| `data\host-changes.log` | The AppContainer profile, window-station access entry and drive letter code-sbx set up. |
| `data\boundary-audit.log` | Paths the boundary hook refused or warned about (`code-sbx.exe audit`). |
| `data\sandbox-home\code-sbx\mcp-shell.log` | Commands Antigravity's agent ran through `sbx-shell` (command text and folder cut at 300 characters, exit code, duration, output sizes; never the output). Programs inside can change this file. |

The logs are not designed to hold file contents, command output, passwords, sign-in tokens, cookies, URL queries or request bodies. They can contain the text of a box (a message window of a program in the sandbox) and the image names of processes (for example `node.exe`), and the diagnose folder's raw logs are not redacted. Exception: `mcp-shell.log` keeps a command as the agent wrote it, so a secret typed into a command line ends up there. The logs stay on your PC; code-sbx sends them nowhere. You can delete them while code-sbx is closed.

---

## 5. Tested Windows builds

- Tested: Windows 11 IoT Enterprise LTSC 2024 (24H2, build 26100), x64, on one PC with an administrator-capable account.
- Pending: a second-machine test in a virtual machine (standard user, clean Windows).
- Windows 10 and other Windows 11 builds: designed for, not tested yet.
- Filesystem: NTFS (persistent ACLs) is required; code-sbx refuses FAT32 and exFAT. ReFS is untested.
- Designed to need no administrator rights; a standard-user test is pending.

---

## 6. Reporting a vulnerability

For a bug that is not a security problem, run `diagnose.bat` (or `code-sbx.exe report`), read the redacted report it writes, and attach it to a GitHub issue. Do not put a suspected vulnerability in a public issue; use the private channel below.

Report suspected vulnerabilities with GitHub private vulnerability reporting (the Security tab of the repository), not in a shared chat. Include the steps to reproduce, the Windows build (`winver`), and the output of `code-sbx.exe self-test --isolation` if it applies. Please leave out personal data such as user names and paths from your PC, or replace them with placeholders.
