# <img src="branding/icon.svg" width="40" height="40" alt="" align="top"> code-sbx

[![Latest release](https://img.shields.io/github/v/release/skttr87/code-sbx)](https://github.com/skttr87/code-sbx/releases/latest)
[![Licence: FCL-1.0-ALv2](https://img.shields.io/badge/licence-FCL--1.0--ALv2-blue)](LICENSE)
[![Platform: Windows 11 x64](https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4)](#get-started)
[![CI](https://github.com/skttr87/code-sbx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/skttr87/code-sbx/actions/workflows/ci.yml)

**Give AI agents room to work, not your whole PC.**<br>
*A code editor for Windows that keeps AI agents inside your project folder. No virtual machine, no admin rights.*

Source-available under [FCL-1.0-ALv2](LICENSE). Created by Ihsan.

[Get started](#get-started) | [Your first project](#your-first-project) | [Good to know](#good-to-know) | [If something goes wrong](#if-something-goes-wrong) | [Known limits](#known-limits) | [Full guide](https://github.com/skttr87/code-sbx/blob/main/docs/GUIDE.md)

![code-sbx demo: inside the sandbox, listing C:\Users and writing to C:\ are refused; example.com answers 200 and the private address 10.0.0.1 is refused by the proxy](branding/demo.gif)


## What it does

code-sbx opens a code editor (based on VSCodium, the community build of VS Code) inside a locked room on your PC, a *sandbox*. AI agents such as Claude Code, Antigravity or Cline, the terminal, Git and Python all run in that room. They can work on your project, and the room is designed to keep them away from:

- your other files and drives,
- your screen and your clipboard,
- other devices on your network.


> [!WARNING]
> code-sbx lowers the risk; it cannot guarantee to protect your PC or your data. Agents can still change or delete anything in your project. Use Git, keep backups, and don't keep secrets in your projects. See [Known limits](#known-limits).


## Why I built code-sbx

Lately, AI coding agents seem to make more unpredictable, sometimes hallucinated decisions. Maybe it's just what I see, maybe it's happening everywhere. My projects share a drive with my personal files, and I didn't want to give up near-native speed by working inside a VM. So I built code-sbx: the agent gets my project, not my whole PC.

**A real example (December 2026).** While I was building code-sbx, an AI agent ran a test program directly on my PC, outside any sandbox. The program asked Windows to sign in as my user with a made-up password. Seconds later Windows created new encryption keys for my account. Afterwards, two apps that lock their data with those keys could no longer open it: my messaging app lost its desktop database, and my browser lost its saved passwords and extensions. The timing points to that test; the exact Windows mechanism isn't confirmed. code-sbx itself never makes such calls. I haven't tested whether the sandbox would have blocked this particular call, but it's the kind of surprise I'd rather have happen inside a locked room than on my whole PC. Since then, agents working on this project are blocked from calling sign-in and credential functions, and experiments that need them run only in a throwaway VM.


## Get started

Requirements: Windows 11, or Windows 10 (designed for, not tested yet). No administrator password needed.

1. Download & Unzip: Get the [latest release](https://github.com/skttr87/code-sbx/releases/latest) and unzip it to a folder outside your C: drive (for example, D:\code-sbx).
2. First-Time Setup: Double-click `setup.bat`, type `y`, and press Enter to download the required tools (~460 MB). Close the window once it finishes.
3. Launch: Double-click `code-sbx.exe` to open the editor.
4. Update later: close code-sbx and double-click `updater.bat`. It asks before it changes anything and keeps your projects, settings and sign-ins. Coming from v0.1.5 or older: unzip the new release over your folder and run `setup.bat` again.

> [!NOTE]
> code-sbx is not code-signed yet. If Windows SmartScreen warns you, click **More info**, then **Run anyway**.


## Your first project

- Your projects live in the `workspace` folder next to `code-sbx.exe`. Inside the editor, that folder is drive `X:`.
- **New project:** make a folder in `workspace`.
- **Existing project:** **copy** it into `workspace` (don't cut and paste it: a moved folder keeps old permissions the sandbox can't use), or `git clone` it there.
- In the editor, choose **File > Open Folder** and pick your project. Next time, code-sbx opens it again by itself.
- **Add an AI agent:** open the Extensions view, install Claude Code, Antigravity or Cline, and sign in. A sign-in page opens in your normal browser (code-sbx asks first); copy the code it shows back into the editor.


## Good to know

- **One window at a time.** Closing the window stops everything inside.
- **Paste with Ctrl+V.** Right-click Paste doesn't work in most places. Programs inside can't read your clipboard, but they can see what you paste in.
- **Git:** use `https://` links. `git@` (SSH) links don't work.
- **Search:** `rg` (ripgrep) is available in the terminal for fast code search, and Claude Code uses the same `rg` for its own searches (code-sbx sets `USE_BUILTIN_RIPGREP=0`). To switch Claude Code back to its built-in ripgrep, see the [full guide](https://github.com/skttr87/code-sbx/blob/main/docs/GUIDE.md#terminal-and-tools).
- **Python:** install packages in a virtual environment. In the editor's terminal:
  ```powershell
  python -m venv .venv
  .venv\Scripts\Activate.ps1
  pip install <package>
  ```
- **Node.js and npm:** `node`, `npm` and `npx` work in the terminal and for agents. npm keeps its cache in a hidden `.npm` folder on the workspace drive. pnpm does not work inside.
- **Local AI models (Ollama)** have to run inside code-sbx; see the [full guide](https://github.com/skttr87/code-sbx/blob/main/docs/GUIDE.md#local-ai-models-ollama).
- **Projects made inside stay inside.** Files an agent wrote (for example Git hooks or build scripts) can run code if you open the project outside code-sbx. Take your work out with `git push`, or copy only the files you need.


## If something goes wrong

| What you see | What to do |
| :--- | :--- |
| "code-sbx is already running in this session" | Close the other code-sbx window, then start again. |
| "code-sbx couldn't start. Restarting Windows usually fixes this." | Press **Try again**, or restart Windows. |
| "code-sbx did not open because a safety check did not pass." | Restart Windows. If it happens again, press **Details**, then **Write report**, and [report it](#reporting-a-bug). |
| Setup stops right away | Run `setup.bat` again and type `y` before Enter. |
| A copied-in project doesn't open or shows "Access is denied" | You probably moved it. Copy it again under a new name. |
| A website or a device on your network is refused | Expected on Public networks; see [Network](https://github.com/skttr87/code-sbx/blob/main/docs/GUIDE.md#network). |
| The Antigravity panel says "Couldn't load this view" with "spawn EPERM" | Update to code-sbx v0.1.5 or newer. |
| Nothing happens at all | Open PowerShell in the code-sbx folder, run `.\code-sbx.exe report`, and [report it](#reporting-a-bug). |

After a crash or power loss there is nothing to do: the next start cleans up by itself.


## Known limits

code-sbx is a preview, tested so far on two PCs (Windows 11 24H2 and 25H2). Bugs are expected.

- It is not a virtual machine: it shares Windows with your PC.
- Programs inside can see your Windows user name, your computer name and some Windows settings.
- On Private or company networks, programs inside reach the internet directly, and some private addresses (for example through a VPN) stay reachable.
- All projects in `workspace` can see each other.
- Company proxies are not supported for tools inside.

All limits: [full guide](https://github.com/skttr87/code-sbx/blob/main/docs/GUIDE.md#known-limits) and [SECURITY.md](SECURITY.md). Provided as is, without warranty.


## Reporting a bug

1. Double-click `diagnose.bat`, do what went wrong, then close the window.
2. code-sbx opens `report.txt` in Notepad. Your user name, computer name and paths are replaced, but network names and IP addresses stay, so read it first.
3. Attach only `report.txt` to a new [GitHub issue](https://github.com/skttr87/code-sbx/issues). Nothing is uploaded automatically.

Suspected security problems: report them privately (see [SECURITY.md](SECURITY.md)), not in a public issue.


## Privacy

code-sbx sends no usage data. Its own downloads are the setup files from GitHub and NuGet, each checked against a fixed fingerprint (SHA-256). Logs stay on your PC.


## More

The [full guide](https://github.com/skttr87/code-sbx/blob/main/docs/GUIDE.md) has the details: all commands, settings, network, Ollama, folders and logs, what code-sbx changes on your PC, performance numbers, and every known limit.


## Licence

code-sbx is licensed under the Fair Core License, Version 1.0, ALv2 Future License (FCL-1.0-ALv2). In plain words:

- You may use, copy and change code-sbx for free, including at work, inside your company.
- You may not use it to offer a competing commercial product or service (one that substitutes for code-sbx or offers the same or similar functionality).
- Two years after each version is released, that version also becomes available under the Apache License 2.0.

This summary is not the licence. The [LICENSE](LICENSE) file is the binding text; [NOTICE](NOTICE) has the copyright and trademark notes.


## Forks and branding

All rights to the code-sbx name, logo, icon, and Ihsan branding are reserved and excluded from the FCL-1.0-ALv2 licence. Any permitted redistribution of a modified version must remove this branding by replacing `product_name`, `company_name`, and `icon.ico` in `branding\brand.toml` and rebuilding from source, so it cannot be confused with an official release.


## Third-party software

code-sbx is an independent project by Ihsan and is not affiliated with, sponsored or endorsed by Anthropic, Google, Microsoft or the VSCodium project. code-sbx installs no extensions. Extensions you install from Open VSX (including the Claude Code and Antigravity agents) are used under their publishers' own terms. See [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).


Claude and Claude Code are trademarks of Anthropic, PBC. Google Antigravity is a trademark of Google LLC. Visual Studio Code is a trademark of Microsoft Corporation. VSCodium is a community project.
