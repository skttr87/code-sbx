# code-sbx

<p align="left">
  <img src="branding/icon.svg" width="80" height="80" alt="code-sbx icon" />
</p>

**Windows sandbox launcher and portable workspace manager for VSCodium.**  
Created by Ihsan · Licensed under the [Fair Core License, Version 1.0, ALv2 Future License (FCL-1.0-ALv2)](LICENSE).

> **DISCLAIMER:** Best-effort user-mode sandbox. Not a virtual machine. Provided as is, without warranty. You are responsible for your data and backups.

---

## Quick Start

1. **First-time setup** (downloads and SHA-256-verifies VSCodium, CPython 3.12, MinGit, and ripgrep from upstream):
   ```powershell
   .\code-sbx.exe setup
   ```
   Pass `--accept-host-changes` to consent non-interactively to registering the per-user `CodeSbx.Cmd` AppContainer profile in `HKCU` (logged in `data\host-changes.log`, reversible via `cleanup-host`).
2. **Launch VSCodium with a workspace folder** (under `workspace\`):
   ```powershell
   .\code-sbx.exe my-project
   ```
3. **Verify the sandbox**:
   ```powershell
   .\code-sbx.exe self-test
   ```
4. **Sign out / clean up**:
   - Wipe portable session data (`dist\data\`): `.\code-sbx.exe logout`
   - Remove the `HKCU` AppContainer profile: `.\code-sbx.exe cleanup-host`

---

## Threat Model Summary (Tier-2-Only Mode)

`code-sbx` separates the editor UI from command execution:

| Layer | What it IS | What it is NOT |
| :--- | :--- | :--- |
| **Tier 1** (VSCodium UI) | Runs with a sanitized environment block, Workspace Trust enabled, `task.allowAutomaticTasks = "off"`, `core.hooksPath` locked to an empty directory, and the `check-boundary` hook. | **Not an OS sandbox.** VSCodium and in-process extensions/tools run under your normal user token and can read user-accessible files if invoked directly. |
| **Tier 2** (`CodeSbx.Cmd` AppContainer) | **The real OS security boundary** for terminal shells (`sandbox-shell.exe`, `sandbox-bash.exe`), build tools, Python, Git, and agent shell commands. Enforces AppContainer SID isolation, Low Mandatory Integrity on `workspace\` / `sandbox-data\`, `PrivateHost` ACLs on `data\`, and `CommandJob` clipboard/UI limits. | Not a virtual machine or kernel hypervisor; kernel or AppContainer escapes are out of scope. |

See [SECURITY.md](SECURITY.md) for full details.

---

## Important Security & Data Warnings

- **Trusting a workspace:** VSCodium's Workspace Trust is enabled by default. **Trusting a workspace lets Tier-1 tools execute code inside it** (for example, `.venv\Scripts\python.exe`, tasks, or workspace extensions). Only trust repositories you intend to run.
- **Plaintext tokens in `dist\data\`:** Session credentials and settings stored under `dist\data\` (such as `.claude\.credentials.json` or editor state) are stored unencrypted on disk. **Do not sync `dist\data\` to cloud drives** or leave it on unencrypted USB sticks. Run `.\code-sbx.exe logout` before moving or discarding a portable drive.
- **Shared Responsibility boundary:** `agent-rules.md` is advisory-only guidance for AI assistants, not an enforcement boundary; AI-generated output and commands must be reviewed by you. User-added extensions, drop-in tools placed in `dist\tools\`, custom `sandbox.local.toml` / `[env]` overrides, and modified forks run at your sole risk.

---

## Privacy & Telemetry

`code-sbx` **collects no data**. Telemetry and crash reporting are disabled in seeded editor configuration, and the updater/downloader performs no analytics or tracking.

---

## Fork & Branding Policy (FCL-1.0-ALv2)

The name `code-sbx`, its logo/icon, and the `Ihsan` branding are not licensed under FCL-1.0-ALv2. As far as the licence permits, redistributed modified builds must replace `product_name`, `company_name`, and `icon.ico` in `branding\brand.toml` (and rebuild) so they are not represented as official releases.

---

## Non-Affiliation & Upstream Components

`code-sbx` is an independent project and is not affiliated with or endorsed by Microsoft, Anthropic, Google, or the VSCodium project.

- `code-sbx` ships **zero** third-party extensions (`dist\data\extensions\` starts empty) and leaves VSCodium's stock **Open VSX** configuration intact. Any extensions you install are governed by their publishers' own terms.
- Runtime components (**VSCodium** [MIT], **python-build-standalone** [PSF], **MinGit / Git for Windows** [GNU GPLv2], and **ripgrep** [MIT / Unlicense]) are downloaded at runtime from upstream and verified by pinned SHA-256 checksums—never bundled in `code-sbx` release archives.
- Any AI models or third-party services you connect to remain governed by their respective upstream licences and terms.
