# Security Policy

> **DISCLAIMER:** Best-effort user-mode sandbox. Not a virtual machine. Provided as is, without warranty. You are responsible for your data and backups.

---

## 1. Threat Model (Tier-2-Only Mode)

`code-sbx` is designed to reduce the risk of accidental or untrusted command execution reaching your host profile and credentials:

| Layer | What it IS | What it is NOT |
| :--- | :--- | :--- |
| **Tier 1** (VSCodium UI) | **Guard rail & launcher**: runs VSCodium with a sanitized environment (`env_block`), Workspace Trust enabled, `task.allowAutomaticTasks = "off"`, `core.hooksPath` locked to an empty read-only directory, and the `check-boundary` hook. | **Not an OS security boundary.** Tier 1 runs under your standard user token and can read user-accessible host files, DPAPI keys, or network endpoints if an in-process extension or unsandboxed host action accesses them directly. |
| **Tier 2** (`CodeSbx.Cmd` AppContainer) | **The real OS security boundary** for shell, build, Python, Git, and agent commands spawned through `sandbox-shell.exe` and `sandbox-bash.exe`. Uses Windows AppContainer (`CodeSbx.Cmd`), `CommandJob` UI limits (`UILIMIT_READCLIPBOARD`, `UILIMIT_WRITECLIPBOARD`, `UILIMIT_GLOBALATOMS`), `ParentJob` (`KILL_ON_JOB_CLOSE`), Low Mandatory Integrity on `workspace\` and `sandbox-data\`, and `PrivateHost` DACLs on `data\` (omitting `CodeSbx.Cmd` and `ALL APPLICATION PACKAGES`). | Not a virtual machine or hypervisor; OS kernel or AppContainer escapes are out of scope. |

### Known Tier-2 -> Tier-1 Escalation Paths
- **Trusting a workspace:** Trusting a folder in VSCodium permits Tier-1 extensions and editor features to execute files inside `dist\workspace\` (e.g., `.venv\Scripts\python.exe`).
- **Untrusted `.git/config`:** Opening a cloned repository in Tier 1 can expose Tier-1 Git UI integrations to repository-local `.git/config` settings (such as `fsmonitor` or custom helpers). Inspect untrusted repositories before trusting or opening them.
- **In-process tools:** Tools that run in-process inside Tier 1 (or bypass the sandboxed terminal shims) are not redirected into Tier 2.

---

## 2. 3-Layer Project Boundary Guard Scope

The Project Boundary Guard (`check-boundary`, `shim.rs`, and OS ACLs) operates as three complementary layers:
1. **Advisory rules (`agent-rules.md`):** Instructs AI assistants to stay inside the active project folder. Advisory only—not an enforcement mechanism.
2. **Pre-tool hook (`code-sbx.exe check-boundary`):** Inspects `PreToolUse` / `BeforeTool` JSON payloads and blocks/logs out-of-project file paths to `sandbox-data\boundary-audit.log`.
3. **Shim & OS AppContainer ACLs:** Shims clamp `CWD` inside `dist\workspace\`, reject escaping reparse points/junctions (`FILE_FLAG_OPEN_REPARSE_POINT`), and execute commands inside `CodeSbx.Cmd` where NTFS/ReFS ACLs deny read/write access to `dist\data\` and host user directories.

This is a user-mode + NTFS/ReFS ACL boundary, **not** a kernel filesystem minifilter or syscall driver.

---

## 3. Plaintext Token Warning (`dist\data\`)

`dist\data\` stores unencrypted session tokens and editor state (for example, `.claude\.credentials.json`).
- **Do not** sync `dist\data\` to cloud storage (OneDrive, Google Drive, Dropbox).
- **Do not** leave `dist\data\` on unencrypted removable USB drives.
- Run `code-sbx.exe logout` to wipe `dist\data\` credentials before moving or discarding a portable installation.

---

## 4. Shared Responsibility Boundary

You remain responsible for:
- Reviewing untrusted repositories before granting Workspace Trust.
- Any third-party extensions you install via Open VSX.
- Any drop-in binaries placed in `dist\tools\`, custom `sandbox.local.toml` / `[env]` overrides, or modified forks.
- Reviewing AI-generated code and commands (`agent-rules.md` is advisory only).

---

## 5. System Requirements & Supported Windows Builds

- **Filesystem:** **NTFS** or **ReFS** (`FILE_PERSISTENT_ACLS` required). `code-sbx` fails closed on FAT32/exFAT volumes.
- **Operating System:** Windows 10 (1809+) and Windows 11 x64 (tested on **Windows 11 24H2, Build 26100**).
- **Privileges:** Standard non-admin user account (no Administrator elevation required).

---

## 6. Reporting a Vulnerability

Please report suspected security vulnerabilities privately to the maintainer (**Ihsan**) via GitHub Security Advisories (or direct maintainer contact) rather than opening a public issue. Include steps to reproduce, the Windows build number (`winver`), and `code-sbx.exe self-test` output if applicable.
