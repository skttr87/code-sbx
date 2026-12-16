;; code-sbx agent environment facts: the single source (M010 Step 7b), rendered at every launch by src\agent_env.rs.
;; Lines starting with ";;" are notes for maintainers and are never written.
;; "@claude " = only in Claude Code's file (sandbox-home\.claude\rules\code-sbx.md, no frontmatter).
;; "@cline " = only in Cline's file (sandbox-home\.cline\rules\code-sbx.md, same marker line as Claude's). Cline gets the
;;           untagged lines; not the @claude scratchpad/Read line and not the @gemini sbx-shell rule.
;; "@gemini " = only in the Antigravity / Gemini CLI block in sandbox-home\.gemini\GEMINI.md (no HTML comments there:
;;             Gemini CLI sends them to the model; the block markers are added by the code).
;; Other lines go to all three. {DRIVE} = the workspace drive letter (no colon); {SBX_SHELL_RULE} = mcp_seed::RULE_TEXT.
;; Budget (unit test): at most 20 rendered lines and 2,000 bytes per agent (Claude, Gemini, Cline). Every line must prevent an observed mistake.
@claude <!-- code-sbx:env v1 — generated at each launch; edits are overwritten -->
@cline <!-- code-sbx:env v1 — generated at each launch; edits are overwritten -->
# code-sbx sandbox environment
@gemini - {SBX_SHELL_RULE}
- Your workspace is {DRIVE}:\ in a non-admin Windows sandbox. Git output may show the real folder path; that is expected.
- Work in {DRIVE}:\ and your home folder. "Access is denied" elsewhere is an expected boundary, not a permission problem to fix: ask the user to copy needed files into {DRIVE}:\.
@claude - If Read refuses a file in your scratchpad or temp folder, write or copy it into {DRIVE}:\ first.
- Prefer PowerShell. In cmd, full C:\ or D:\ paths and `where` fail: use PowerShell, {DRIVE}:\ paths or bare command names.
- HTTPS internet works. On Public networks programs reach it through code-sbx's proxy (HTTPS_PROXY), which refuses local network addresses; on Private/Domain networks other private ranges can stay reachable for programs that ignore the proxy. The user's localhost services are not reachable. ssh does not start: use HTTPS git remotes.
- No Windows Credential Manager: keep tokens in files or environment variables. Open login or web URLs with Python `webbrowser` or $env:BROWSER (the user confirms); `start` and Start-Process open nothing.
- GUI programs run invisibly and are closed. Code cannot read the clipboard: ask the user to paste with Ctrl+V.
- Python 3.12 is `python` (`py` runs the same Python, no other versions); the venv warning "location may have moved" is harmless.
- Install tools per project (pip goes in a venv). Node 24, npm 12 and npx are on PATH; npm 12 skips dependency install scripts unless approved (`npm install-scripts approve`); pnpm does not work. Admin installers, Windows services, symlinks, junctions, WSL and Docker are unavailable.
- PowerShell 5.1: write text files with `-Encoding utf8`; run scripts with `-ExecutionPolicy Bypass`.
