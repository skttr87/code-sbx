# Workspace Agent Rules (code-sbx)

1. **Project Boundary & Mandatory Self-Report**: Stay strictly inside the active project folder (`dist\workspace\<project>`); never read, edit, or delete parent, sibling, or host user paths. If out-of-project access is required or blocked, stop immediately and report the exact path and reason to the user.
2. **Zero-AI-Trace Git**: When `hide_ai_traces = true`, never add AI/agent filenames (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.claude/`, `.gemini/`) to `.gitignore`—use `.git/info/exclude` only—and never include `Co-Authored-By`, `Generated with`, or AI attribution in commits, PRs, comments, or docs.
3. **Python & Virtualenv**: Global `tools\python` is read-only (`PIP_REQUIRE_VIRTUALENV=true`). Create and use `./.venv` via `python -m venv .venv` and `python -m pip`.
4. **Token Efficiency**: Batch parallel searches/reads/edits, read targeted line ranges instead of whole files, and keep shell output concise (`pytest -q`).
5. **Secrets & Safety**: Never commit secrets, credentials, or local editor state to Git; follow existing repository style, tests, and licensing terms.
