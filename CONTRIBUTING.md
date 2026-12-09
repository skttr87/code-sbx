# Contributing to code-sbx

Thank you for your interest in code-sbx.

## Licence and contributions

code-sbx is licensed under the Fair Core License, Version 1.0, ALv2 Future License (FCL-1.0-ALv2); see [LICENSE](LICENSE) and [NOTICE](NOTICE).

- **Issues and bug reports are welcome**, including "works / does not work on my Windows" reports and documentation corrections described in an issue.
- **Code contributions are not accepted at this time.** Please do not open pull requests; they will be closed without review. If you found a fix, describe it in an issue instead.

## Build and verify

- Windows 10 or 11 x64.
- Rust 1.100.1 with the **x86_64-pc-windows-gnu** toolchain. The build links `code-sbx.exe` with `rust-lld` through the gnu driver and a gnu resource object (see `build.rs`), so an msvc toolchain does not work. In this repository the pinned toolchain lives in `.toolchain\`, and the scripts set `RUSTUP_HOME`, `CARGO_HOME` and `TEMP`/`TMP` to folders inside the project.
- Python only for the packaging scripts, from the project's own virtual environment (`.venv\Scripts\python.exe`).

To build and check your own copy:

```powershell
powershell -NoProfile -File .\scripts\verify.ps1          # check + library tests (default, -Lib)
powershell -NoProfile -File .\scripts\verify.ps1 -Test m009_final_review   # one integration test file
powershell -NoProfile -File .\scripts\verify.ps1 -Full    # check + all tests + clippy
.\.venv\Scripts\python.exe scripts\package.py             # release package and compliance guard
```

Some tests create a real sandbox session on the host; run them with no other code-sbx session open. `package.py` must print `OK`.

## CI

GitHub Actions (`.github\workflows\`) runs on a Windows runner with the same pinned windows-gnu toolchain, installed through rustup.

- **On every push to `main` and every pull request** (`ci.yml`): debug and release build, the library tests and `m009_final_review` (`verify.ps1 -Ci`), the AppContainer and ACL tests (`m002_sandbox_core`, `m003_shim_and_control`), clippy, `cargo deny check` (`deny.toml`) and the package guard (`package.py`). Tests that need local caches or the project `.venv` run only locally.
- The real-session and window tests (`m008_session_properties` and the ignored host tests) run locally, not in CI: they need an interactive logon session, which the runner does not have.
- **On a tag `v*`** (`release.yml`): the tag must equal `v` + the `Cargo.toml` version; then the same checks, the release zip, `SHA256SUMS`, a build provenance attestation (only once the repository is public; GitHub offers none for user-owned private repositories, so verify with `SHA256SUMS` until then), and a **draft** GitHub release. CI never publishes a release and holds no signing keys; publishing is a manual step.

## Rules for changes

- Keep `LICENSE` verbatim and keep the `NOTICE` and `THIRD_PARTY_NOTICES.txt` attributions.
- Do not bundle third-party binaries in the release; upstream components are downloaded at runtime and pinned by SHA-256. A new pin needs a matching entry in `THIRD_PARTY_NOTICES.txt`.
- Do not add extensions that are installed automatically.
- **No absolute security claims** in documentation, code comments or CLI text. Write "designed to", "blocks ... in our tests" or "best effort", and name only the Windows builds that were actually tested. `package.py` rejects every phrase in its claims list (`FORBIDDEN_CLAIMS_RE` in `scripts\package.py`).
- Do not put personal data (e-mail addresses, user names, real host paths) in code, tests, logs or docs; use placeholders such as `C:\Users\<you>`.

## Reporting security problems

Do not open a public issue for a vulnerability; see [SECURITY.md](SECURITY.md).
