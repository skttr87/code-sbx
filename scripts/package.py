"""Release packaging and compliance guard for code-sbx."""
import argparse
import fnmatch
import hashlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ZIP_ROOT_DIR = "code-sbx"
# The release contains code-sbx.exe plus docs, branding and config only. Everything the IDE needs
# (VSCodium server, Node, Python, Git, WebView2 loader) is downloaded by `setup` at runtime.
ALLOWED_EXE = "code-sbx.exe"
FORBIDDEN_DIRS = {"app", "tools", "data", "sandbox-data"}
FORBIDDEN_FILE_PATTERNS = [
    "sandbox.local.toml",
    "*.credentials.json",
    ".credentials.json",
    "oauth_creds.json",
    "boundary-audit.log",
    "host-changes.log",
    "*.vscdb",
    "*.vscdb-*",
]
FORBIDDEN_CLAIMS_RE = re.compile(
    r"(100\s*%|impossible|guaranteed|zero\s+leakage|cannot\s+escape|fully\s+secure)",
    re.IGNORECASE,
)
LICENSE_HEADER = "# Fair Core License, Version 1.0, ALv2 Future License"
LICENSE_ID = "FCL-1.0-ALv2"
APACHE_FULL_TEXT_MARKER = "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION"
APACHE_NAME_RE = re.compile(r"Apache\s+License,\s+Version\s+2\.0", re.IGNORECASE)
FUTURE_GRANT_HEADING = "## Grant of Future License"
# SHA-256 of the official FCL-1.0-ALv2 text (CRLF normalised to LF) with only the year and
# licensor placeholders filled in. This hash changes only when Ihsan approves a new licence text.
LICENSE_SHA256 = "9fe5c524c325d9bc247c3b68bea7fcf3bc8ba495ea2706c97ed86d4b4d3d2529"
APACHE_EXEMPT_DOCS = {"THIRD_PARTY_NOTICES.txt"}
DOC_FILES = [
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES.txt",
    "agent-rules.md",
    "sandbox.toml",
]
REQUIRED_RELEASE_FILES = [
    "code-sbx.exe",
    "setup.bat",
    "diagnose.bat",
    "sandbox.toml",
    "agent-rules.md",
    "branding/brand.toml",
    "branding/icon.ico",
    "branding/icon.svg",
    "README.md",
    "SECURITY.md",
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES.txt",
]
# Exact allow-list: every staged file must be listed, and the only allowed directory is branding/.
ALLOWED_RELEASE_FILES = set(REQUIRED_RELEASE_FILES)
ALLOWED_RELEASE_DIRS = {"branding"}


def check_allow_list(rel_paths: list[str], stage_dir: Path | None = None) -> list[str]:
    errors: list[str] = []
    for raw in rel_paths:
        norm = raw.replace("\\", "/").strip("/")
        if not norm:
            continue
        is_dir = stage_dir is not None and (stage_dir / norm).is_dir()
        if is_dir:
            if norm not in ALLOWED_RELEASE_DIRS:
                errors.append(f"path not on the release allow-list: `{norm}/`")
        elif norm not in ALLOWED_RELEASE_FILES:
            errors.append(f"path not on the release allow-list: `{norm}`")
    return errors


def read_text_normalised(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")


def check_license(text: str) -> list[str]:
    errors: list[str] = []
    norm = text.replace("\r\n", "\n")
    if not norm.startswith(LICENSE_HEADER):
        errors.append(f"LICENSE must start with `{LICENSE_HEADER}`")
    if LICENSE_ID not in norm:
        errors.append(f"LICENSE must contain `{LICENSE_ID}`")
    if "${" in norm:
        errors.append("LICENSE contains an unfilled `${` placeholder")
    if APACHE_FULL_TEXT_MARKER in norm:
        errors.append("LICENSE contains the Apache full text; code-sbx is FCL-1.0-ALv2")
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    if digest != LICENSE_SHA256:
        errors.append(f"LICENSE text does not match the approved SHA-256 (got {digest})")
    return errors


def check_notice(text: str) -> list[str]:
    if LICENSE_ID not in text:
        return [f"NOTICE must contain `{LICENSE_ID}`"]
    return []


def strip_future_grant(text: str) -> str:
    idx = text.find(FUTURE_GRANT_HEADING)
    return text if idx < 0 else text[:idx]


def check_apache_text(label: str, text: str) -> list[str]:
    errors: list[str] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if APACHE_NAME_RE.search(line):
            errors.append(f"`Apache License, Version 2.0` in {label}:{line_no}")
    return errors


def check_forbidden_paths(rel_paths: list[str]) -> list[str]:
    errors: list[str] = []
    for raw in rel_paths:
        norm = raw.replace("\\", "/").strip("/")
        if not norm:
            continue
        parts = norm.split("/")
        top = parts[0].lower()
        if top in FORBIDDEN_DIRS:
            errors.append(f"forbidden runtime/data directory entry: `{norm}`")
            continue
        if top == "workspace" and len(parts) > 1:
            errors.append(f"non-empty workspace entry: `{norm}`")
            continue
        name = parts[-1].lower()
        if name.endswith(".exe") and name != ALLOWED_EXE:
            errors.append(f"forbidden executable `{norm}` (the release holds only `{ALLOWED_EXE}`)")
            continue
        for pat in FORBIDDEN_FILE_PATTERNS:
            if fnmatch.fnmatch(name, pat.lower()):
                errors.append(f"forbidden file `{norm}` matches `{pat}`")
                break
    return errors


def check_text_claims(label: str, text: str) -> list[str]:
    errors: list[str] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        m = FORBIDDEN_CLAIMS_RE.search(line)
        if m:
            errors.append(
                f"forbidden absolute claim `{m.group(0)}` in {label}:{line_no}"
            )
    return errors


def collect_stage_rel_paths(stage_dir: Path) -> list[str]:
    rels: list[str] = []
    for p in stage_dir.rglob("*"):
        rels.append(p.relative_to(stage_dir).as_posix())
    return rels


def stage_clean_release(repo_root: Path, stage_dir: Path) -> None:
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    release_dir = repo_root / "target" / "release"
    for exe in ("code-sbx.exe",):
        src = release_dir / exe
        if not src.is_file():
            raise FileNotFoundError(f"missing release binary `{src}`; run cargo build --release")
        shutil.copy2(src, stage_dir / exe)

    shutil.copy2(repo_root / "assets" / "sandbox.toml", stage_dir / "sandbox.toml")
    shutil.copy2(repo_root / "assets" / "agent-rules.md", stage_dir / "agent-rules.md")
    shutil.copy2(repo_root / "assets" / "README.md", stage_dir / "README.md")
    shutil.copy2(repo_root / "assets" / "setup.bat", stage_dir / "setup.bat")
    shutil.copy2(repo_root / "assets" / "diagnose.bat", stage_dir / "diagnose.bat")

    brand_dst = stage_dir / "branding"
    brand_dst.mkdir(parents=True, exist_ok=True)
    shutil.copy2(repo_root / "branding" / "brand.toml", brand_dst / "brand.toml")
    shutil.copy2(repo_root / "branding" / "icon.ico", brand_dst / "icon.ico")
    shutil.copy2(repo_root / "branding" / "icon.svg", brand_dst / "icon.svg")

    for doc in ("SECURITY.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"):
        shutil.copy2(repo_root / doc, stage_dir / doc)


def check_readme_sync(repo_root: Path) -> list[str]:
    root_readme = repo_root / "README.md"
    asset_readme = repo_root / "assets" / "README.md"
    if not root_readme.is_file() or not asset_readme.is_file():
        return ["README.md and assets\\README.md must both exist; copy assets\\README.md to README.md"]
    if root_readme.read_bytes() != asset_readme.read_bytes():
        return ["README.md and assets\\README.md differ; copy assets\\README.md to README.md"]
    return []


def verify_stage_and_docs(repo_root: Path, stage_dir: Path, check_cli_help: bool) -> list[str]:
    errors: list[str] = []
    errors.extend(check_readme_sync(repo_root))
    rel_paths = collect_stage_rel_paths(stage_dir)
    errors.extend(check_forbidden_paths(rel_paths))
    errors.extend(check_allow_list(rel_paths, stage_dir))

    for req in REQUIRED_RELEASE_FILES:
        if not (stage_dir / req).is_file():
            errors.append(f"missing required release file: `{req}`")

    lic = stage_dir / "LICENSE"
    if lic.is_file():
        errors.extend(check_license(read_text_normalised(lic)))
    notice = stage_dir / "NOTICE"
    if notice.is_file():
        errors.extend(check_notice(read_text_normalised(notice)))

    for p in sorted(stage_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() in (".exe", ".ico"):
            continue
        rel = p.relative_to(stage_dir).as_posix()
        if rel in APACHE_EXEMPT_DOCS:
            continue
        data = p.read_bytes()
        if b"\x00" in data:
            continue
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
        if rel == "LICENSE":
            text = strip_future_grant(text)
        errors.extend(check_apache_text(rel, text))

    for doc in DOC_FILES:
        candidates = [stage_dir / doc]
        if doc == "CONTRIBUTING.md" and (repo_root / doc).is_file():
            candidates.append(repo_root / doc)
        for cand in candidates:
            if cand.is_file():
                text = cand.read_text(encoding="utf-8", errors="replace")
                errors.extend(check_text_claims(str(cand), text))

    if check_cli_help:
        cli_checks = [
            ("code-sbx.exe", "--help"),
            ("code-sbx.exe", "about"),
        ]
        for bin_name, subcmd in cli_checks:
            exe = stage_dir / bin_name
            if exe.is_file():
                proc = subprocess.run(
                    [str(exe), subcmd],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
                errors.extend(check_text_claims(f"{bin_name} {subcmd}", combined))
                errors.extend(check_apache_text(f"{bin_name} {subcmd}", combined))

    return errors


def build_and_verify_zip(stage_dir: Path, out_zip: Path) -> list[str]:
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(stage_dir.rglob("*")):
            if p.is_file():
                rel = p.relative_to(stage_dir).as_posix()
                zf.write(p, f"{ZIP_ROOT_DIR}/{rel}")

    errors: list[str] = []
    stripped_names: list[str] = []
    prefix = f"{ZIP_ROOT_DIR}/"
    with zipfile.ZipFile(out_zip, "r") as zf:
        for name in zf.namelist():
            norm = name.replace("\\", "/")
            if not norm.startswith(prefix):
                errors.append(f"zip entry `{name}` is not nested under `{prefix}`")
            else:
                inner = norm[len(prefix) :]
                if inner:
                    stripped_names.append(inner)
    errors.extend(check_forbidden_paths(stripped_names))
    errors.extend(check_allow_list([n for n in stripped_names if not n.endswith("/")]))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Package and verify code-sbx release zip.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
    )
    parser.add_argument(
        "--stage-dir",
        type=Path,
        default=None,
        help="Optional pre-staged directory to validate and package instead of staging from target/release.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output zip path (default: <repo_root>/dist/code-sbx-v0.1.0-win64.zip).",
    )
    parser.add_argument(
        "--skip-cli-help",
        action="store_true",
        help="Skip invoking code-sbx.exe --help/about.",
    )
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    out_zip = (args.out or (repo_root / "dist" / "code-sbx-v0.1.0-win64.zip")).resolve()
    if args.stage_dir is not None:
        stage_dir = args.stage_dir.resolve()
    else:
        stage_dir = (repo_root / ".tmp" / "release-stage").resolve()
        stage_clean_release(repo_root, stage_dir)

    errors = verify_stage_and_docs(repo_root, stage_dir, check_cli_help=not args.skip_cli_help)
    if not errors:
        errors.extend(build_and_verify_zip(stage_dir, out_zip))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: packaged and verified `{out_zip}`")
    return 0


if __name__ == "__main__":
    sys.exit(main())
