#!/usr/bin/env python3
"""Shared code must not carry OS knowledge: it belongs in internal/platform or internal/desktop.

Scope, pattern and the allow-list markers follow plan §9. A line ending in
`//lint:allow-platform-token` is exempt (detection patterns); `//lint:allow-platform-token-begin`
and `//lint:allow-platform-token-end` exempt a block (e.g. a demo payload). The UI must not name
OS-specific files or contain a version: both come from /api/status. Exit 1 on any hit.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATTERN = re.compile(
    r"runtime\.GOOS|\.exe\b|/proc/|HKEY|certutil|gsettings|powershell|pwsh|cmd\.exe|\.bat\b|\.ps1\b"
    r"|syscall\.|os\.PathSeparator|windowsgui|APPDATA|ProgramFiles",
    re.IGNORECASE,
)
SCOPE = ["internal/core", "internal/parser", "internal/infer", "internal/cache", "internal/audit",
         "internal/profiles", "internal/events", "internal/server", "internal/capture/proxy",
         "internal/capture/ipc"]
UI_PATTERN = re.compile(r"cobwebllm\.exe|\.bat\b|\.ps1\b|v\d+\.\d+\.\d+", re.IGNORECASE)
LEGACY_NAME = re.compile(r"superfilter", re.IGNORECASE)  # lint:allow-legacy-name
# The repository folder on the Windows side keeps its historical name; scripts may reference it.
FOLDER_TOKENS = ("superfilter-windows-v3", "superfilter-v3")
TEXT_SUFFIXES = {".go", ".py", ".js", ".cjs", ".mjs", ".sh", ".service", ".bat", ".ps1", ".md", ".toml",
                 ".rs", ".mod", ".html", ".css", ".gbnf", ".json", ".txt", ".yml", ".yaml"}
TEXT_NAMES = {"Makefile", ".gitignore", ".gitattributes"}


def go_hits(path: Path):
    skip = False
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if "lint:allow-platform-token-begin" in line:
            skip = True
        elif "lint:allow-platform-token-end" in line:
            skip = False
        elif not skip and "lint:allow-platform-token" not in line and PATTERN.search(line):
            yield n, line


def legacy_hits(root: Path):
    import subprocess
    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, cwd=root, check=True).stdout.splitlines()
    for rel in tracked:
        path = root / rel
        if not rel or not path.is_file() or not (path.suffix in TEXT_SUFFIXES or path.name in TEXT_NAMES):
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if "lint:allow-legacy-name" in line:
                continue
            scrubbed = line
            for tok in FOLDER_TOKENS:
                scrubbed = scrubbed.replace(tok, "")
            if LEGACY_NAME.search(scrubbed):
                yield rel, n, line


def main() -> int:
    bad = 0
    legacy = 0
    for rel, n, line in legacy_hits(ROOT):
        if not legacy:
            print("the old product name is not allowed (the product is CobwebLLM; mark deliberate legacy references with lint:allow-legacy-name):")
        print(f"  {rel}:{n}: {line.strip()[:150]}")
        legacy += 1
    for rel in SCOPE:
        for path in sorted((ROOT / rel).rglob("*.go")):
            if path.name.endswith("_test.go"):
                continue
            for n, line in go_hits(path):
                if not bad:
                    print("platform tokens in shared code (move to internal/platform, or mark deliberately):")
                print(f"  {path.relative_to(ROOT)}:{n}: {line.strip()[:150]}")
                bad += 1
    ui = 0
    for name in ("ui/app.js", "ui/index.html"):
        path = ROOT / name
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "lint:allow-platform-token" not in line and UI_PATTERN.search(line):
                if not ui:
                    print("OS-specific names or hard-coded versions in the UI (serve them from /api/status):")
                print(f"  {name}:{n}: {line.strip()[:150]}")
                ui += 1
    if not bad and not ui and not legacy:
        print("lint-platform: OK")
    return 1 if (bad or ui or legacy) else 0


if __name__ == "__main__":
    sys.exit(main())
