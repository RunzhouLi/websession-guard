#!/usr/bin/env python3
"""Scan tracked or workspace files for leaked secrets, non-documentation IPs, and banned terms."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# RFC 5737 documentation ranges and loopback/unspecified addresses allowed in tests/docs.
ALLOWED_IPV4_PREFIXES = (
    "127.",
    "0.0.0.0",
    "192.0.2.",
    "198.51.100.",
    "203.0.113.",
)

BUILTIN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "internal-ddns-domain",
        re.compile(r"\b[a-z0-9-]+\.(?:synology\.me|ddns\.net|local|internal)\b", re.I),
    ),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SKIP_DIRS = {
    ".git",
    ".venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    "dist",
    "build",
}


def _iter_files(root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0 and result.stdout.strip():
        return [root / line for line in result.stdout.splitlines() if (root / line).is_file()]
    files: list[Path] = []
    for path in root.rglob("*"):
        if path.is_file() and not any(part in SKIP_DIRS for part in path.parts):
            files.append(path)
    return files


def _load_extra_patterns(extra_file: Path | None) -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = []
    if extra_file is not None and extra_file.is_file():
        for idx, line in enumerate(extra_file.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                patterns.append((f"extra-file:{idx}", re.compile(stripped, re.I)))
    env_raw = os.environ.get("SENSITIVE_PATTERNS", "").strip()
    if env_raw:
        for idx, entry in enumerate(env_raw.splitlines(), start=1):
            stripped = entry.strip()
            if stripped:
                patterns.append((f"extra-env:{idx}", re.compile(stripped, re.I)))
    return patterns


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--extra-patterns-file",
        type=Path,
        default=None,
        help="Optional newline-separated regex file for additional private denylist checks.",
    )
    args = parser.parse_args()

    patterns = BUILTIN_PATTERNS + _load_extra_patterns(args.extra_patterns_file)
    findings: list[str] = []

    for path in _iter_files(ROOT):
        rel = path.relative_to(ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for name, regex in patterns:
                if regex.search(line):
                    findings.append(f"{rel}:{lineno}: matched rule '{name}'")
            for match in IPV4_RE.finditer(line):
                ip = match.group(0)
                octets = [int(part) for part in ip.split(".")]
                if all(0 <= part <= 255 for part in octets) and not ip.startswith(
                    ALLOWED_IPV4_PREFIXES
                ):
                    findings.append(f"{rel}:{lineno}: disallowed IPv4 literal '{ip}'")

    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        return 1
    print(f"Sanitization check passed ({len(_iter_files(ROOT))} files scanned, 0 findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
