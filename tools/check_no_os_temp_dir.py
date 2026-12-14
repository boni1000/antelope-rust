#!/usr/bin/env python3
"""CI guardrail: forbid production OS temp directory writes under `crates/`.

Walks every non-test `.rs` file in `crates/` (skipping `tests/`, `examples/`,
`benches/`, `test(s).rs`, `*_test(s).rs`, and `#[cfg(test)]` items tracked by
brace depth while stripping Rust comments, strings, raw strings, and char
literals). Rejects any production use of `env::temp_dir`, `tempfile::tempdir`,
`TempDir::new(`, `NamedTempFile::new(`, or `tempfile::tempfile(` outside the
explicit allowlist below.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from typing import Dict, List, Tuple

FORBIDDEN_RE = re.compile(
    r"\benv::temp_dir\b"
    r"|\btempfile::tempdir\s*\("
    r"|\bTempDir::new\s*\("
    r"|\bNamedTempFile::new\s*\("
    r"|\btempfile::tempfile\s*\("
)
RAW_STR_RE = re.compile(r'(?:b)?r(#*)"')
CFG_TEST_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]"
)

# Explicit, narrow production allowlist:
#   relative_posix_path -> (max_allowed_hits, required_substring, reason)
ALLOWLIST: Dict[str, Tuple[int, str, str]] = {
    # Defensive safety guard inside `sweep_stale_sort_dirs` that refuses to
    # sweep the OS temp directory (read-only path comparison, never writes).
    "crates/storage/antelope-state/src/bulk_sort.rs": (
        1,
        "let os_tmp = std::env::temp_dir();",
        "defensive guard refusing to sweep OS temp dir",
    ),
    # TEMPORARY: removed when PR 1 (#97) merges.
    "crates/node/antelope-node/src/genesis_replay/mod.rs": (
        1,
        "tempfile::tempdir()",
        "TEMPORARY: removed when PR 1 (#97) merges",
    ),
}

SKIP_DIR_PARTS = {"tests", "examples", "benches"}


def should_skip_file(path: pathlib.Path) -> bool:
    if any(part in SKIP_DIR_PARTS for part in path.parts):
        return True
    name = path.name
    return (
        name in ("tests.rs", "test.rs")
        or name.endswith("_tests.rs")
        or name.endswith("_test.rs")
    )


def strip_rust_comments_and_strings(text: str) -> List[Tuple[int, str, str]]:
    """Return `(lineno, code_without_strings_or_comments, raw_line)` for each line."""
    lines = text.splitlines()
    n = len(text)
    i = 0
    out_lines: List[List[str]] = [[]]
    block_comment_depth = 0

    while i < n:
        c = text[i]
        if c == "\n":
            out_lines.append([])
            i += 1
            continue
        if block_comment_depth > 0:
            if text[i : i + 2] == "/*":
                block_comment_depth += 1
                i += 2
            elif text[i : i + 2] == "*/":
                block_comment_depth -= 1
                i += 2
            else:
                i += 1
            continue
        if text[i : i + 2] == "//":
            nl = text.find("\n", i)
            if nl == -1:
                break
            i = nl
            continue
        if text[i : i + 2] == "/*":
            block_comment_depth = 1
            i += 2
            continue
        # Raw string literal: r"...", r#"..."#, br#"..."#
        if c in ("r", "b"):
            m = RAW_STR_RE.match(text, i)
            if m:
                hashes = m.group(1)
                end_delim = '"' + hashes
                i += len(m.group(0))
                end = text.find(end_delim, i)
                if end == -1:
                    break
                for _ in range(text[i:end].count("\n")):
                    out_lines.append([])
                i = end + len(end_delim)
                continue
        # Standard or byte string literal: "...", b"..."
        if c == '"' or (c == "b" and i + 1 < n and text[i + 1] == '"'):
            if c == "b":
                i += 1
            i += 1
            while i < n:
                ch = text[i]
                if ch == "\\":
                    if i + 1 < n and text[i + 1] == "\n":
                        out_lines.append([])
                    i += 2
                    continue
                if ch == "\n":
                    out_lines.append([])
                if ch == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char / byte-char literal (e.g. '{', '}', '\'', b'{'), avoiding lifetimes ('a)
        if c == "'" or (c == "b" and i + 1 < n and text[i + 1] == "'"):
            start = i + 1 if c == "b" else i
            if start + 1 < n and text[start + 1] == "\\":
                # Escaped char literal such as '\'', '\\', '\n', '\x7f', '\u{7b}'
                j = start + 2
                while j < n and text[j] != "'" and text[j] != "\n":
                    j += 1
                if j < n and text[j] == "'":
                    i = j + 1
                    continue
            elif start + 2 < n and text[start + 2] == "'" and text[start + 1] != "\n":
                i = start + 3
                continue
        out_lines[-1].append(c)
        i += 1

    return [
        (idx + 1, "".join(chars), lines[idx] if idx < len(lines) else "")
        for idx, chars in enumerate(out_lines)
    ]


def scan_rust_source(text: str) -> List[Tuple[int, str]]:
    """Return `(lineno, raw_line)` for forbidden OS temp dir hits in non-test code."""
    parsed = strip_rust_comments_and_strings(text)
    brace_depth = 0
    in_cfg_test_attr = False
    cfg_test_depth: int | None = None
    hits: List[Tuple[int, str]] = []

    for lineno, code, raw in parsed:
        prod_segments: List[str] = []
        idx = 0
        n = len(code)
        while idx < n:
            if cfg_test_depth is None and code[idx] == "#":
                m = CFG_TEST_RE.match(code, idx)
                if m:
                    in_cfg_test_attr = True
                    idx = m.end()
                    continue
            ch = code[idx]
            if ch == "{":
                if in_cfg_test_attr and cfg_test_depth is None:
                    cfg_test_depth = brace_depth
                    in_cfg_test_attr = False
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                if cfg_test_depth is not None and brace_depth == cfg_test_depth:
                    cfg_test_depth = None
            elif ch == ";" and in_cfg_test_attr and cfg_test_depth is None:
                in_cfg_test_attr = False
            elif cfg_test_depth is None and not in_cfg_test_attr:
                prod_segments.append(ch)
            idx += 1

        prod_code = "".join(prod_segments)
        if prod_code and FORBIDDEN_RE.search(prod_code):
            hits.append((lineno, raw.strip()))

    return hits


def check_repo(repo_root: pathlib.Path) -> List[str]:
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return [f"expected crates directory at {crates_dir}"]

    violations: List[str] = []
    for path in sorted(crates_dir.rglob("*.rs")):
        rel = path.relative_to(repo_root).as_posix()
        if should_skip_file(path.relative_to(repo_root)):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        hits = scan_rust_source(text)
        if not hits:
            continue

        allow = ALLOWLIST.get(rel)
        if allow is None:
            for lineno, raw in hits:
                violations.append(f"{rel}:{lineno}: forbidden OS temp dir usage: {raw}")
            continue

        max_hits, required_sub, _reason = allow
        unallowed = [(ln, raw) for (ln, raw) in hits if required_sub not in raw]
        if unallowed or len(hits) > max_hits:
            for lineno, raw in hits:
                violations.append(
                    f"{rel}:{lineno}: exceeds allowlist ({max_hits} matching {required_sub!r}): {raw}"
                )

    return violations


def run_self_test() -> None:
    sample = r'''
fn early_prod_ok() {
    let _ = "{ not a brace";
    let _ = '{';
}

#[cfg(test)]
#[allow(dead_code)]
mod early_tests {
    fn helper() {
        let _ = std::env::temp_dir();
        let _ = tempfile::tempdir();
        let _ = TempDir::new();
        let _ = NamedTempFile::new();
    }
}

#[cfg(test)]
mod external_tests;

// Production code AFTER an early #[cfg(test)] module MUST still be checked!
fn late_prod_bad() {
    let _a = std::env::temp_dir();
    let _b = tempfile::tempdir();
    let _c = TempDir::new();
    let _d = NamedTempFile::new();
    let _ok = tempfile::Builder::new().tempfile_in("explicit");
}
'''
    hits = scan_rust_source(sample)
    hit_lines = [raw for _, raw in hits]
    assert len(hits) == 4, f"expected 4 hits after #[cfg(test)] block, got {hits}"
    assert any("std::env::temp_dir()" in h for h in hit_lines)
    assert any("tempfile::tempdir()" in h for h in hit_lines)
    assert any("TempDir::new()" in h for h in hit_lines)
    assert any("NamedTempFile::new()" in h for h in hit_lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in parser self-tests before scanning the workspace.",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_test()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    violations = check_repo(repo_root)
    if violations:
        print(
            "ERROR: Production OS temp directory usage detected (use an explicit operator-configured directory):",
            file=sys.stderr,
        )
        for v in violations:
            print(f"  {v}", file=sys.stderr)
        return 1

    print("check_no_os_temp_dir: OK (zero unallowed production OS temp dir sites).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
