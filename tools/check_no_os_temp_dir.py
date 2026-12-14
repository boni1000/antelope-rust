#!/usr/bin/env python3
"""CI guardrail: forbid production OS temp directory writes under `crates/`.

Walks every non-test `.rs` file in `crates/` (skipping `tests/`, `examples/`,
`benches/`, `test(s).rs`, `*_test(s).rs`, and `#[cfg(test)]` items tracked by
delimiter depth while stripping Rust comments, strings, raw strings, and char
literals). Rejects production OS temp helpers, literal /tmp paths and direct
reads of TMPDIR, TMP or TEMP outside the explicit allowlist below.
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
    r"|\btempfile::tempfile\s*\("
    r"|\btempfile::spooled_tempfile\s*\("
    r"|\bTempDir::new\s*\("
    r"|\bNamedTempFile::new\s*\("
    r"|\.\s*tempfile\s*\("
    r"|\.\s*tempdir\s*\("
)
# Preserve only these literal categories through the existing cfg(test) filter.
# No user string contents enter the delimiter scanner.
TMP_PATH = "\x01"
TMP_KEY = "\x02"
TMP_READ_RE = re.compile(
    r"\b(?:var(?:_os)?|(?:option_)?env\s*!)\s*[\(\[{]\s*&?\s*(" + TMP_KEY + ")"
)
RAW_STR_RE = re.compile(r'[bc]?r(#*)"')
CFG_TEST_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]"
)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Keywords introducing Rust items that always terminate on `{ ... }` or `;`
# (never on a bare `,` such as inside generics or `where` clauses).
NON_COMMA_ITEM_KEYWORDS = {
    "mod",
    "fn",
    "async",
    "unsafe",
    "extern",
    "impl",
    "trait",
    "struct",
    "enum",
    "union",
    "type",
    "static",
    "const",
    "use",
    "macro_rules",
}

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


def literal_marker(value: str) -> str:
    if value == "/tmp" or value.startswith("/tmp/"):
        return TMP_PATH
    if value in {"TMPDIR", "TMP", "TEMP"}:
        return TMP_KEY
    return ""


def strip_rust_comments_and_strings(text: str) -> List[Tuple[int, str, str]]:
    """Return line numbers, stripped code with literal markers, and original source."""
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
        if c in ("r", "b", "c"):
            m = RAW_STR_RE.match(text, i)
            if m:
                hashes = m.group(1)
                end_delim = '"' + hashes
                i += len(m.group(0))
                end = text.find(end_delim, i)
                if end == -1:
                    break
                out_lines[-1].append(literal_marker(text[i:end]))
                for _ in range(text[i:end].count("\n")):
                    out_lines.append([])
                i = end + len(end_delim)
                continue
        # Standard or byte string literal: "...", b"..."
        if c == '"' or (c == "b" and i + 1 < n and text[i + 1] == '"'):
            if c == "b":
                i += 1
            i += 1
            start = i
            first_line = out_lines[-1]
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
                    first_line.append(literal_marker(text[start:i]))
                    i += 1
                    break
                i += 1
            continue
        # Char / byte-char literal (e.g. '{', '}', '\'', b'{'), avoiding lifetimes ('a)
        if c == "'" or (c == "b" and i + 1 < n and text[i + 1] == "'"):
            start = i + 1 if c == "b" else i
            if start + 1 < n and text[start + 1] == "\\":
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
    paren_depth = 0
    bracket_depth = 0

    in_cfg_test_attr = False
    attr_depths: Tuple[int, int, int] = (0, 0, 0)
    attr_is_non_comma_item: bool | None = None
    attr_angle_depth = 0
    cfg_test_depth: int | None = None
    hits: set[int] = set()
    prod_lines = []

    def clear_attr() -> None:
        nonlocal in_cfg_test_attr, attr_is_non_comma_item, attr_angle_depth
        in_cfg_test_attr = False
        attr_is_non_comma_item = None
        attr_angle_depth = 0

    for lineno, code, raw in parsed:
        prod_segments: List[str] = []
        idx = 0
        n = len(code)
        while idx < n:
            if cfg_test_depth is None and code[idx] == "#":
                m = CFG_TEST_RE.match(code, idx)
                if m:
                    if not in_cfg_test_attr:
                        in_cfg_test_attr = True
                        attr_depths = (brace_depth, paren_depth, bracket_depth)
                        attr_is_non_comma_item = None
                        attr_angle_depth = 0
                    idx = m.end()
                    continue

            ch = code[idx]
            at_attr_depth = (
                in_cfg_test_attr
                and (brace_depth, paren_depth, bracket_depth) == attr_depths
            )

            # Classify whether the annotated construct is a non-comma item (fn/mod/impl/...)
            # vs a field/variant/expression/argument that can terminate on `,`.
            if at_attr_depth and attr_is_non_comma_item is None:
                if ch.isspace() or ch == "#":
                    # Whitespace or a subsequent stacked attribute `#[...]`
                    idx += 1
                    continue
                if ch.isalpha() or ch == "_":
                    m_id = IDENT_RE.match(code, idx)
                    assert m_id is not None
                    ident = m_id.group(0)
                    if ident == "pub":
                        # Visibility modifier may precede either a `fn`/`struct` or a struct field.
                        idx = m_id.end()
                        continue
                    attr_is_non_comma_item = ident in NON_COMMA_ITEM_KEYWORDS
                    idx = m_id.end()
                    continue

            if ch == "{":
                if at_attr_depth and cfg_test_depth is None:
                    cfg_test_depth = brace_depth
                    clear_attr()
                brace_depth += 1
                if cfg_test_depth is None and not in_cfg_test_attr:
                    prod_segments.append(ch)
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                if cfg_test_depth is not None and brace_depth == cfg_test_depth:
                    cfg_test_depth = None
                elif in_cfg_test_attr and brace_depth < attr_depths[0]:
                    # Enclosing struct/enum/block ended (e.g. last field with no trailing comma).
                    clear_attr()
                if cfg_test_depth is None and not in_cfg_test_attr:
                    prod_segments.append(ch)
            elif ch == "(":
                paren_depth += 1
                if cfg_test_depth is None and not in_cfg_test_attr:
                    prod_segments.append(ch)
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
                if in_cfg_test_attr and paren_depth < attr_depths[1]:
                    clear_attr()
                if cfg_test_depth is None and not in_cfg_test_attr:
                    prod_segments.append(ch)
            elif ch == "[":
                bracket_depth += 1
                if cfg_test_depth is None and not in_cfg_test_attr:
                    prod_segments.append(ch)
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
                if in_cfg_test_attr and bracket_depth < attr_depths[2]:
                    clear_attr()
                if cfg_test_depth is None and not in_cfg_test_attr:
                    prod_segments.append(ch)
            elif at_attr_depth and ch == "<":
                attr_angle_depth += 1
            elif at_attr_depth and ch == ">":
                prev = code[idx - 1] if idx > 0 else ""
                if prev not in ("-", "=") and attr_angle_depth > 0:
                    attr_angle_depth -= 1
            elif at_attr_depth and ch == ";":
                clear_attr()
            elif (
                at_attr_depth
                and ch == ","
                and attr_angle_depth == 0
                and attr_is_non_comma_item is not True
            ):
                clear_attr()
            elif cfg_test_depth is None and not in_cfg_test_attr:
                prod_segments.append(ch)
            idx += 1

        prod_code = "".join(prod_segments)
        prod_lines.append(prod_code)
        if TMP_PATH in prod_code or FORBIDDEN_RE.search(prod_code):
            hits.add(lineno)

    # Calls can span lines or contain comments before the literal key.
    production = "\n".join(prod_lines)
    if TMP_KEY in production:
        for match in TMP_READ_RE.finditer(production):
            hits.add(1 + production.count("\n", 0, match.start(1)))
    return [(line, parsed[line - 1][2].strip()) for line in sorted(hits)]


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
    paths = r'''
// Path::new("/tmp")
/* std::env::var("TMPDIR") */
#[cfg(test)]
fn only_tests() { use_path("/tmp/x"); env!("TEMP"); }
#[cfg(test)] const SAMPLE: &str = r"/tmp";
const SAFE: &str = "/tmpfiles";
fn other() { log("TEMP"); env::var_os("TEMPERATURE"); log(r#"text "/tmp" }"#); }
fn production() {
    let root = "/tmp";
    let raw = r#"/tmp/part-{x}"#;
    let bytes = b"/tmp/";
    let raw_bytes = br"/tmp/data";
    std::env::var("TMPDIR");
    env::var_os(
        /* key */ r"TMP",
    );
    env!("TEMP");
    option_env! { "TMPDIR" }
    var_os("TEMP");
}
'''
    assert [line for line, _ in scan_rust_source(paths)] == [10, 11, 12, 13, 14, 16, 18, 19, 20]

    sample = r'''
fn early_prod_ok() {
    let _ = "{ not a brace";
    let _ = '{';
}

// 1. Struct field with #[cfg(test)] + trailing comma and generic commas must NOT swallow impl!
struct Catalog {
    #[cfg(test)]
    fail_append_at: Option<Result<u32, String>>,
}

impl Catalog {
    fn prod_after_cfg_field_comma() {
        let _ = std::env::temp_dir();
    }
}

// 2. Struct field with #[cfg(test)] and NO trailing comma before `}` must NOT swallow impl!
struct NoTrailingComma {
    #[cfg(test)]
    pub hook: Option<u32>
}

impl NoTrailingComma {
    fn prod_after_cfg_field_no_comma() {
        let _ = tempfile::Builder::new().prefix("x").tempfile();
    }
}

// 3. Struct literal field with #[cfg(test)] must NOT swallow subsequent production code!
fn construct_with_cfg_field() {
    let _s = Catalog {
        #[cfg(test)]
        fail_append_at: None,
    };
    let _ = tempfile::Builder::new().prefix("y").tempdir();
}

// 4. Array-type `;` and generic/where `,` in #[cfg(test)] fn signature must NOT break cfg(test)!
#[cfg(test)]
#[allow(dead_code)]
fn test_helper_with_array_and_where<A, B>(buf: [u8; 4], _a: A, _b: B)
where
    A: Clone,
    B: Copy,
{
    let _ = buf;
    let _ = std::env::temp_dir();
    let _ = tempfile::tempdir();
    let _ = tempfile::Builder::new().tempfile();
    let _ = tempfile::Builder::new().tempdir();
    let _ = tempfile::spooled_tempfile(1024);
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

// 5. Production code AFTER an early #[cfg(test)] module MUST still be checked!
fn late_prod_bad() {
    let _a = std::env::temp_dir();
    let _b = tempfile::tempdir();
    let _c = TempDir::new();
    let _d = NamedTempFile::new();
    let _e = tempfile::spooled_tempfile(64);
    // Allowed explicit-directory APIs:
    let _ok1 = tempfile::Builder::new().tempfile_in("explicit");
    let _ok2 = tempfile::Builder::new().tempdir_in("explicit");
    let _ok3 = tempfile::NamedTempFile::new_in("explicit");
}
'''
    hits = scan_rust_source(sample)
    hit_lines = [raw for _, raw in hits]
    assert len(hits) == 8, f"expected 8 production hits, got {len(hits)}: {hits}"
    assert any("std::env::temp_dir()" in h for h in hit_lines)
    assert any('.tempfile()' in h for h in hit_lines)
    assert any('.tempdir()' in h for h in hit_lines)
    assert any("tempfile::tempdir()" in h for h in hit_lines)
    assert any("TempDir::new()" in h for h in hit_lines)
    assert any("NamedTempFile::new()" in h for h in hit_lines)
    assert any("tempfile::spooled_tempfile(64)" in h for h in hit_lines)
    assert not any("spooled_tempfile(1024)" in h for h in hit_lines)
    assert not any("tempfile_in" in h or "tempdir_in" in h or "new_in" in h for h in hit_lines)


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
