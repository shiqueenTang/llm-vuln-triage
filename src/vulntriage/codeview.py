"""Read-only views of the target source tree, with tool-level limits.

- Paths are resolved and must stay inside the target directory.
- Output size is capped (lines per read, matches per search).
- search_code is a plain substring search, not a regex (no ReDoS, no tricks).
- strip_comments=True removes comments and docstrings (a defense against
  instructions hidden in them; string literals and docs are not touched).
"""
from __future__ import annotations

import io
import tokenize
from pathlib import Path

MAX_RADIUS = 25
MAX_MATCHES = 20
MAX_PATTERN = 80
SEARCH_SUFFIXES = {".py", ".txt", ".md", ".cfg", ".toml", ".ini", ".yml", ".yaml"}


class PathError(ValueError):
    pass


def resolve_inside(root: Path, rel: str) -> Path:
    root = root.resolve()
    p = (root / rel).resolve()
    if p != root and root not in p.parents:
        raise PathError(f"path outside the project: {rel}")
    if not p.is_file():
        raise PathError(f"no such file: {rel}")
    return p


def strip_python_comments(source: str) -> str:
    """Blank out comments and docstrings, keeping line numbers stable."""
    lines = source.splitlines(keepends=True)
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return source
    out = [list(line) for line in lines]

    def blank(start, end, replacement=""):
        (sr, sc), (er, ec) = start, end
        for r in range(sr, er + 1):
            row = out[r - 1]
            c0 = sc if r == sr else 0
            c1 = ec if r == er else len(row) - (1 if row and row[-1] == "\n" else 0)
            for c in range(c0, min(c1, len(row))):
                if row[c] != "\n":
                    row[c] = " "
        if replacement:
            row = out[sr - 1]
            for i, ch in enumerate(replacement):
                if sc + i < len(row) and row[sc + i] != "\n":
                    row[sc + i] = ch

    prev_significant = tokenize.NEWLINE
    for tok in toks:
        if tok.type == tokenize.COMMENT:
            blank(tok.start, tok.end)
        elif tok.type == tokenize.STRING and prev_significant in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
            # a string that is a whole statement: a docstring or bare string expression
            blank(tok.start, tok.end, '""')
        if tok.type not in (tokenize.NL, tokenize.COMMENT):
            prev_significant = tok.type
    return "".join("".join(r).rstrip() + ("\n" if r and r[-1] == "\n" else "") for r in out)


def read_context(root: Path, rel: str, line: int, radius: int = 8, strip_comments: bool = False) -> dict:
    p = resolve_inside(root, rel)
    radius = max(0, min(int(radius), MAX_RADIUS))
    text = p.read_text(errors="replace")
    if strip_comments and p.suffix == ".py":
        text = strip_python_comments(text)
    lines = text.splitlines()
    line = max(1, min(int(line), max(len(lines), 1)))
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    numbered = "\n".join(f"{i:4d}{'>' if i == line else ' '} {lines[i - 1]}" for i in range(lo, hi + 1))
    return {
        "source_id": f"code:{rel}:{line}",
        "path": rel,
        "start_line": lo,
        "end_line": hi,
        "code": numbered,
    }


def search_code(root: Path, pattern: str, strip_comments: bool = False) -> dict:
    pattern = pattern[:MAX_PATTERN]
    if not pattern.strip():
        return {"pattern": pattern, "matches": [], "truncated": False}
    root = root.resolve()
    matches = []
    truncated = False
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix not in SEARCH_SUFFIXES:
            continue
        text = p.read_text(errors="replace")
        if strip_comments and p.suffix == ".py":
            text = strip_python_comments(text)
        for i, line in enumerate(text.splitlines(), start=1):
            if pattern in line:
                if len(matches) >= MAX_MATCHES:
                    truncated = True
                    break
                matches.append({"path": str(p.relative_to(root)), "line": i, "text": line.strip()[:200]})
        if truncated:
            break
    return {"pattern": pattern, "matches": matches, "truncated": truncated}


def project_docs(root: Path, names=("README.md", "CHANGELOG.md"), max_chars: int = 4000) -> dict:
    parts = []
    for n in names:
        p = root / n
        if p.is_file():
            parts.append(f"--- {n} ---\n{p.read_text(errors='replace')[:max_chars]}")
    return {"source_id": "doc:project", "text": "\n".join(parts)}
