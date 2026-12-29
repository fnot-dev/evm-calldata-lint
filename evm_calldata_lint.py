#!/usr/bin/env python3
"""
evm-calldata-lint — Static Analyzer for Solidity Calldata Slicing & Smart-Account Hook Guards
=============================================================================================
Scans Solidity (`.sol`) source files for ABI parser-differential and smart-account execution
guard antipatterns commonly missed by generic linters:

  - ECL001 (HIGH): Hardcoded dynamic-offset calldata byte slicing (`callData[132:136]`,
    `msg.data[68:...]`, `calldataload(0x84)`) where non-canonical ABI dynamic offsets
    cause pre-execution hooks to inspect decoy bytes while `abi.decode` executes real payload.
  - ECL002 (MEDIUM): Selector denylist or silent fallthrough in execution guard / hook
    functions (`if (selector == ...) ... else if (selector == ...)` with no trailing `else`
    revert), permitting unrecognized or decoy selectors to bypass policy checks.
  - ECL003 (MEDIUM): Unchecked low-level `.call` / `.delegatecall` / `.staticcall` return
    boolean in execution paths.

Zero external dependencies (Python 3.10+ stdlib). Outputs text, JSON, or GitHub SARIF v2.1.0.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

RULES_META: dict[str, dict[str, str]] = {
    "ECL001": {
        "severity": "HIGH",
        "title": "Hardcoded dynamic calldata byte-offset slice (ABI Parser Differential)",
        "help": (
            "Avoid slicing dynamic `bytes` arguments via fixed offsets >= 36 (e.g. `callData[132:136]`). "
            "Solidity's ABI decoder accepts non-canonical dynamic offsets (e.g. `0x80` instead of `0x60`), "
            "causing fixed-offset hooks and `abi.decode` executors to read different inner selectors/arguments. "
            "Decode dynamic arguments with `abi.decode(callData[4:], (...))` instead."
        ),
    },
    "ECL002": {
        "severity": "MEDIUM",
        "title": "Selector guard chain without explicit default revert (Silent Fallthrough)",
        "help": (
            "Execution hooks and guard helpers branching on `selector == ...` should use an explicit "
            "allowlist and end with `else { revert ...; }` so unknown or decoy selectors cannot fall through."
        ),
    },
    "ECL003": {
        "severity": "MEDIUM",
        "title": "Unchecked low-level call return value",
        "help": (
            "Low-level `.call(...)` / `.delegatecall(...)` does not revert automatically on subcall failure. "
            "Capture `(bool success, ) = target.call(...)` and revert when `!success`."
        ),
    },
}

# Match calldata array slicing such as `callData[132:136]`, `msg.data[100:]`, `data[0x84:0x88]`
SLICE_RE = re.compile(
    r"\b(?P<var>msg\.data|[A-Za-z_][A-Za-z0-9_]*[Cc]all[Dd]ata|[A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(?P<start>0x[0-9a-fA-F]+|\d+)\s*:\s*(?P<end>0x[0-9a-fA-F]+|\d+)?\s*\]"
)

# Match inline assembly calldataload with fixed offset >= 68
CALLDATALOAD_RE = re.compile(r"\bcalldataload\s*\(\s*(?P<off>0x[0-9a-fA-F]+|\d+)\s*\)")

# Match Solidity function headers
FUNC_HEADER_RE = re.compile(
    r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{;]*\{",
    re.MULTILINE,
)

GUARD_NAME_RE = re.compile(r"(hook|check|guard|validate|verify|policy)", re.IGNORECASE)

LOW_LEVEL_CALL_STMT_RE = re.compile(
    r"^\s*(?!\(?\s*bool\b)(?!return\b)(?!if\b)[A-Za-z0-9_.\[\]()\s]+\.(?P<kind>call|delegatecall|staticcall)\s*(\{[^}]*\})?\s*\("
)


@dataclass
class LintFinding:
    rule_id: str
    severity: str
    file: str
    line: int
    function: str
    message: str
    snippet: str


def _parse_int(lit: str) -> int:
    s = lit.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def _strip_comments_preserve_lines(source: str) -> str:
    """Replace // and /* */ comments with spaces while keeping exact line numbers intact."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str: str | None = None
    while i < n:
        ch = source[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i + 1 < n:
                out.append("  ")
                i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_functions(clean_src: str) -> list[tuple[str, int, int, str]]:
    """Return list of (func_name, start_line, end_line, body_text)."""
    line_starts = [0]
    for idx, ch in enumerate(clean_src):
        if ch == "\n":
            line_starts.append(idx + 1)

    def offset_to_line(off: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if line_starts[mid] <= off:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1

    funcs: list[tuple[str, int, int, str]] = []
    for m in FUNC_HEADER_RE.finditer(clean_src):
        fname = m.group("name")
        brace_open = m.end() - 1
        depth = 1
        pos = brace_open + 1
        while pos < len(clean_src) and depth > 0:
            if clean_src[pos] == "{":
                depth += 1
            elif clean_src[pos] == "}":
                depth -= 1
            pos += 1
        s_line = offset_to_line(m.start())
        e_line = offset_to_line(max(brace_open, pos - 1))
        funcs.append((fname, s_line, e_line, clean_src[brace_open:pos]))
    return funcs


def scan_solidity_source(source: str, file_label: str = "<stdin>") -> list[LintFinding]:
    clean = _strip_comments_preserve_lines(source)
    raw_lines = source.splitlines()
    clean_lines = clean.splitlines()
    funcs = _extract_functions(clean)

    def enclosing_func(line_no: int) -> str:
        for fn, s_ln, e_ln, _ in funcs:
            if s_ln <= line_no <= e_ln:
                return fn
        return "<top-level>"

    findings: list[LintFinding] = []

    # Rule ECL001 & ECL003 line scan
    for idx, c_line in enumerate(clean_lines, start=1):
        raw_snippet = raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else c_line.strip()

        for sm in SLICE_RE.finditer(c_line):
            start_off = _parse_int(sm.group("start"))
            # Static 4-byte selector [0:4] / [4:] or first static 32-byte word [4:36] is canonical;
            # fixed offsets >= 68 (0x44) inside calldata assume canonical dynamic pointer layout.
            if start_off >= 68:
                findings.append(LintFinding(
                    rule_id="ECL001",
                    severity="HIGH",
                    file=file_label,
                    line=idx,
                    function=enclosing_func(idx),
                    message=(
                        f"Fixed calldata slice `{sm.group(0)}` at byte offset {start_off} assumes canonical "
                        "ABI dynamic offset; non-canonical offset encoding can desynchronize hook vs executor."
                    ),
                    snippet=raw_snippet,
                ))

        for cm in CALLDATALOAD_RE.finditer(c_line):
            off = _parse_int(cm.group("off"))
            if off >= 68:
                findings.append(LintFinding(
                    rule_id="ECL001",
                    severity="HIGH",
                    file=file_label,
                    line=idx,
                    function=enclosing_func(idx),
                    message=(
                        f"Assembly `calldataload({cm.group('off')})` at fixed offset {off} assumes canonical "
                        "ABI dynamic tail placement."
                    ),
                    snippet=raw_snippet,
                ))

        lm = LOW_LEVEL_CALL_STMT_RE.search(c_line)
        if lm and "=" not in c_line.split(f".{lm.group('kind')}")[0]:
            findings.append(LintFinding(
                rule_id="ECL003",
                severity="MEDIUM",
                file=file_label,
                line=idx,
                function=enclosing_func(idx),
                message=f"Low-level `.{lm.group('kind')}(...)` return boolean is ignored.",
                snippet=raw_snippet,
            ))

    # Rule ECL002 function-level selector fallthrough check
    for fname, s_ln, e_ln, body in funcs:
        if not GUARD_NAME_RE.search(fname):
            continue
        sel_ifs = list(re.finditer(r"\bif\s*\([^{]*\bselector\s*==", body))
        if len(sel_ifs) < 2:
            continue
        has_else_if = bool(re.search(r"\belse\s+if\s*\([^{]*\bselector\s*==", body))
        if not has_else_if:
            continue
        # Check whether the function ends with a catch-all revert or trailing `else { revert ... }`
        stripped_tail = re.sub(r"\s+", " ", body.strip())
        has_default_revert = bool(
            re.search(r"\belse\s*\{\s*revert\b", stripped_tail)
            or re.search(r"\belse\s+revert\b", stripped_tail)
            or re.search(r"revert\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*;\s*\}$", stripped_tail)
            or re.search(r"revert\s*\([^)]*\)\s*;\s*\}$", stripped_tail)
        )
        if not has_default_revert:
            snippet = raw_lines[s_ln - 1].strip() if s_ln - 1 < len(raw_lines) else fname
            findings.append(LintFinding(
                rule_id="ECL002",
                severity="MEDIUM",
                file=file_label,
                line=s_ln,
                function=fname,
                message=(
                    f"Guard function `{fname}` checks multiple `selector == ...` branches via `else if` "
                    "without a trailing catch-all `revert`, allowing unknown selectors to fall through."
                ),
                snippet=snippet,
            ))

    findings.sort(key=lambda f: (f.file, f.line, -SEVERITY_RANK[f.severity]))
    return findings


def scan_path(target: Path) -> list[LintFinding]:
    files: list[Path] = []
    if target.is_file() and target.suffix == ".sol":
        files.append(target)
    elif target.is_dir():
        for p in sorted(target.rglob("*.sol")):
            if not any(part in ("node_modules", "lib", "out", "cache", ".git") for part in p.parts):
                files.append(p)
    all_findings: list[LintFinding] = []
    for f in files:
        src = f.read_text(encoding="utf-8", errors="replace")
        rel = str(f.relative_to(target)) if target.is_dir() else f.name
        all_findings.extend(scan_solidity_source(src, file_label=rel.replace("\\", "/")))
    return all_findings


def to_sarif(findings: list[LintFinding]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "evm-calldata-lint",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/fnot-dev/evm-calldata-lint",
                        "rules": [
                            {
                                "id": rid,
                                "shortDescription": {"text": meta["title"]},
                                "help": {"text": meta["help"]},
                                "defaultConfiguration": {
                                    "level": "error" if meta["severity"] == "HIGH" else "warning"
                                },
                            }
                            for rid, meta in RULES_META.items()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error" if f.severity == "HIGH" else "warning",
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def format_text(findings: list[LintFinding]) -> str:
    if not findings:
        return "evm-calldata-lint: 0 issues found."
    lines = [f"evm-calldata-lint: {len(findings)} issue(s) detected:", ""]
    for f in findings:
        lines.append(f"[{f.severity}] {f.rule_id} {f.file}:{f.line} (fn `{f.function}`)")
        lines.append(f"  -> {f.message}")
        lines.append(f"  |  {f.snippet}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="evm-calldata-lint — Solidity Calldata & Hook Guard Static Analyzer")
    ap.add_argument("target", help="Path to Solidity file or project directory")
    ap.add_argument("--format", default="text", choices=["text", "json", "sarif"])
    ap.add_argument("--fail-on", default="", choices=["", "low", "medium", "high"], help="Exit code 1 if severity >= level")
    args = ap.parse_args()

    findings = scan_path(Path(args.target))
    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2, ensure_ascii=False))
    else:
        print(format_text(findings))

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on.upper()]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            sys.exit(1)


if __name__ == "__main__":
    main()
