"""Conservative Bash source inspection without executing Bash.

This module intentionally recovers only simple literal assignments and command
lines. Dynamic constructs become unresolved coverage rather than inferred safety.
An optional Tree-sitter adapter can replace the line scanner in a future release;
the public result shape remains the same.
"""

from __future__ import annotations

import re
import shlex

from aurscan.models import CommandEvidence

_FUNCTION_START = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{")
_FUNCTION_ALT = re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_ASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_ARRAY_ASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=\((.*)\)\s*$")
_DYNAMIC = re.compile(r"\$\(|`|\$\{[^}]*[#!*?@]|<<|<<<")
_COMMENT = re.compile(r"^\s*#")


class BashParseResult:
    def __init__(
        self,
        *,
        path: str,
        assignments: dict[str, str],
        arrays: dict[str, tuple[str, ...]],
        commands: tuple[CommandEvidence, ...],
        functions: dict[str, tuple[int, int]],
        unresolved: tuple[str, ...],
        errors: tuple[str, ...],
    ) -> None:
        self.path = path
        self.assignments = assignments
        self.arrays = arrays
        self.commands = commands
        self.functions = functions
        self.unresolved = unresolved
        self.errors = errors


def _literal_words(value: str) -> tuple[str, ...] | None:
    if _DYNAMIC.search(value):
        return None
    try:
        return tuple(shlex.split(value, comments=False, posix=True))
    except ValueError:
        return None


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def parse_bash(text: str, *, path: str = "PKGBUILD", max_lines: int = 50_000, max_bytes: int = 2_000_000) -> BashParseResult:
    if len(text.encode("utf-8", "replace")) > max_bytes:
        return BashParseResult(
            path=path,
            assignments={},
            arrays={},
            commands=(),
            functions={},
            unresolved=("file-size-limit",),
            errors=("file exceeds size limit",),
        )
    lines = text.splitlines()
    if len(lines) > max_lines:
        return BashParseResult(
            path=path,
            assignments={},
            arrays={},
            commands=(),
            functions={},
            unresolved=("line-limit",),
            errors=("file exceeds line limit",),
        )
    assignments: dict[str, str] = {}
    arrays: dict[str, tuple[str, ...]] = {}
    commands: list[CommandEvidence] = []
    functions: dict[str, tuple[int, int]] = {}
    unresolved: list[str] = []
    errors: list[str] = []
    active_function: str | None = None
    function_start = 0
    brace_depth = 0
    for lineno, original in enumerate(lines, 1):
        if len(original) > 20_000:
            unresolved.append(f"{path}:{lineno}:long-line")
            continue
        stripped = _strip_comment(original).strip()
        if not stripped:
            continue
        match = _FUNCTION_START.match(stripped) or _FUNCTION_ALT.match(stripped)
        if match:
            active_function = match.group(1)
            function_start = lineno
            brace_depth = stripped.count("{") - stripped.count("}")
            continue
        if active_function:
            brace_depth += stripped.count("{") - stripped.count("}")
            if brace_depth <= 0 and "}" in stripped:
                functions[active_function] = (function_start, lineno)
                active_function = None
                continue
        array_match = _ARRAY_ASSIGN.match(stripped)
        if array_match:
            name, value = array_match.groups()
            words = _literal_words(value)
            if words is None:
                unresolved.append(f"{path}:{lineno}:dynamic-array:{name}")
            else:
                arrays[name] = words
            continue
        assign_match = _ASSIGN.match(stripped)
        if assign_match and not stripped.startswith(("export ", "local ")):
            name, value = assign_match.groups()
            literal = _literal_words(value)
            if literal is None:
                unresolved.append(f"{path}:{lineno}:dynamic-assignment:{name}")
            else:
                assignments[name] = " ".join(literal)
            continue
        words = _literal_words(stripped)
        if words is None:
            unresolved.append(f"{path}:{lineno}:unresolved-command")
            words = tuple(stripped.split()[:80])
        if words and words[0] not in (
            "if",
            "then",
            "fi",
            "for",
            "do",
            "done",
            "case",
            "esac",
            "while",
            "until",
            "elif",
            "else",
        ):
            commands.append(
                CommandEvidence(
                    file=path,
                    line_start=lineno,
                    line_end=lineno,
                    text=original[:2_000],
                    function=active_function,
                    tokens=words[:80],
                    has_substitution=bool(_DYNAMIC.search(stripped)),
                    has_pipeline="|" in stripped,
                )
            )
        if stripped.count("{") != stripped.count("}") and not active_function and not stripped.endswith(("{", "}")):
            errors.append(f"{path}:{lineno}:unbalanced-brace")
    if active_function:
        errors.append(f"{path}:{function_start}:unterminated-function:{active_function}")
    return BashParseResult(
        path=path,
        assignments=assignments,
        arrays=arrays,
        commands=tuple(commands),
        functions=functions,
        unresolved=tuple(unresolved),
        errors=tuple(errors),
    )
