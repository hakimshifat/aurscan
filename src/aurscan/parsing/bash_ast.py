"""Recover packaging metadata and command evidence from Bash syntax as data."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

import tree_sitter_bash
from tree_sitter import Language, Node, Parser

from aurscan.models import CommandEvidence

_LANGUAGE = Language(tree_sitter_bash.language())
_REFERENCE = re.compile(r"\$\{([a-zA-Z_]\w*)\}|\$([a-zA-Z_]\w*)")
_UNRESOLVED = {"command_substitution", "process_substitution", "arithmetic_expansion", "heredoc_redirect", "herestring_redirect"}


@dataclass
class BashParseResult:
    arrays: dict[str, tuple[str, ...]]
    array_lines: dict[str, tuple[int, ...]]
    commands: tuple[CommandEvidence, ...]
    functions: dict[str, tuple[int, int]]
    unresolved: tuple[str, ...]
    errors: tuple[str, ...]


def _literal(node: Node, variables: dict[str, str]) -> str | None:
    raw = (node.text or b"").decode("utf-8", "replace")
    if node.type == "raw_string":
        return raw[1:-1]
    if node.type not in {"word", "number", "string", "concatenation", "expansion", "simple_expansion"}:
        return None
    try:
        result = shlex.split(raw.replace("\\\n", ""), posix=True)
    except ValueError:
        return None
    if not result or len(result) != 1:
        return None
    if "$" not in raw and "`" not in raw:
        # An unquoted glob is filesystem-dependent. URLs and hashes can be quoted.
        return None if node.type == "word" and any(char in raw for char in "*?[") else result[0]
    if any(char in raw for char in ("'", "\\", "`")):
        return None
    template = result[0]
    if "$" in _REFERENCE.sub("", template):
        return None
    try:
        expanded = _REFERENCE.sub(lambda match: variables[match[1] or match[2]], template)
    except KeyError:
        return None
    if node.type != "string" and any(char.isspace() or char in "*?[" for char in expanded):
        return None
    return expanded


def parse_bash(text: str, *, path: str = "PKGBUILD", max_lines: int = 50_000, max_bytes: int = 2_000_000) -> BashParseResult:
    data = text.encode("utf-8", "replace")
    if len(data) > max_bytes or data.count(b"\n") >= max_lines:
        return BashParseResult({}, {}, (), {}, (), (f"{path}: parser size limit exceeded",))

    root = Parser(_LANGUAGE).parse(data).root_node
    variables: dict[str, str] = {}
    arrays: dict[str, tuple[str, ...]] = {}
    array_lines: dict[str, tuple[int, ...]] = {}
    commands: list[CommandEvidence] = []
    functions: dict[str, tuple[int, int]] = {}
    unresolved: list[str] = []
    stack: list[tuple[Node, str | None, bool]] = [(root, None, False)]
    while stack:
        node, function, grouped = stack.pop()
        line, end = node.start_point.row + 1, node.end_point.row + 1
        if node.is_error or node.is_missing or node.type in _UNRESOLVED:
            unresolved.append(f"{path}:{line}:{node.type}")
        if node.type == "function_definition":
            name = node.child_by_field_name("name")
            if name is not None:
                function = (name.text or b"").decode("utf-8", "replace")
                functions[function] = (line, end)
        if node.type == "variable_assignment" and node.parent == root:
            target = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if target is not None and target.type == "variable_name":
                key = (target.text or b"").decode("utf-8", "replace")
                variables.pop(key, None)
                previous = arrays.pop(key, ())
                previous_lines = array_lines.pop(key, ())
                append = b"+=" in data[target.end_byte : value.start_byte] if value is not None else False
                if value is not None and value.type == "array":
                    items = [child for child in value.named_children if child.type != "comment"]
                    literals = [_literal(child, variables) for child in items]
                    if all(item is not None for item in literals):
                        prefix = previous if append else ()
                        lines = previous_lines if append else ()
                        arrays[key] = (*prefix, *(item for item in literals if item is not None))
                        array_lines[key] = (*lines, *(child.start_point.row + 1 for child in items))
                    else:
                        unresolved.append(f"{path}:{line}:dynamic-array:{key}")
                elif value is not None:
                    literal = _literal(value, variables)
                    if literal is None or append:
                        unresolved.append(f"{path}:{line}:dynamic-assignment:{key}")
                    else:
                        variables[key] = literal
        if not grouped and node.type in {"command", "pipeline", "redirected_statement", "declaration_command"}:
            raw = data[node.start_byte : min(node.end_byte, node.start_byte + 2_000)].decode("utf-8", "replace")
            commands.append(
                CommandEvidence(file=path, line_start=line, line_end=end, text=raw, function=function, has_pipeline=node.type == "pipeline")
            )
            grouped = node.type in {"pipeline", "redirected_statement"}
        if node.type in {"command_substitution", "process_substitution"}:
            grouped = False
        stack.extend((child, function, grouped) for child in reversed(node.children))
    return BashParseResult(arrays, array_lines, tuple(commands), functions, tuple(dict.fromkeys(unresolved)), ())
