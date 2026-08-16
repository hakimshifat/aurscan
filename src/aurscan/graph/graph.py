"""Dependency graph primitives with strict depth, node, and cycle caps."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable

from aurscan.models import DependencyNode, DependencyType, Origin


class GraphLimitError(RuntimeError):
    pass


def split_dependency(value: str) -> tuple[str, str | None]:
    match = re.match(r"^([A-Za-z0-9@._+\-]+?)(?:\s*(>=|<=|=|>|<)\s*(.+))?$", value.strip())
    if not match:
        return value.strip(), None
    return match.group(1), (f"{match.group(2)}{match.group(3)}" if match.group(2) else None)


def traverse_dependencies(
    roots: list[str],
    resolver: Callable[[str], tuple[Origin, tuple[str, ...]]],
    *,
    max_depth: int = 1,
    max_nodes: int = 100,
) -> tuple[DependencyNode, ...]:
    if max_depth < 0 or max_depth > 8 or max_nodes < 1 or max_nodes > 10_000:
        raise GraphLimitError("dependency limits outside hard safety caps")
    queue: deque[tuple[str, DependencyType, int, tuple[str, ...]]] = deque((root, DependencyType.RUNTIME, 0, ()) for root in roots)
    seen: set[tuple[str, int]] = set()
    result: list[DependencyNode] = []
    while queue:
        raw, dependency_type, depth, parents = queue.popleft()
        name, constraint = split_dependency(raw)
        identity = (name, depth)
        if identity in seen:
            continue
        seen.add(identity)
        if len(result) >= max_nodes:
            raise GraphLimitError("dependency node cap exceeded")
        if name in parents:
            result.append(
                DependencyNode(
                    name=name,
                    constraint=constraint,
                    original=raw,
                    dependency_type=dependency_type,
                    origin=Origin.AMBIGUOUS,
                    depth=depth,
                )
            )
            continue
        try:
            origin, children = resolver(name)
        except Exception:
            origin, children = Origin.UNRESOLVED, ()
        child_names = tuple(children or ())
        result.append(
            DependencyNode(
                name=name,
                constraint=constraint,
                original=raw,
                dependency_type=dependency_type,
                origin=origin,
                depth=depth,
                children=child_names,
            )
        )
        if depth < max_depth:
            for child in child_names:
                queue.append((child, DependencyType.RUNTIME, depth + 1, (*parents, name)))
    return tuple(result)
