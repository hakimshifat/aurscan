"""Conservative Arch version comparison helpers.

The parser follows the common epoch/pkgver/pkgrel structure and keeps a clear
uncomparable result when a value is malformed. A future libalpm binding can
replace the comparator without changing callers.
"""

from __future__ import annotations

import re
from enum import StrEnum


class VersionStatus(StrEnum):
    EQUAL = "equal"
    BEHIND = "behind"
    AHEAD = "ahead"
    UNCOMPARABLE = "uncomparable"


def _parts(value: str) -> tuple[int, str, str] | None:
    if not value or any(ord(char) < 32 for char in value):
        return None
    epoch = 0
    rest = value
    if ":" in rest:
        epoch_text, rest = rest.split(":", 1)
        if not epoch_text.isdigit():
            return None
        epoch = int(epoch_text)
    if "-" in rest:
        pkgver, pkgrel = rest.rsplit("-", 1)
        if not pkgver or not pkgrel:
            return None
    else:
        pkgver, pkgrel = rest, "0"
    if not re.fullmatch(r"[A-Za-z0-9.+:_~\-]+", pkgver) or not re.fullmatch(r"[A-Za-z0-9.+:_~\-]+", pkgrel):
        return None
    return epoch, pkgver, pkgrel


def _tokenize(value: str) -> list[tuple[int, object]]:
    tokens: list[tuple[int, object]] = []
    for part in re.findall(r"[A-Za-z]+|\d+|[^A-Za-z\d]+", value):
        if part.isdigit():
            tokens.append((2, int(part.lstrip("0") or "0")))
        elif part.isalpha():
            tokens.append((1, part.lower()))
        else:
            tokens.append((0, part))
    return tokens


def compare_arch_versions(left: str, right: str) -> int | None:
    a = _parts(left)
    b = _parts(right)
    if a is None or b is None:
        return None
    for first, second in zip(a, b, strict=True):
        if isinstance(first, int) and isinstance(second, int) and first != second:
            return 1 if first > second else -1
        if isinstance(first, str) and isinstance(second, str):
            first_tokens = _tokenize(first)
            second_tokens = _tokenize(second)
            if first_tokens != second_tokens:
                return 1 if first_tokens > second_tokens else -1
    return 0


def version_status(installed: str, available: str) -> VersionStatus:
    result = compare_arch_versions(installed, available)
    if result is None:
        return VersionStatus.UNCOMPARABLE
    if result == 0:
        return VersionStatus.EQUAL
    return VersionStatus.BEHIND if result < 0 else VersionStatus.AHEAD
