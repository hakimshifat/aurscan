"""Declarative parser for Arch .SRCINFO files.

The parser treats every line as data. It never invokes makepkg or a shell.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SrcinfoPackage:
    name: str
    fields: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class SrcinfoDocument:
    global_fields: dict[str, tuple[str, ...]]
    packages: tuple[SrcinfoPackage, ...]
    errors: tuple[str, ...]

    def values(self, key: str, package: str | None = None) -> tuple[str, ...]:
        if package:
            for item in self.packages:
                if item.name == package:
                    return item.fields.get(key, ())
            return ()
        return self.global_fields.get(key, ())


class SrcinfoParseError(ValueError):
    pass


def parse_srcinfo(text: str, *, max_lines: int = 20_000) -> SrcinfoDocument:
    if len(text.splitlines()) > max_lines:
        raise SrcinfoParseError(".SRCINFO exceeds line limit")
    global_fields: dict[str, list[str]] = {}
    packages: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    errors: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "=" not in line:
            errors.append(f"line {lineno}: expected key = value")
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if not key or not value:
            errors.append(f"line {lineno}: empty key or value")
            continue
        if any(ord(char) < 32 for char in key + value if char not in "\t"):
            errors.append(f"line {lineno}: control character")
            continue
        if key == "pkgname":
            current = {"name": value, "fields": {}}
            packages.append(current)
            continue
        if current is None:
            global_fields.setdefault(key, []).append(value)
        else:
            fields = current["fields"]
            assert isinstance(fields, dict)
            fields.setdefault(key, []).append(value)
    package_models_list: list[SrcinfoPackage] = []
    for item in packages:
        raw_name = item.get("name", "")
        raw_fields = item.get("fields", {})
        if not isinstance(raw_fields, dict):
            raw_fields = {}
        fields = {str(key): tuple(str(value) for value in values) for key, values in raw_fields.items() if isinstance(values, list)}
        package_models_list.append(SrcinfoPackage(name=str(raw_name), fields=fields))
    package_models = tuple(package_models_list)
    return SrcinfoDocument(
        global_fields={key: tuple(values) for key, values in global_fields.items()},
        packages=package_models,
        errors=tuple(errors),
    )
