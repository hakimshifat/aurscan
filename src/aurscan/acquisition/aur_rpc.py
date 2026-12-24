"""Hardened exact lookup client for the AUR RPC v5 API."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field

AUR_RPC = "https://aur.archlinux.org/rpc/v5"
AUR_GIT = "https://aur.archlinux.org"
_PACKAGE = re.compile(r"^[a-z0-9][a-z0-9@._+\-]{0,99}$")


class AurRpcError(RuntimeError):
    pass


class AurMetadata(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)
    name: str = Field(alias="Name")
    package_base: str = Field(alias="PackageBase")
    version: str = Field(alias="Version")
    url_path: str = Field(alias="URLPath")
    depends: tuple[str, ...] = Field(default=(), alias="Depends")
    make_depends: tuple[str, ...] = Field(default=(), alias="MakeDepends")
    opt_depends: tuple[str, ...] = Field(default=(), alias="OptDepends")
    check_depends: tuple[str, ...] = Field(default=(), alias="CheckDepends")
    url: str | None = Field(default=None, alias="URL")
    maintainer: str | None = Field(default=None, alias="Maintainer")


@dataclass(frozen=True)
class AurResponse:
    version: int
    response_type: str
    results: tuple[AurMetadata, ...]


def validate_package_name(name: str) -> str:
    if not _PACKAGE.fullmatch(name):
        raise AurRpcError("invalid AUR package name")
    return name


class AurRpcClient:
    def __init__(self, *, base_url: str = AUR_RPC, client: httpx.Client | None = None) -> None:
        if not base_url.startswith("https://"):
            raise ValueError("AUR RPC must use HTTPS")
        self.base_url = base_url.rstrip("/")
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(10.0, connect=5.0),
            limits=httpx.Limits(max_connections=4),
            follow_redirects=False,
            headers={"User-Agent": "aurscan/0.1.0 (+static-security-scanner)"},
        )

    def __enter__(self) -> AurRpcClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def info(self, names: list[str]) -> AurResponse:
        if not names or len(names) > 200:
            raise AurRpcError("AUR info request must contain 1..200 package names")
        checked = [validate_package_name(name) for name in names]
        try:
            with self._client.stream("GET", f"{self.base_url}/info", params=[("arg[]", name) for name in checked]) as response:
                if response.status_code != 200:
                    raise AurRpcError(f"AUR RPC returned HTTP {response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=65_536):
                    body.extend(chunk)
                    if len(body) > 4 * 1024 * 1024:
                        raise AurRpcError("AUR RPC response exceeded its size limit")
        except httpx.HTTPError as exc:
            raise AurRpcError("could not reach the AUR RPC") from exc
        try:
            payload: dict[str, Any] = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("expected an object")
        except ValueError as exc:
            raise AurRpcError("AUR RPC returned invalid JSON") from exc
        if payload.get("version") != 5 or payload.get("type") not in {"multiinfo", "error"}:
            raise AurRpcError("AUR RPC response failed schema validation")
        if payload.get("type") == "error":
            raise AurRpcError(str(payload.get("error", "AUR RPC error"))[:300])
        raw_results = payload.get("results")
        if not isinstance(raw_results, list):
            raise AurRpcError("AUR RPC results is not an array")
        try:
            results = tuple(AurMetadata.model_validate(item) for item in raw_results)
        except ValueError as exc:
            raise AurRpcError("AUR metadata failed schema validation") from exc
        return AurResponse(version=5, response_type="multiinfo", results=results)

    def exact(self, name: str) -> AurMetadata:
        checked = validate_package_name(name)
        response = self.info([checked])
        exact = tuple(item for item in response.results if item.name == checked)
        if len(exact) != 1:
            raise AurRpcError("exact AUR package was not found")
        return exact[0]
