"""OSV adapter for exact ecosystem/version or PURL queries."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from aurscan.models import Advisory

OSV_QUERY = "https://api.osv.dev/v1/query"


class AdvisoryError(RuntimeError):
    pass


class OsvClient:
    def __init__(self, *, endpoint: str = OSV_QUERY, client: httpx.Client | None = None) -> None:
        if not endpoint.startswith("https://"):
            raise ValueError("OSV endpoint must use HTTPS")
        self.endpoint = endpoint
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(10.0, connect=5.0),
            limits=httpx.Limits(max_connections=4),
            follow_redirects=False,
            headers={"User-Agent": "aurscan/0.1.0"},
        )

    def query(
        self,
        *,
        ecosystem: str | None = None,
        name: str | None = None,
        version: str | None = None,
        purl: str | None = None,
        commit: str | None = None,
    ) -> tuple[Advisory, ...]:
        if not ((ecosystem and name and version) or purl or commit):
            raise AdvisoryError("OSV query requires an exact supported identity")
        package: dict[str, str] = {}
        if ecosystem and name:
            package.update({"ecosystem": ecosystem, "name": name})
        if purl:
            package["purl"] = purl
        payload: dict[str, Any] = {"package": package}
        if version:
            payload["version"] = version
        if commit:
            payload["commit"] = commit
        response = self.client.post(self.endpoint, json=payload)
        if response.status_code != 200 or len(response.content) > 16 * 1024 * 1024:
            raise AdvisoryError(f"OSV returned HTTP {response.status_code}")
        try:
            raw = response.json()
        except ValueError as exc:
            raise AdvisoryError("OSV returned invalid JSON") from exc
        results = raw.get("vulns", [])
        if not isinstance(results, list):
            raise AdvisoryError("OSV vulnerabilities is not an array")
        seen: set[str] = set()
        advisories: list[Advisory] = []
        now = datetime.now(UTC)
        for item in results:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                continue
            identifier = item["id"]
            aliases = tuple(alias for alias in item.get("aliases", []) if isinstance(alias, str))
            key = min((identifier, *aliases), default=identifier)
            if key in seen:
                continue
            seen.add(key)
            severity = None
            severities = item.get("severity")
            if isinstance(severities, list) and severities and isinstance(severities[0], dict):
                severity = severities[0].get("score")
            advisories.append(
                Advisory(
                    advisory_id=identifier,
                    aliases=aliases,
                    summary=str(item.get("summary", ""))[:1_000],
                    severity=str(severity) if severity else None,
                    source="osv",
                    retrieved_at=now,
                )
            )
        return tuple(advisories)
