from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from aurscan.acquisition.aur_rpc import AurRpcClient, AurRpcError
from aurscan.acquisition.cache import ContentCache
from aurscan.graph.graph import GraphLimitError, traverse_dependencies
from aurscan.graph.versions import VersionStatus, version_status
from aurscan.models import Origin


def test_exact_aur_lookup_rejects_non_exact_result() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"version": 5, "type": "multiinfo", "resultcount": 0, "results": []}))
    with httpx.Client(transport=transport) as client:
        with pytest.raises(AurRpcError):
            AurRpcClient(client=client).exact("missing")


def test_graph_respects_cycle_and_node_cap() -> None:
    def resolver(name: str):
        return Origin.AUR_CANDIDATE, ("b",) if name == "a" else ("a",)

    nodes = traverse_dependencies(["a"], resolver, max_depth=3, max_nodes=10)
    assert len(nodes) <= 4
    assert any(node.origin == Origin.AMBIGUOUS for node in nodes)
    with pytest.raises(GraphLimitError):
        traverse_dependencies(["a"], resolver, max_depth=99, max_nodes=10)


def test_version_status_keeps_malformed_values_uncomparable() -> None:
    assert version_status("1.0-1", "2.0-1") == VersionStatus.BEHIND
    assert version_status("not valid!", "1-1") == VersionStatus.UNCOMPARABLE


def test_cache_round_trip(tmp_path: Path) -> None:
    cache = ContentCache(tmp_path)
    cache.put_json("test", "value", {"b": 2, "a": 1})
    assert cache.get_json("test", "value") == {"a": 1, "b": 2}
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    assert json.loads(files[0].read_text(encoding="utf-8"))["a"] == 1
