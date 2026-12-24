"""The subnetbus-mcp stdio contract: MCP handshake, schemas, fixed receipts, strict types."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from subnetbus.wal_bus import SubnetBusWAL

ROOT = Path(__file__).resolve().parents[1]
TOOL_NAMES = {"bus_inspect", "bus_execute", "bus_execute_batch", "bus_checkpoint"}
RECEIPT_KEYS = ["ok", "event_id", "failed_gate", "code", "rag_remediation"]
RAG_KEYS = ["gate", "rule", "fix_formula", "golden_example", "computed_valid_patch", "failed_index", "expected_revision"]


def _node(**patch):
    return dict({"ip": "10.1.1.10", "name": "%A", "x": 0, "y": 0, "w": 10, "h": 10}, **patch)


def _session(tmp_path: Path, messages: list) -> list:
    env = dict(os.environ, SUBNETBUS_DB=str(tmp_path / "bus.sqlite"), SUBNETBUS_WORLD_FILE=str(tmp_path / "world.json"),
               PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    text = "".join((m if isinstance(m, str) else json.dumps(m)) + "\n" for m in messages)
    proc = subprocess.run([sys.executable, "-m", "subnetbus.mcp_server"], input=text, capture_output=True,
                          text=True, env=env, cwd=tmp_path, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]


def _request(method: str, params: dict | None = None, ident: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}


def _call(tmp_path: Path, *calls: tuple) -> list:
    """Run tools/call for each (name, arguments) pair; return (isError, payload) pairs."""
    replies = _session(tmp_path, [_request("tools/call", {"name": n, "arguments": a}, i) for i, (n, a) in enumerate(calls)])
    out = []
    for reply in replies:
        result = reply["result"]
        out.append((result["isError"], json.loads(result["content"][0]["text"])))
    return out


def _assert_receipt(is_error: bool, payload: dict, code: str) -> None:
    assert is_error, payload
    assert list(payload) == RECEIPT_KEYS, payload
    assert list(payload["rag_remediation"]) == RAG_KEYS, payload
    assert payload["ok"] is False and payload["code"] == code, payload
    assert len(json.dumps(payload)) < 1024, len(json.dumps(payload))


def test_handshake_and_ping(tmp_path):
    replies = _session(tmp_path, [
        _request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        _request("ping", ident=2),
    ])
    assert [r["id"] for r in replies] == [1, 2]
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert replies[0]["result"]["capabilities"] == {"tools": {}}
    assert replies[0]["result"]["serverInfo"]["name"] == "subnetbus-mcp"
    assert list(tmp_path.iterdir()) == []


def test_tools_list_schemas_and_read_only_wording(tmp_path):
    tools = _session(tmp_path, [_request("tools/list")])[0]["result"]["tools"]
    assert {t["name"] for t in tools} == TOOL_NAMES
    for tool in tools:
        read_only = tool["name"] == "bus_inspect"
        assert tool["description"].startswith("READ-ONLY." if read_only else "MUTATING."), tool["name"]
        assert tool["annotations"]["readOnlyHint"] is read_only
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False


def test_bad_lines_do_not_stop_the_server(tmp_path):
    replies = _session(tmp_path, ["not json", "[1]", '{"tool": "bus_inspect"}', "[" * 100000,
                                  _request("nope", ident=7), _request("ping", ident=8)])
    assert [r["error"]["code"] for r in replies[:-1]] == [-32700, -32600, -32600, -32700, -32601]
    assert replies[-1] == {"jsonrpc": "2.0", "id": 8, "result": {}}


def test_inspect_never_writes(tmp_path):
    (is_error, empty), (bad, other) = _call(tmp_path, ("bus_inspect", {}), ("bus_inspect", {"subnet": "10.2.0.0/24"}))
    assert not is_error and empty["revision_id"] == 1 and empty["next_free_ip"] == "10.1.1.10"
    _assert_receipt(bad, other, "SUBNET_ISOLATION")
    assert list(tmp_path.iterdir()) == []


def test_inspect_reads_committed_state_without_logging(tmp_path):
    _call(tmp_path, ("bus_execute", {"base_revision": 1, "action": _node()}))
    before = (tmp_path / "bus.sqlite").read_bytes()
    (_, seen), _other = _call(tmp_path, ("bus_inspect", {}), ("bus_inspect", {"subnet": "10.2.0.0/24"}))
    assert seen["revision_id"] == 2 and seen["nodes"][0]["name"] == "%A" and seen["drift_detected"] is False
    assert seen["next_free_ip"] == "10.1.1.11"
    assert (tmp_path / "bus.sqlite").read_bytes() == before


@pytest.mark.parametrize("name,arguments", [
    ("bus_inspect", {"subnet": "abc"}),
    ("bus_inspect", {"nope": 1}),
    ("bus_execute", {"base_revision": True, "action": _node()}),
    ("bus_execute", {"base_revision": 1.0, "action": _node()}),
    ("bus_execute", {"base_revision": 1, "action": _node(solid=0.9)}),
    ("bus_execute", {"base_revision": 1, "action": _node(solid=2)}),
    ("bus_execute", {"base_revision": 1, "action": _node(solid=True)}),
    ("bus_execute", {"base_revision": 1, "action": _node(w="10")}),
    ("bus_execute", {"base_revision": 1, "action": _node(ip="abc")}),
    ("bus_execute", {"base_revision": 1, "action": _node(extra=1)}),
    ("bus_execute", {"base_revision": 1, "action": _node(z=1, d=2)}),
    ("bus_execute", {"base_revision": 1, "action": {"ip": "10.1.1.10", "x": 0, "y": 0, "w": 1, "h": 1}}),
    ("bus_execute_batch", {"base_revision": 1, "actions": []}),
    ("bus_execute_batch", {"base_revision": 1, "actions": [_node(), 5]}),
    ("bus_checkpoint", {"packet_id": 5, "status": ["x"], "summary": "s"}),
    ("bus_checkpoint", {"packet_id": "p", "status": "ok"}),
])
def test_invalid_arguments_are_rejected_without_writing(tmp_path, name, arguments):
    [(is_error, payload)] = _call(tmp_path, (name, arguments))
    _assert_receipt(is_error, payload, "INVALID_ARGUMENT")
    assert list(tmp_path.iterdir()) == []


def test_unknown_tool_and_internal_error_receipts(tmp_path):
    [(is_error, payload)] = _call(tmp_path, ("shell", {}))
    _assert_receipt(is_error, payload, "UNKNOWN_TOOL")
    (tmp_path / "bus.sqlite").write_bytes(b"this is not a database " * 8)
    for is_error, payload in _call(tmp_path, ("bus_inspect", {}), ("bus_execute", {"base_revision": 1, "action": _node()})):
        _assert_receipt(is_error, payload, "INTERNAL_BUS_ERROR")
        assert str(tmp_path) not in json.dumps(payload)


def test_gate_rejections_use_the_fixed_receipt(tmp_path):
    first, stale, overlap = _call(
        tmp_path,
        ("bus_execute", {"base_revision": 1, "action": _node()}),
        ("bus_execute", {"base_revision": 1, "action": _node()}),
        ("bus_execute", {"base_revision": 2, "action": _node(ip="10.1.1.11", name="%B")}),
    )
    assert not first[0] and first[1]["ok"]
    _assert_receipt(*stale, "STALE_REVISION")
    assert type(stale[1]["event_id"]) is int
    assert stale[1]["rag_remediation"]["expected_revision"] == 2
    _assert_receipt(*overlap, "SOLID_OVERLAP")
    assert type(overlap[1]["event_id"]) is int
    assert overlap[1]["failed_gate"] == "GI_3_SAFETY"
    assert str(tmp_path) not in json.dumps(overlap[1])
    patch = overlap[1]["rag_remediation"]["computed_valid_patch"]
    [(is_error, healed)] = _call(tmp_path, ("bus_execute", {"base_revision": 2, "action": patch}))
    assert not is_error and healed["revision_id"] == 3, healed


def test_checkpoint_and_batch_succeed(tmp_path):
    (bad1, batch), (bad2, saved) = _call(
        tmp_path,
        ("bus_execute_batch", {"base_revision": 1, "actions": [_node(), _node(ip="10.1.1.11", name="%B", x=20, solid=0)]}),
        ("bus_checkpoint", {"packet_id": "p", "status": "ok", "summary": {"n": 1}}),
    )
    assert not bad1 and batch["revision_id"] == 2
    assert not bad2 and saved["saved_checkpoint"] == "p"


@pytest.mark.parametrize("base_revision,solid", [(True, 1), (1.0, 1), (1, 0.9), (1, 2), (1, True), (1, "1")])
def test_library_rejects_loose_types(tmp_path, base_revision, solid):
    bus = SubnetBusWAL(tmp_path / "bus.sqlite", tmp_path / "world.json")
    result = bus.execute(base_revision, _node(solid=solid))
    assert result["ok"] is False and result["code"] in ("STALE_REVISION", "INVALID_BOUNDS"), result
    assert not (tmp_path / "world.json").exists()
