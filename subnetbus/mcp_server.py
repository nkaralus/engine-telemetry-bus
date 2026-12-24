"""subnetbus-mcp: MCP server over stdio (newline-delimited JSON-RPC 2.0), standard library only.

Every tool error is one fixed-shape receipt: ok, event_id, failed_gate, code, rag_remediation.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import sqlite3
import sys
from pathlib import Path

from subnetbus.errors import show
from subnetbus.wal_bus import SubnetBusWAL

SERVER_INFO = {"name": "subnetbus-mcp", "version": "0.1.0"}
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
RAG_KEYS = ("gate", "rule", "fix_formula", "golden_example", "computed_valid_patch", "failed_index", "expected_revision")


def _config() -> dict:
    return {
        "db_path": Path(os.environ.get("SUBNETBUS_DB", r"data\subnetbus_wal.sqlite")),
        "world_file": Path(os.environ.get("SUBNETBUS_WORLD_FILE", r"data\world_scene.json")),
        "allowed_subnet": os.environ.get("SUBNETBUS_ALLOWED_SUBNET", "10.1.1.0/24"),
        "worker_id": os.environ.get("SUBNETBUS_WORKER_ID", "%SubnetBusWorker"),
    }


_BUS = None


def _bus() -> SubnetBusWAL:
    global _BUS
    if _BUS is None:
        _BUS = SubnetBusWAL(**_config())
    return _BUS


# -- schemas -----------------------------------------------------------------

_TEXT = {"type": "string", "minLength": 1, "maxLength": 128}
_NUMBER = {"type": "number"}
_REVISION = {"type": "integer", "minimum": 0, "description": "Exact revision_id from bus_inspect."}
_NODE = {
    "type": "object",
    "properties": {
        "ip": dict(_TEXT, description="Host .10-.254 inside the allowed /24."),
        "name": _TEXT,
        "x": _NUMBER, "y": _NUMBER, "w": _NUMBER, "h": _NUMBER,
        "solid": {"type": "integer", "enum": [0, 1], "default": 1},
        "file_path": {"type": "string", "description": "Traversal-checked only; never written to."},
    },
    "required": ["ip", "name", "x", "y", "w", "h"],
    "additionalProperties": False,
}


def _object(properties: dict, required: list) -> dict:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


SCHEMAS = {
    "bus_inspect": _object({"subnet": dict(_TEXT, default="10.1.1.0/24")}, []),
    "bus_execute": _object({"base_revision": _REVISION, "action": _NODE}, ["base_revision", "action"]),
    "bus_execute_batch": _object(
        {"base_revision": _REVISION, "actions": {"type": "array", "items": _NODE, "minItems": 1, "maxItems": 256}},
        ["base_revision", "actions"]),
    "bus_checkpoint": _object(
        {"packet_id": _TEXT, "status": _TEXT, "summary": {"type": "object"}}, ["packet_id", "status", "summary"]),
}

DESCRIPTIONS = {
    "bus_inspect": "READ-ONLY. Returns revision_id, scene_sha256, drift_detected, next_free_ip, nodes and recent "
                   "checkpoints for the allowed subnet. Changes no bus state. Call it before any mutation.",
    "bus_execute": "MUTATING. Validates and commits one node upsert; writes the SQLite state, its event log and the "
                   "world file. A rejection changes no nodes but is logged.",
    "bus_execute_batch": "MUTATING. Commits a list of node upserts atomically; if any one is rejected, none is "
                         "applied. A rejection is logged.",
    "bus_checkpoint": "MUTATING. Appends a task checkpoint to the bus database. Does not change world nodes.",
}

_EXAMPLE_NODE = {"ip": "10.1.1.16", "name": "%Node", "x": 64, "y": 64, "w": 32, "h": 32, "solid": 1}
EXAMPLES = {
    "bus_inspect": {"subnet": "10.1.1.0/24"},
    "bus_execute": {"base_revision": 1, "action": _EXAMPLE_NODE},
    "bus_execute_batch": {"base_revision": 1, "actions": [_EXAMPLE_NODE]},
    "bus_checkpoint": {"packet_id": "PKT_01", "status": "COMMITTED", "summary": {}},
}


# -- receipts and validation -------------------------------------------------

class Rejected(Exception):
    def __init__(self, code: str, rule: str, fix: str, gate: str = "MCP_SCHEMA"):
        super().__init__(code)
        self.code, self.rule, self.fix, self.gate = code, rule, fix, gate


def _receipt(tool: str | None, code: str, gate: str | None, rag: dict, event_id: int | None = None) -> dict:
    fixed = {key: rag.get(key) for key in RAG_KEYS}
    fixed["gate"] = gate
    fixed["golden_example"] = {"name": tool, "arguments": EXAMPLES[tool]} if tool in EXAMPLES else None
    patch = fixed["computed_valid_patch"]
    if isinstance(patch, dict):  # "subnet" is added by the bus and is not part of the input schema
        fixed["computed_valid_patch"] = {k: v for k, v in patch.items() if k != "subnet"}
    return {"ok": False, "event_id": event_id, "failed_gate": gate, "code": code, "rag_remediation": fixed}


def _bad(field: str, expected: str) -> Rejected:
    return Rejected("INVALID_ARGUMENT", f"{field} must be {expected}.", "Send arguments that match this tool's inputSchema.")


def _check(value, schema: dict, field: str) -> None:
    """Strict check of the JSON Schema subset used above: bool and float are never integers."""
    kind = schema["type"]
    if kind == "object":
        if type(value) is not dict:
            raise _bad(field, "an object")
        if "properties" not in schema:
            return
        for key in value:
            if key not in schema["properties"]:
                raise _bad(field, f"free of unknown key {show(key)}")
        for key in schema["required"]:
            if key not in value:
                raise _bad(f"{field}.{key}", "present")
        for key, item in value.items():
            _check(item, schema["properties"][key], f"{field}.{key}")
    elif kind == "array":
        if type(value) is not list or not schema["minItems"] <= len(value) <= schema["maxItems"]:
            raise _bad(field, f"a list of {schema['minItems']}..{schema['maxItems']} items")
        for index, item in enumerate(value):
            _check(item, schema["items"], f"{field}[{index}]")
    elif kind == "string":
        low, high = schema.get("minLength", 0), schema.get("maxLength", 4096)
        if type(value) is not str or not low <= len(value) <= high:
            raise _bad(field, f"a string of {low}..{high} characters")
    elif kind == "integer":
        if type(value) is not int or value < schema.get("minimum", value) or value not in schema.get("enum", [value]):
            raise _bad(field, "exact integer 0 or 1" if "enum" in schema else "an exact integer >= 0")
    else:
        if type(value) not in (int, float) or not -1e12 <= value <= 1e12 or not math.isfinite(value):
            raise _bad(field, "a finite number within +/-1e12")


# -- tools -------------------------------------------------------------------

def bus_inspect(subnet: str = "10.1.1.0/24") -> dict:
    """Read-only view of the bus: never creates the database or logs an event."""
    config = _config()
    allowed = ipaddress.ip_network(config["allowed_subnet"])
    try:
        requested = ipaddress.ip_network(subnet)
    except ValueError:
        raise _bad("arguments.subnet", "a network in CIDR form such as 10.1.1.0/24") from None
    if requested != allowed:
        raise Rejected("SUBNET_ISOLATION", "Worker token is scoped strictly to its assigned /24 CIDR.",
                       "Only address hosts inside the allowed subnet.", "GI_2_ISOLATION")
    revision, scene_sha, nodes, checkpoints = 1, "genesis", [], []
    if config["db_path"].exists():
        conn = sqlite3.connect(config["db_path"].resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            meta = conn.execute("SELECT revision_id, scene_sha256 FROM bus_meta WHERE id=1").fetchone()
            revision, scene_sha = meta["revision_id"], meta["scene_sha256"]
            nodes = [dict(r) for r in conn.execute("SELECT * FROM world_nodes WHERE subnet=?", (str(requested),))]
            checkpoints = [dict(r) for r in conn.execute(
                "SELECT packet_id, status, revision_id, summary_json FROM context_checkpoints "
                "ORDER BY checkpoint_id DESC LIMIT 5")]
        finally:
            conn.close()
    world = config["world_file"]
    drift = scene_sha != "genesis" and world.exists() and hashlib.sha256(world.read_bytes()).hexdigest() != scene_sha
    used = {ipaddress.ip_address(n["ip"]) for n in nodes}
    free = next((str(ip) for i, ip in enumerate(allowed.hosts(), 1) if i >= 10 and ip not in used), None)
    return {"ok": True, "revision_id": revision, "scene_sha256": scene_sha, "drift_detected": drift,
            "allowed_subnet": str(allowed), "next_free_ip": free, "nodes": nodes, "recent_checkpoints": checkpoints}


def _check_ips(actions: list) -> None:
    for index, action in enumerate(actions):
        try:
            ipaddress.ip_address(action["ip"])
        except ValueError:
            raise _bad(f"actions[{index}].ip", "an IP address") from None


def bus_execute(base_revision: int, action: dict) -> dict:
    _check_ips([action])
    return _bus().execute(base_revision, action)


def bus_execute_batch(base_revision: int, actions: list) -> dict:
    _check_ips(actions)
    return _bus().execute_batch(base_revision, actions)


def bus_checkpoint(packet_id: str, status: str, summary: dict) -> dict:
    return _bus().checkpoint(packet_id, status, summary)


TOOLS = {
    "bus_inspect": bus_inspect,
    "bus_execute": bus_execute,
    "bus_execute_batch": bus_execute_batch,
    "bus_checkpoint": bus_checkpoint,
}


def call_tool(name, arguments) -> dict:
    """Run one tool and return either its success payload or the fixed error receipt."""
    if type(name) is not str or name not in TOOLS:
        return _receipt(None, "UNKNOWN_TOOL", "MCP_SCHEMA",
                        {"rule": "Unknown tool.", "fix_formula": "Use a name returned by tools/list."})
    try:
        _check(arguments, SCHEMAS[name], "arguments")
        result = TOOLS[name](**arguments)
    except Rejected as exc:
        return _receipt(name, exc.code, exc.gate, {"rule": exc.rule, "fix_formula": exc.fix})
    except Exception as exc:  # the receipt carries no exception text; stderr gets the type only
        print(f"subnetbus-mcp: {name} failed: {type(exc).__name__}", file=sys.stderr)
        result = {"ok": False, "code": "INTERNAL_BUS_ERROR"}
    if result.get("ok"):
        return result
    if "rag_remediation" not in result:
        return _receipt(name, "INTERNAL_BUS_ERROR", "MCP_INTERNAL", {
            "rule": "The bus could not complete the call.",
            "fix_formula": "Call bus_inspect, then check the server's stderr and database."})
    rag = result["rag_remediation"]
    raw_eid = result.get("event_id")
    event_id = raw_eid if type(raw_eid) is int else None
    return _receipt(name, result["code"], result.get("failed_gate") or rag.get("gate"), rag, event_id=event_id)


# -- JSON-RPC ----------------------------------------------------------------

def _error(ident, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def handle(line: str) -> dict | None:
    """One input line to one reply, or None for a notification."""
    try:
        request = json.loads(line)
    except (ValueError, RecursionError):
        return _error(None, -32700, "Parse error")
    if type(request) is not dict or type(request.get("method")) is not str:
        return _error(None, -32600, "Invalid Request")
    if "id" not in request:
        return None
    ident, method, params = request["id"], request["method"], request.get("params", {})
    if type(params) is not dict:
        return _error(ident, -32602, "params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        result = {"protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                  "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [
            {"name": name, "description": DESCRIPTIONS[name], "inputSchema": SCHEMAS[name],
             "annotations": {"readOnlyHint": name == "bus_inspect", "openWorldHint": False}}
            for name in TOOLS]}
    elif method == "tools/call":
        payload = call_tool(params.get("name"), params.get("arguments", {}))
        result = {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": not payload.get("ok")}
    else:
        return _error(ident, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def main() -> None:
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    for line in sys.stdin:
        if not line.strip():
            continue
        reply = handle(line)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
