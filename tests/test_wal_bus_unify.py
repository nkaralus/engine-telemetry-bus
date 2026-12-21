"""Targeted tests for Item #5: wal_bus reuse of geometry/fsguard and direct event_id."""
from __future__ import annotations

from pathlib import Path

from subnetbus.wal_bus import SubnetBusWAL


def test_wal_bus_returns_event_id_and_checkpoint_id(tmp_path: Path) -> None:
    bus = SubnetBusWAL(tmp_path / "bus.sqlite", tmp_path / "world.json")
    rev = bus.inspect()["revision_id"]
    ok = bus.execute(rev, {"ip": "10.1.1.10", "name": "%A", "x": 0, "y": 0, "w": 4, "h": 4, "solid": 1})
    assert ok["ok"] is True
    assert isinstance(ok["event_id"], int) and ok["event_id"] >= 1

    bad = bus.execute(ok["revision_id"], {"ip": "10.1.1.11", "name": "%B", "x": 0, "y": 0, "w": 4, "h": 4, "file_path": "../x"})
    assert bad["ok"] is False
    assert bad["failed_gate"] == "GI_2_ISOLATION"
    assert bad["code"] == "FSGUARD_PATH"
    assert isinstance(bad["event_id"], int) and bad["event_id"] > ok["event_id"]

    cp = bus.checkpoint("pkt-1", "OK", {"done": True})
    assert cp["ok"] is True
    assert isinstance(cp["checkpoint_id"], int) and cp["checkpoint_id"] >= 1


def test_wal_bus_validates_optional_3d_aabb_bounds(tmp_path: Path) -> None:
    bus = SubnetBusWAL(tmp_path / "bus.sqlite", tmp_path / "world.json")
    rev = bus.inspect()["revision_id"]
    bad_3d = bus.execute(rev, {"ip": "10.1.1.12", "name": "%C", "x": 0, "y": 0, "w": 4, "h": 4, "z": 1})
    assert bad_3d["ok"] is False
    assert bad_3d["failed_gate"] == "GI_1_BOUNDARY"
    assert bad_3d["code"] == "INVALID_BOUNDS"
