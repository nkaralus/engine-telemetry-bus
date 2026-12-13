"""Tests for SubnetBusWAL rag_recipes_fts promotion and top-3 lookup."""
from __future__ import annotations

from pathlib import Path

from subnetbus.wal_bus import SubnetBusWAL


def test_upsert_and_lookup_top3_rag_recipes(tmp_path: Path) -> None:
    wal = SubnetBusWAL(tmp_path / "bus.db", tmp_path / "world.json")
    for i in range(4):
        wal.upsert_rag_recipe(
            error_code=f"PURE_TEST_{i}",
            gate="GI_3_SAFETY",
            rule_text=f"Pure Steel rule {i} for paint_pbr geometry",
            fix_formula=f"Apply fix {i}",
            golden_packet_json='{"op":"upsert_node","x":1}',
        )
    hits = wal.lookup_top_recipes("paint_pbr", limit=3)
    assert len(hits) == 3
    assert all("paint_pbr" in h["rule"] for h in hits)


def test_gi3_rejection_wraps_l2_gate_shop_ticket(tmp_path: Path) -> None:
    wal = SubnetBusWAL(tmp_path / "bus.db", tmp_path / "world.json")
    r1 = wal.execute(1, {"ip": "10.1.1.10", "name": "%BoxA", "x": 0, "y": 0, "w": 32, "h": 32, "solid": 1})
    assert r1["ok"] is True

    # Overlapping node triggers GI_3_SAFETY SOLID_OVERLAP with computed_valid_patch + shop_ticket
    r2 = wal.execute(r1["revision_id"], {"ip": "10.1.1.11", "name": "%BoxB", "x": 10, "y": 0, "w": 32, "h": 32, "solid": 1})
    assert r2["ok"] is False
    assert r2["failed_gate"] == "GI_3_SAFETY"
    tkt = r2["shop_ticket"]
    assert tkt["schema"] == "mule.shop_ticket/v1"
    assert tkt["fault"]["layer"] == "L2_GATE"
    assert tkt["fault"]["code"] == "SOLID_OVERLAP"
    assert tkt["remediation"]["computed_valid_patch"]["x"] == -32.0
    assert len(tkt["remediation"]["top_rag_recipes"]) >= 1
