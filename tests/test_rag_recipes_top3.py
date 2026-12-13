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
