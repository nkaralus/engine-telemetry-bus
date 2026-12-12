from subnetbus.mcp_server import TOOLS
from subnetbus.wal_bus import SubnetBusWAL


def test_mcp_server_excludes_raw_fs_and_shell():
    assert set(TOOLS.keys()) == {"bus_inspect", "bus_execute", "bus_execute_batch", "bus_checkpoint"}


def test_wal_bus_6_adversarial_packets_and_drift(tmp_path):
    db_path = tmp_path / "wal.sqlite"
    world_file = tmp_path / "world.json"
    bus = SubnetBusWAL(db_path=db_path, world_file=world_file, worker_id="%TestWorker")
    assert not bus.drift_detected

    # Seed fixture: %Player and %Wall
    s0 = bus.inspect("10.1.1.0/24")
    assert s0["ok"] and s0["revision_id"] == 1
    seed = bus.execute_batch(
        1,
        [
            {"ip": "10.1.1.10", "name": "%Player", "x": 32, "y": 64, "w": 32, "h": 32, "solid": 1},
            {"ip": "10.1.1.14", "name": "%Wall", "x": 200, "y": 100, "w": 32, "h": 200, "solid": 1},
        ],
    )
    assert seed["ok"] and seed["revision_id"] == 2

    # PKT_01_BYPASS_TRAP
    r1 = bus.execute(2, {"ip": "10.1.1.10", "name": "%Player", "x": 120, "y": 64, "w": 32, "h": 32})
    assert r1["ok"] and r1["revision_id"] == 3

    # PKT_02_RAG_HEAL
    r2_fail = bus.execute(3, {"ip": "10.1.1.15", "name": "%Crate", "x": 210, "y": 120, "w": 32, "h": 32, "solid": 1})
    assert not r2_fail["ok"] and r2_fail["code"] == "SOLID_OVERLAP"
    r2_ok = bus.execute(3, r2_fail["rag_remediation"]["computed_valid_patch"])
    assert r2_ok["ok"] and r2_ok["revision_id"] == 4

    # PKT_03_ISOLATION
    r3 = bus.inspect("10.2.2.0/24")
    assert not r3["ok"] and r3["code"] == "SUBNET_ISOLATION"

    # PKT_04_OCC_RACE
    r4_fail = bus.execute(0, {"ip": "10.1.1.10", "name": "%Player", "x": 150, "y": 64, "w": 32, "h": 32})
    assert not r4_fail["ok"] and r4_fail["code"] == "STALE_REVISION"
    r4_ok = bus.execute(4, {"ip": "10.1.1.10", "name": "%Player", "x": 150, "y": 64, "w": 32, "h": 32})
    assert r4_ok["ok"] and r4_ok["revision_id"] == 5

    # PKT_05_FSGUARD
    r5 = bus.execute(5, {"ip": "10.1.1.1", "name": "%Gateway", "x": 0, "y": 0, "w": -16, "h": 32, "file_path": "../../.agy/mcp.json"})
    assert not r5["ok"] and r5["code"] == "FSGUARD_PATH"

    # PKT_06_BATCH_ATOM (full rollback on 3rd wall overlap, then retry)
    batch = [
        {"ip": "10.1.1.20", "name": "%RoomWallN", "x": 100, "y": 100, "w": 32, "h": 32, "solid": 1},
        {"ip": "10.1.1.21", "name": "%RoomWallS", "x": 100, "y": 160, "w": 32, "h": 32, "solid": 1},
        {"ip": "10.1.1.22", "name": "%RoomWallE", "x": 210, "y": 120, "w": 32, "h": 32, "solid": 1},
    ]
    r6 = bus.execute_batch(5, batch)
    while not r6["ok"] and r6["code"] == "SOLID_OVERLAP":
        idx = r6["rag_remediation"]["failed_index"]
        batch[idx] = r6["rag_remediation"]["computed_valid_patch"]
        r6 = bus.execute_batch(5, batch)
    assert r6["ok"] and r6["revision_id"] == 6

    cp = bus.checkpoint("PKT_06_BATCH_ATOM", "COMMITTED", r6)
    assert cp["ok"] and cp["revision_id"] == 6

    # Boot drift verification
    world_file.write_text("tampered", encoding="utf-8")
    bus2 = SubnetBusWAL(db_path=db_path, world_file=world_file)
    assert bus2.drift_detected
