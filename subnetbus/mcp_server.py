import json
import os
import sys
from pathlib import Path
from subnetbus.wal_bus import SubnetBusWAL


def _build_bus() -> SubnetBusWAL:
    db_path = Path(os.environ.get("SUBNETBUS_DB", r"data\subnetbus_wal.sqlite"))
    world_file = Path(os.environ.get("SUBNETBUS_WORLD_FILE", r"data\world_scene.json"))
    allowed_subnet = os.environ.get("SUBNETBUS_ALLOWED_SUBNET", "10.1.1.0/24")
    worker_id = os.environ.get("SUBNETBUS_WORKER_ID", "%SubnetBusWorker")
    return SubnetBusWAL(db_path=db_path, world_file=world_file, allowed_subnet=allowed_subnet, worker_id=worker_id)


_BUS = None


def _bus() -> SubnetBusWAL:
    global _BUS
    if _BUS is None:
        _BUS = _build_bus()
    return _BUS


def bus_inspect(subnet: str = "10.1.1.0/24") -> dict:
    return _bus().inspect(subnet)


def bus_execute(base_revision: int, action: dict) -> dict:
    return _bus().execute(base_revision, action)


def bus_execute_batch(base_revision: int, actions: list[dict]) -> dict:
    return _bus().execute_batch(base_revision, actions)


def bus_checkpoint(packet_id: str, status: str, summary: dict) -> dict:
    return _bus().checkpoint(packet_id, status, summary)


TOOLS = {
    "bus_inspect": bus_inspect,
    "bus_execute": bus_execute,
    "bus_execute_batch": bus_execute_batch,
    "bus_checkpoint": bus_checkpoint,
}


def main() -> None:
    """Minimal JSON-RPC stdio dispatcher exposing only the 4 SubnetBus tools."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        tool = req.get("tool")
        args = req.get("args", {})
        if tool not in TOOLS:
            resp = {"ok": False, "code": "UNKNOWN_TOOL", "allowed_tools": list(TOOLS)}
        else:
            resp = TOOLS[tool](**args)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
