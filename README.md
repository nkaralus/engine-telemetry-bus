# engine-telemetry-bus (`subnetbus`)

Transactional SQLite WAL + Active-RAG state bus and safety gate engine (`GI_1_BOUNDARY` -> `GI_2_ISOLATION` -> `GI_3_SAFETY`) for AI-driven world and service mutations.

## 1. System Architecture

Every mutation flows through a single deterministic pipeline:

```text
bus_inspect(subnet)
   └─▶ OCC_LOCK (base_revision == bus_meta.revision_id)
        └─▶ GI_1_BOUNDARY (no .. traversal, no reserved .1-.9 hosts, w/h > 0)
             └─▶ GI_2_ISOLATION (strict /24 CIDR containment)
                  └─▶ GI_3_SAFETY (solid AABB collision check, 1e-6 eps)
                       └─▶ Atomic SQLite WAL COMMIT + O_NOFOLLOW world_file write
```

- **Transactional Persistence (`subnetbus/wal_bus.py`)**: Uses SQLite `WAL` mode (`PRAGMA journal_mode=WAL;`, `PRAGMA busy_timeout=5000;`, `BEGIN IMMEDIATE`), monotonic `revision_id`, and `scene_sha256` boot drift verification.
- **Active FTS5 RAG (`rag_recipes_fts`)**: Any gate rejection automatically rolls back the transaction and attaches `rag_remediation` (`gate`, `rule`, `fix_formula`, `golden_example`, and `computed_valid_patch` on `SOLID_OVERLAP`).

## 2. Windows 11 Setup & Installation

```powershell
cd <repo-path>
pip install -e .[dev]
pytest
```

### Locking / Unlocking `world/` on Windows 11

Use `icacls` scripts in `scripts/` to deny direct file writes to `world/` for standard worker processes while `subnetbus-mcp` retains transactional control:

```powershell
# Lock world/ against direct worker writes
powershell -ExecutionPolicy Bypass -File .\scripts\win_lock_world.ps1

# Unlock world/ (Architect override)
powershell -ExecutionPolicy Bypass -File .\scripts\win_unlock_world.ps1
```

## 3. Antigravity & Claude Code MCP Wiring

`subnetbus-mcp` is registered in the following client MCP configs:
- `<user-home>\.agy\mcp.json`
- `<user-home>\.gemini\antigravity-cli\mcp.json`
- `<user-home>\.gemini\config\mcp_config.json`
- `<user-home>\.claude.json`

```json
{
  "mcpServers": {
    "subnetbus-mcp": {
      "command": "python",
      "args": ["-m", "subnetbus.mcp_server"],
      "cwd": "<repo-path>",
      "env": {
        "SUBNETBUS_DB": "<repo-path>\\data\\subnetbus_wal.sqlite",
        "SUBNETBUS_WORLD_FILE": "<repo-path>\\data\\world_scene.json"
      }
    }
  }
}
```

### Environment Variables (`.gemini` entry)
- `SUBNETBUS_DB`: Path to the SQLite WAL database file used by `subnetbus-mcp`.
- `SUBNETBUS_WORLD_FILE`: Path to the exported world state file written atomically on commit.

## 4. MCP Tool Reference

### `bus_inspect(subnet="10.1.1.0/24")`
Returns current `revision_id`, `scene_sha256`, `drift_detected`, `next_free_ip`, `nodes`, and `recent_checkpoints`.

### `bus_execute(base_revision, action)`
Atomically validates and commits a single node upsert:
```json
{"base_revision": 1, "action": {"ip": "10.1.1.10", "name": "%Player", "x": 120, "y": 64, "w": 32, "h": 32, "solid": 1}}
```
On failure, returns `ok: false`, `failed_gate`, `code`, and `rag_remediation`.

### `bus_execute_batch(base_revision, actions)`
Atomically validates and commits a list of node upserts inside one `BEGIN IMMEDIATE` transaction, checking AABB collisions against both existing `world_nodes` and intra-batch nodes. Rolls back all nodes if any single node fails.

### `bus_checkpoint(packet_id, status, summary)`
Records a state checkpoint in `context_checkpoints` for orchestrator and human review.
