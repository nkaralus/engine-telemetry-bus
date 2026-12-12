# Changelog

## [1.1.0] - 2026-12-11
### Added
- Optional 3D `AABB` bounds (`z`, `d` / `depth`) in `subnetbus.geometry` with full 2D backward compatibility.
- `Registry.sync_nodes(...)` in `subnetbus.registry` for deterministic scene-registry re-sync after commits.
- `SubnetBusWAL` (`subnetbus.wal_bus`) and `subnetbus-mcp` (`subnetbus.mcp_server`) with SQLite WAL, `execute_batch`, and FTS5 `rag_recipes_fts`.
