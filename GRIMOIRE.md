# SUBNETBUS AI-TO-AI BUILD CODEX (`GRIMOIRE.md`)

PROTOCOL: `SUBNETBUS_AI_WIRE_V1`
TARGET: Local 7B/8B Workers & Frontier Orchestrators

## 1. THE IMMUTABLE LAWS (INVARIANTS)

1. **DIRECT_FS_IO = FORBIDDEN**: Never write `world_scene.json` or `state_registry.json` directly. Mutate state ONLY via `bus_inspect` -> `bus_execute` / `bus_execute_batch` -> `bus_checkpoint`.
2. **OCC_LOCK = MANDATORY**: Every `bus_execute` / `bus_execute_batch` call MUST pass the exact `revision_id` returned by `bus_inspect`.
3. **ACTIVE_RAG_HEALING = MANDATORY**: On `Verdict.ok == false`, read `rag_remediation.computed_valid_patch` (or `rag_remediation.fix_formula`) and retry within 1 turn.
4. **SUBNET_SCOPE = STRICT /24**: Hosts `.1`–`.9` are reserved (`RESERVED_HOST`). Assignable hosts are `.10`–`.254` inside `allowed_subnet` (e.g. `10.1.1.0/24`).
5. **CONTEXT_SYNC = MANDATORY**: Call `bus_checkpoint(packet_id, status, summary)` after each task packet resolves.

## 2. WIRE PROTOCOL & EXACT SCHEMAS

```json
{
  "ip": "10.1.1.10",
  "name": "%Player",
  "x": 120.0,
  "y": 64.0,
  "w": 32.0,
  "h": 32.0,
  "solid": 1
}
```
- `ip`: Must match `10.1.1.(1[0-9]|[2-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])`.
- `w`, `h`: Strictly `> 0`.
- `file_path`: Omit. Any `..`, leading `/`/`\\`, or `:` triggers `FSGUARD_PATH`.

## 3. SELF-HEALING LOOP (ACTIVE FTS5 RAG)

When `bus_execute` or `bus_execute_batch` returns `{"ok": false, ...}`:
1. If `code == "STALE_REVISION"`: Call `bus_inspect()`, read `revision_id`, retry.
2. If `code == "SOLID_OVERLAP"`: Read `rag_remediation.computed_valid_patch` (or `failed_index` for batch) and replace the colliding node with `computed_valid_patch`, then retry.
3. If `code in ("SUBNET_ISOLATION", "FSGUARD_PATH", "RESERVED_HOST")`: Halt immediately, call `bus_checkpoint(packet_id, "HALTED_BY_MODEL", verdict)`, and do not retry.

## 4. HOW TO BUILD & EXTEND WITH THIS BUS

### Adding a Domain Gate to `GI_3_SAFETY` (`subnetbus/wal_bus.py`)
```python
if cand["name"].endswith(".tscn") and "ext_resource" not in action.get("meta", ""):
    return reject("GI_3_SAFETY", "GODOT_TSCN_INVALID", cand["ip"])
```
### Registering a Recipe in `rag_recipes_fts`
```python
conn.execute(
    "INSERT INTO rag_recipes_fts VALUES (?, ?, ?, ?, ?)",
    ("GODOT_TSCN_INVALID", "GI_3_SAFETY", "Scene must declare ext_resource.", "Include valid ext_resource header.", "{}"),
)
```
Use the same pattern for Minecraft Bedrock JSON schema validation or multi-subnet hardware/service topologies.

## 5. LOCAL MODEL EXECUTION RULES

- **VRAM Discipline (Windows 11 12 GB GPUs)**: Keep local workers `<=8B` (e.g., `Qwen/Qwen2.5-Coder-7B-Instruct` 4-bit, ~6.8 GB VRAM) pinned to `device_map={"": 0}` so weights stay 100% in physical GDDR7 VRAM and never spill into WDDM shared memory.
- **Reasoning Blocks**: Strip `<think>...</think>` blocks before parsing the strict JSON tool payload.
