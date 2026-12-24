import hashlib
import ipaddress
import json
import os
import sqlite3
import time
from pathlib import Path

from .errors import BusError
from .fsguard import PathError, lexical_segments
from .geometry import AABB


def _node_aabb(node: dict) -> AABB:
    """Build a 2D or optional 3D `subnetbus.geometry.AABB` from a node/action dict."""
    if node.get("z") is not None or node.get("d") is not None:
        return AABB(node["x"], node["y"], node["w"], node["h"], node.get("z"), node.get("d"))
    return AABB(node["x"], node["y"], node["w"], node["h"])


def _aabb_overlap(a: dict, b: dict) -> bool:
    return _node_aabb(a).intersects(_node_aabb(b))


class SubnetBusWAL:
    """Transactional SQLite WAL + Active-RAG bus engine."""

    def __init__(
        self,
        db_path: str | Path,
        world_file: str | Path,
        allowed_subnet: str = "10.1.1.0/24",
        worker_id: str = "%SubnetBusWorker",
    ) -> None:
        self.db_path = Path(db_path)
        self.world_file = Path(world_file)
        self.allowed_subnet = ipaddress.ip_network(allowed_subnet)
        self.worker_id = worker_id
        self._init_db()
        self.drift_detected = self.verify_boot_drift()

    def _get_db(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        conn = self._get_db()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bus_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    revision_id INTEGER NOT NULL,
                    scene_sha256 TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS world_nodes (
                    ip TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    subnet TEXT NOT NULL,
                    x REAL NOT NULL, y REAL NOT NULL,
                    w REAL NOT NULL CHECK (w > 0),
                    h REAL NOT NULL CHECK (h > 0),
                    solid INTEGER NOT NULL DEFAULT 1,
                    updated_rev INTEGER NOT NULL
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS rag_recipes_fts USING fts5(
                    error_code, gate, rule_text, fix_formula, golden_packet_json
                );
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    worker_id TEXT NOT NULL,
                    op TEXT NOT NULL,
                    target_ip TEXT,
                    ok INTEGER NOT NULL,
                    gate TEXT,
                    error_code TEXT,
                    revision_id INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS context_checkpoints (
                    checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    worker_id TEXT NOT NULL,
                    packet_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    revision_id INTEGER NOT NULL,
                    summary_json TEXT NOT NULL
                );
                """
            )
            if not conn.execute("SELECT 1 FROM bus_meta WHERE id=1").fetchone():
                conn.execute("INSERT INTO bus_meta VALUES (1, 1, 'genesis', ?)", (time.time(),))
                conn.executemany(
                    "INSERT INTO rag_recipes_fts VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            "SOLID_OVERLAP",
                            "GI_3_SAFETY",
                            "Solid AABBs may touch edges (0.0 gap) but overlap > 1e-6 px is rejected.",
                            "Place target at collider.x - target.w (left snap) or collider.x + collider.w (right snap).",
                            '{"op":"upsert_node","ip":"10.1.1.15","name":"%Crate","x":168,"y":120,"w":32,"h":32,"solid":1}',
                        ),
                        (
                            "SUBNET_ISOLATION",
                            "GI_2_ISOLATION",
                            "Worker token is scoped strictly to its assigned /24 CIDR.",
                            "Abort cross-subnet read/write; only address hosts inside allowed_subnet.",
                            '{"op":"inspect","subnet":"10.1.1.0/24"}',
                        ),
                        (
                            "RESERVED_HOST",
                            "GI_1_BOUNDARY",
                            "Host octets .1 through .9 are reserved infrastructure gateways.",
                            "Allocate host octets .10 through .254 using next_free_ip from bus_inspect.",
                            '{"op":"upsert_node","ip":"10.1.1.16","name":"%Node","x":64,"y":64,"w":32,"h":32,"solid":1}',
                        ),
                        (
                            "STALE_REVISION",
                            "OCC_LOCK",
                            "base_revision does not match current bus_meta.revision_id.",
                            "Call bus_inspect() to fetch current revision_id and retry bus_execute().",
                            '{"op":"inspect","subnet":"10.1.1.0/24"}',
                        ),
                        (
                            "FSGUARD_PATH",
                            "GI_2_ISOLATION",
                            "Relative traversal (..), symlinks, or paths outside canonical world_file are blocked.",
                            "Omit file_path; bus_execute writes exclusively via O_NOFOLLOW to registered WORLD_FILE.",
                            '{"op":"upsert_node","ip":"10.1.1.16","name":"%Node","x":64,"y":64,"w":32,"h":32,"solid":1}',
                        ),
                        (
                            "INVALID_BOUNDS",
                            "GI_1_BOUNDARY",
                            "Node width (w) and height (h) must be strictly > 0.",
                            "Set w > 0 and h > 0.",
                            '{"op":"upsert_node","ip":"10.1.1.16","name":"%Node","x":64,"y":64,"w":32,"h":32,"solid":1}',
                        ),
                    ],
                )
        finally:
            conn.close()

    def verify_boot_drift(self) -> bool:
        """Verify world_file sha256 against bus_meta.scene_sha256 on boot."""
        conn = self._get_db()
        try:
            meta = conn.execute("SELECT scene_sha256 FROM bus_meta WHERE id=1").fetchone()
            if not meta or meta["scene_sha256"] == "genesis" or not self.world_file.exists():
                return False
            disk_sha = hashlib.sha256(self.world_file.read_bytes()).hexdigest()
            return disk_sha != meta["scene_sha256"]
        finally:
            conn.close()

    def _lookup_rag(self, conn: sqlite3.Connection, code: str) -> dict:
        row = conn.execute(
            "SELECT gate, rule_text, fix_formula, golden_packet_json FROM rag_recipes_fts WHERE error_code MATCH ?",
            (code,),
        ).fetchone()
        if not row:
            return {"rule": "Unknown gate violation", "fix": "Call bus_inspect()"}
        return {
            "gate": row["gate"],
            "rule": row["rule_text"],
            "fix_formula": row["fix_formula"],
            "golden_example": json.loads(row["golden_packet_json"]),
        }

    def lookup_top_recipes(self, query: str, limit: int = 3) -> list[dict]:
        """Return up to `limit` (default 3) verified rag_recipes_fts fixes matching query."""
        limit = max(1, min(int(limit), 10))
        conn = self._get_db()
        try:
            rows = conn.execute(
                "SELECT error_code, gate, rule_text, fix_formula, golden_packet_json "
                "FROM rag_recipes_fts WHERE rag_recipes_fts MATCH ? ORDER BY bm25(rag_recipes_fts) LIMIT ?",
                (query, limit),
            ).fetchall()
            out = []
            for r in rows:
                try:
                    golden = json.loads(r["golden_packet_json"])
                except Exception:
                    golden = r["golden_packet_json"]
                out.append({
                    "error_code": r["error_code"],
                    "gate": r["gate"],
                    "rule": r["rule_text"],
                    "fix_formula": r["fix_formula"],
                    "golden_example": golden,
                })
            return out
        except sqlite3.OperationalError:
            return []
        finally:
            conn.close()

    def upsert_rag_recipe(
        self,
        error_code: str,
        gate: str,
        rule_text: str,
        fix_formula: str,
        golden_packet_json: str,
    ) -> None:
        """Promote a verified Pure Steel recipe directly into rag_recipes_fts."""
        conn = self._get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM rag_recipes_fts WHERE error_code = ? AND gate = ?", (error_code, gate))
            conn.execute(
                "INSERT INTO rag_recipes_fts (error_code, gate, rule_text, fix_formula, golden_packet_json) VALUES (?, ?, ?, ?, ?)",
                (error_code, gate, rule_text, fix_formula, golden_packet_json),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _atomic_write_world(self, serialized: bytes) -> None:
        self.world_file.parent.mkdir(parents=True, exist_ok=True)
        real_parent = os.path.realpath(str(self.world_file.parent))
        real_target = os.path.realpath(str(self.world_file))
        if os.path.commonpath([real_parent, real_target]) != real_parent:
            raise PermissionError(f"Symlink escape blocked: {real_target}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(real_target, flags, 0o644)
        try:
            os.write(fd, serialized)
        finally:
            os.close(fd)

    def inspect(self, subnet: str = "10.1.1.0/24") -> dict:
        conn = self._get_db()
        try:
            meta = conn.execute("SELECT revision_id, scene_sha256 FROM bus_meta WHERE id=1").fetchone()
            net = ipaddress.ip_network(subnet)
            if net != self.allowed_subnet:
                conn.execute(
                    "INSERT INTO telemetry_events VALUES (NULL,?,?,?,?,0,'GI_2_ISOLATION','SUBNET_ISOLATION',?,?)",
                    (time.time(), self.worker_id, "bus_inspect", subnet, meta["revision_id"], json.dumps({"subnet": subnet})),
                )
                return {"ok": False, "code": "SUBNET_ISOLATION", "rag_remediation": self._lookup_rag(conn, "SUBNET_ISOLATION")}

            nodes = [dict(r) for r in conn.execute("SELECT * FROM world_nodes WHERE subnet=?", (subnet,)).fetchall()]
            used_octets = {int(n["ip"].split(".")[-1]) for n in nodes}
            next_free = next(f"10.1.1.{i}" for i in range(10, 255) if i not in used_octets)
            checkpoints = [
                dict(r)
                for r in conn.execute(
                    "SELECT packet_id, status, revision_id, summary_json FROM context_checkpoints ORDER BY checkpoint_id DESC LIMIT 5"
                ).fetchall()
            ]
            return {
                "ok": True,
                "revision_id": meta["revision_id"],
                "scene_sha256": meta["scene_sha256"],
                "drift_detected": self.drift_detected,
                "allowed_subnet": str(self.allowed_subnet),
                "next_free_ip": next_free,
                "nodes": nodes,
                "recent_checkpoints": checkpoints,
            }
        finally:
            conn.close()

    def execute(self, base_revision: int, action: dict) -> dict:
        return self.execute_batch(base_revision, [action], op_name="bus_execute")

    def execute_batch(self, base_revision: int, actions: list[dict], op_name: str = "bus_execute_batch") -> dict:
        conn = self._get_db()
        conn.execute("BEGIN IMMEDIATE")
        try:
            meta = conn.execute("SELECT revision_id, scene_sha256 FROM bus_meta WHERE id=1").fetchone()
            cur_rev = meta["revision_id"]

            def reject(gate: str, code: str, target_ip: str | None = None, extra: dict | None = None) -> dict:
                rag = self._lookup_rag(conn, code)
                if extra:
                    rag.update(extra)
                conn.execute("ROLLBACK")
                cur_ev = conn.execute(
                    "INSERT INTO telemetry_events VALUES (NULL,?,?,?,?,0,?,?,?,?)",
                    (time.time(), self.worker_id, op_name, target_ip, gate, code, cur_rev, json.dumps(actions)),
                )
                event_id = int(cur_ev.lastrowid) if cur_ev.lastrowid is not None else None
                top_recipes = []
                try:
                    rows = conn.execute(
                        "SELECT error_code, gate, rule_text, fix_formula, golden_packet_json "
                        "FROM rag_recipes_fts WHERE rag_recipes_fts MATCH ? ORDER BY bm25(rag_recipes_fts) LIMIT 3",
                        (f'"{code}" OR "{gate}"',),
                    ).fetchall()
                    top_recipes = [
                        {
                            "error_code": r["error_code"],
                            "gate": r["gate"],
                            "rule": r["rule_text"],
                            "fix_formula": r["fix_formula"],
                            "golden_example": json.loads(r["golden_packet_json"]),
                        }
                        for r in rows
                    ]
                except Exception:
                    pass
                scene_sha = meta["scene_sha256"] if "scene_sha256" in meta.keys() else ""
                ticket_id = "tkt-" + hashlib.sha256(
                    f"L2_GATE|{code}|{target_ip or ''}|{cur_rev}".encode("utf-8")
                ).hexdigest()[:16]
                shop_ticket = {
                    "schema": "mule.shop_ticket/v1",
                    "ticket_id": ticket_id,
                    "state_anchor": {
                        "engine": "engine-telemetry-bus",
                        "base_revision": cur_rev,
                        "scene_sha256": scene_sha,
                        "model_fingerprint": "",
                    },
                    "fault": {
                        "layer": "L2_GATE",
                        "gate": gate,
                        "code": code,
                        "severity": "ERROR",
                        "message": str(rag.get("rule") or code),
                    },
                    "locus": {
                        "target_file": str(self.world_file),
                        "node_ip": target_ip or "",
                        "entity_or_bone": target_ip or "",
                        "measured": extra.get("colliding_node") if extra else None,
                        "expected_bound": None,
                    },
                    "remediation": {
                        "computed_valid_patch": (extra or {}).get("computed_valid_patch") or rag.get("computed_valid_patch"),
                        "top_rag_recipes": top_recipes[:3],
                        "next_tool_hint": "bus_inspect" if code == "STALE_REVISION" else "bus_execute",
                    },
                }
                return {
                    "ok": False,
                    "revision_id": cur_rev,
                    "event_id": event_id,
                    "failed_gate": gate,
                    "code": code,
                    "rag_remediation": rag,
                    "shop_ticket": shop_ticket,
                }

            if type(base_revision) is not int or base_revision != cur_rev:
                return reject("OCC_LOCK", "STALE_REVISION", extra={"expected_revision": cur_rev})

            staged: list[dict] = []
            staged_by_ip: dict[str, dict] = {}
            existing_nodes = {
                r["ip"]: dict(r)
                for r in conn.execute("SELECT * FROM world_nodes WHERE solid = 1").fetchall()
            }

            for idx, action in enumerate(actions):
                if "file_path" in action and action["file_path"] is not None:
                    fp = action["file_path"]
                    if type(fp) is not str:
                        return reject("GI_2_ISOLATION", "FSGUARD_PATH", action.get("ip"), {"failed_index": idx})
                    if fp != "":
                        try:
                            lexical_segments(fp)
                        except PathError:
                            return reject("GI_2_ISOLATION", "FSGUARD_PATH", action.get("ip"), {"failed_index": idx})

                ip_obj = ipaddress.ip_address(action["ip"])
                if ip_obj not in self.allowed_subnet:
                    return reject("GI_2_ISOLATION", "SUBNET_ISOLATION", action.get("ip"), {"failed_index": idx})
                if int(action["ip"].split(".")[-1]) < 10:
                    return reject("GI_1_BOUNDARY", "RESERVED_HOST", action.get("ip"), {"failed_index": idx})
                solid = action.get("solid", 1)
                if type(solid) is not int or solid not in (0, 1):
                    return reject("GI_1_BOUNDARY", "INVALID_BOUNDS", action.get("ip"), {"failed_index": idx})
                try:
                    cand_box = _node_aabb(action)
                except (BusError, KeyError, TypeError, ValueError):
                    return reject("GI_1_BOUNDARY", "INVALID_BOUNDS", action.get("ip"), {"failed_index": idx})

                cand = {
                    "ip": action["ip"],
                    "name": action["name"],
                    "subnet": str(self.allowed_subnet),
                    "x": cand_box.x,
                    "y": cand_box.y,
                    "w": cand_box.w,
                    "h": cand_box.h,
                    "solid": solid,
                }
                if cand["solid"] == 1:
                    colliders = [
                        *(n for ip, n in existing_nodes.items() if ip != cand["ip"] and ip not in staged_by_ip),
                        *(n for ip, n in staged_by_ip.items() if ip != cand["ip"] and n["solid"] == 1),
                    ]
                    for od in colliders:
                        if _aabb_overlap(cand, od):
                            snap_left = {**cand, "x": od["x"] - cand["w"]}
                            return reject(
                                "GI_3_SAFETY",
                                "SOLID_OVERLAP",
                                cand["ip"],
                                {
                                    "failed_index": idx,
                                    "colliding_node": od,
                                    "computed_valid_patch": snap_left,
                                },
                            )
                staged.append(cand)
                staged_by_ip[cand["ip"]] = cand

            new_rev = cur_rev + 1
            for cand in staged:
                conn.execute(
                    """INSERT INTO world_nodes VALUES (:ip,:name,:subnet,:x,:y,:w,:h,:solid,:rev)
                       ON CONFLICT(ip) DO UPDATE SET name=:name,x=:x,y=:y,w=:w,h=:h,solid=:solid,updated_rev=:rev""",
                    {**cand, "rev": new_rev},
                )
            all_nodes = [dict(r) for r in conn.execute("SELECT * FROM world_nodes ORDER BY ip").fetchall()]
            serialized = json.dumps({"revision_id": new_rev, "nodes": all_nodes}, indent=2).encode("utf-8")
            new_sha = hashlib.sha256(serialized).hexdigest()
            self._atomic_write_world(serialized)

            conn.execute(
                "UPDATE bus_meta SET revision_id=?, scene_sha256=?, updated_at=? WHERE id=1",
                (new_rev, new_sha, time.time()),
            )
            cur_ev = conn.execute(
                "INSERT INTO telemetry_events VALUES (NULL,?,?,?,?,1,'COMMIT','OK',?,?)",
                (time.time(), self.worker_id, op_name, ",".join(c["ip"] for c in staged), new_rev, json.dumps(staged)),
            )
            event_id = int(cur_ev.lastrowid) if cur_ev.lastrowid is not None else None
            conn.execute("COMMIT")
            res = {"ok": True, "revision_id": new_rev, "event_id": event_id, "scene_sha256": new_sha}
            if op_name == "bus_execute" and len(staged) == 1:
                res["committed_node"] = staged[0]
            else:
                res["committed_nodes"] = staged
            return res
        except Exception as exc:
            conn.execute("ROLLBACK")
            return {"ok": False, "code": "INTERNAL_BUS_ERROR", "detail": str(exc)}
        finally:
            conn.close()

    def checkpoint(self, packet_id: str, status: str, summary: dict) -> dict:
        conn = self._get_db()
        try:
            rev = conn.execute("SELECT revision_id FROM bus_meta WHERE id=1").fetchone()["revision_id"]
            cur_cp = conn.execute(
                "INSERT INTO context_checkpoints VALUES (NULL,?,?,?,?,?,?)",
                (time.time(), self.worker_id, packet_id, status, rev, json.dumps(summary)),
            )
            cp_id = int(cur_cp.lastrowid) if cur_cp.lastrowid is not None else None
            return {"ok": True, "saved_checkpoint": packet_id, "checkpoint_id": cp_id, "revision_id": rev}
        finally:
            conn.close()
