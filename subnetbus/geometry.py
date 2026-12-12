"""2D axis-aligned bounding boxes and the pre-commit overlap guard."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Iterable, List, Mapping, Tuple

from .errors import BusError

__all__ = ["AABB", "find_overlaps", "MAX_COORD", "OVERLAP_TOLERANCE"]

MAX_COORD = 1.0e7
OVERLAP_TOLERANCE = 1.0e-6   # px. Touching edges are not an overlap.


def _num(v: Any, field: str) -> float:
    if type(v) not in (int, float):          # rejects bool, str, None
        raise BusError("BAD_BOUNDS", f"{field} must be a number")
    f = float(v)
    if not math.isfinite(f) or abs(f) > MAX_COORD:
        raise BusError("BAD_BOUNDS", f"{field} out of range")
    return f


@dataclass(frozen=True)
class AABB:
    x: float
    y: float
    w: float
    h: float
    z: float | None = None
    d: float | None = None

    def __post_init__(self):
        for f in ("x", "y", "w", "h"):
            object.__setattr__(self, f, _num(getattr(self, f), f))
        if self.w <= 0 or self.h <= 0:
            raise BusError("BAD_BOUNDS", "w and h must be > 0")
        if (self.z is None) != (self.d is None):
            raise BusError("BAD_BOUNDS", "z and d must both be provided for 3D bounds")
        if self.z is not None:
            object.__setattr__(self, "z", _num(self.z, "z"))
            object.__setattr__(self, "d", _num(self.d, "d"))
            if self.d <= 0:
                raise BusError("BAD_BOUNDS", "d must be > 0")

    @property
    def is_3d(self) -> bool:
        return self.z is not None and self.d is not None

    @property
    def right(self) -> float:
        return self.x + self.w

    @property
    def bottom(self) -> float:
        return self.y + self.h

    @property
    def back(self) -> float | None:
        return None if self.z is None or self.d is None else self.z + self.d

    def overlap_depth(self, o: "AABB") -> Tuple[float, float]:
        ox = min(self.right, o.right) - max(self.x, o.x)
        oy = min(self.bottom, o.bottom) - max(self.y, o.y)
        return max(ox, 0.0), max(oy, 0.0)

    def overlap_depth_3d(self, o: "AABB") -> Tuple[float, float, float]:
        ox, oy = self.overlap_depth(o)
        if not (self.is_3d and o.is_3d):
            return ox, oy, float("inf")
        oz = min(self.back, o.back) - max(self.z, o.z)
        return ox, oy, max(oz, 0.0)

    def intersects(self, o: "AABB", tolerance: float = OVERLAP_TOLERANCE) -> bool:
        ox, oy, oz = self.overlap_depth_3d(o)
        return ox > tolerance and oy > tolerance and oz > tolerance

    def contains(self, o: "AABB", tolerance: float = OVERLAP_TOLERANCE) -> bool:
        ok_2d = (o.x >= self.x - tolerance and o.y >= self.y - tolerance
                 and o.right <= self.right + tolerance and o.bottom <= self.bottom + tolerance)
        if not ok_2d:
            return False
        if self.is_3d and o.is_3d:
            return o.z >= self.z - tolerance and o.back <= self.back + tolerance
        return True

    def to_dict(self) -> dict:
        out = {"x": self.x, "y": self.y, "w": self.w, "h": self.h}
        if self.is_3d:
            out["z"] = self.z
            out["d"] = self.d
        return out

    @classmethod
    def from_dict(cls, d: Any) -> "AABB":
        if type(d) is not dict:
            raise BusError("BAD_BOUNDS", "bounds must be an object with x, y, w, h (and optional z, d/depth)")
        keys = set(d)
        if keys == {"x", "y", "w", "h"}:
            return cls(d["x"], d["y"], d["w"], d["h"])
        if keys == {"x", "y", "w", "h", "z", "d"}:
            return cls(d["x"], d["y"], d["w"], d["h"], d["z"], d["d"])
        if keys == {"x", "y", "w", "h", "z", "depth"}:
            return cls(d["x"], d["y"], d["w"], d["h"], d["z"], d["depth"])
        raise BusError("BAD_BOUNDS", "bounds must be an object with exactly x, y, w, h (or x, y, w, h, z, d)")


def find_overlaps(
    proposed: AABB, others: Iterable[Tuple[str, AABB]], tolerance: float = OVERLAP_TOLERANCE
) -> List[Tuple[str, float]]:
    """Return [(name, penetration_depth)] for every box that overlaps `proposed`,
    deepest first. Depth is the smaller axis overlap (the minimum translation)."""
    hits = []
    for name, box in others:
        ox, oy, oz = proposed.overlap_depth_3d(box)
        if ox > tolerance and oy > tolerance and oz > tolerance:
            depth = min(ox, oy, oz) if (proposed.is_3d and box.is_3d) else min(ox, oy)
            hits.append((name, depth))
    return sorted(hits, key=lambda t: (-t[1], t[0]))
