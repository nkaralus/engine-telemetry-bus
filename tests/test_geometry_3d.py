import pytest
from subnetbus.errors import BusError
from subnetbus.geometry import AABB, find_overlaps
from subnetbus.registry import Registry


def test_aabb_3d_overlap_and_separation():
    a = AABB(0, 0, 10, 10, z=0, d=10)
    b_separated_z = AABB(0, 0, 10, 10, z=10, d=10)
    b_overlap_z = AABB(0, 0, 10, 10, z=5, d=10)

    assert not a.intersects(b_separated_z)
    assert a.intersects(b_overlap_z)
    assert find_overlaps(a, [("%B", b_separated_z)]) == []
    assert find_overlaps(a, [("%B", b_overlap_z)]) == [("%B", 5.0)]


def test_aabb_3d_validation():
    with pytest.raises(BusError):
        AABB(0, 0, 10, 10, z=0)
    with pytest.raises(BusError):
        AABB(0, 0, 10, 10, z=0, d=0)
    parsed = AABB.from_dict({"x": 1, "y": 2, "w": 3, "h": 4, "z": 5, "depth": 6})
    assert parsed.to_dict() == {"x": 1.0, "y": 2.0, "w": 3.0, "h": 4.0, "z": 5.0, "d": 6.0}


def test_registry_sync_nodes():
    reg = Registry()
    reg.add_subnet("10.1.1.0/24", world_bounds=AABB(0, 0, 1000, 1000, z=0, d=1000))
    nodes = reg.sync_nodes(
        "10.1.1.0/24",
        [
            ("%Wall", AABB(100, 0, 10, 10, z=0, d=10)),
            ("%Player", AABB(0, 0, 10, 10, z=0, d=10)),
        ],
    )
    assert [n.name for n in nodes] == ["%Player", "%Wall"]
    updated = reg.sync_nodes("10.1.1.0/24", [("%Player", AABB(20, 0, 10, 10, z=0, d=10))])
    assert updated[0].bounds.x == 20.0
