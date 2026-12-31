"""Bounded world-space observations of a trusted, static GLB parser output.

Computes measured indexed triangle quantities, not a physical solid/union,
self-intersection test, manufacturing check, or approval. No I/O or repair.
"""
from dataclasses import dataclass
import math
import time

from .glb import ParsedGLB, MeshInstance, Primitive

METRICS_PROFILE = "indexed-world-measure-v1"
MAX_PARSER_OBJECTS = 128
MAX_PARSER_BYTES = 32 * 1024 * 1024
MAX_VERTICES = 100_000
MAX_TRIANGLES = 100_000
MAX_INSTANCES = 128
MAX_PRIMITIVES = 16_384
MAX_SECONDS = 5.0
MAX_LOCAL_ABS = 1e12
MAX_WORLD_ABS = 1e15
MAX_MATRIX_ABS = 1e15
_HEX = frozenset('0123456789abcdef')


@dataclass(frozen=True)
class Limits:
    """Optional tighter resource caps, never wider than module ceilings."""
    max_vertices: int = MAX_VERTICES
    max_triangles: int = MAX_TRIANGLES
    max_instances: int = MAX_INSTANCES
    max_primitives: int = MAX_PRIMITIVES
    max_seconds: float = MAX_SECONDS


Vec3 = tuple[float, float, float]


@dataclass(frozen=True)
class Metrics:
    instance_count: int
    primitive_count: int
    vertex_count: int  # all instantiated stored POSITION entries
    referenced_vertices: int  # distinct referenced indices per primitive
    triangle_count: int  # includes duplicate/degenerate triangles
    aabb_min: Vec3
    aabb_max: Vec3
    extents: Vec3
    boundary_edges: int
    non_manifold_edges: int
    non_manifold_vertices: int
    duplicate_faces: int  # extra exact coincident triangles, within primitive
    degenerate_faces: int
    inconsistent_orientation_edges: int
    components: int  # edge-connected nondegenerate face components, per primitive
    signed_volume: float | None
    absolute_component_signed_volume_sum: float | None
    volume_status: str
    volume_reason: str
    reflected_instances: int


@dataclass(frozen=True)
class PrimitiveMetrics:
    primitive_index: int
    summary: Metrics


@dataclass(frozen=True)
class InstanceMetrics:
    node_index: int
    mesh_index: int
    local_matrix: tuple[float, ...]
    world_matrix: tuple[float, ...]
    determinant_sign: int | None  # None = singular/numerically uncertain
    summary: Metrics
    primitives: tuple[PrimitiveMetrics, ...]


@dataclass(frozen=True)
class GeometryMetrics:
    status: str  # measured | unknown | invalid
    reason: str
    asset_sha256: str | None
    summary: Metrics | None
    instances: tuple[InstanceMetrics, ...]

    def __getattr__(self, name):
        # Convenience for consumers; canonical dataclass includes summary only.
        if name in Metrics.__dataclass_fields__:
            summary = object.__getattribute__(self, 'summary')
            return None if summary is None else getattr(summary, name)
        raise AttributeError(name)


class _Rejected(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


def _invalid(reason):
    raise _Rejected('invalid', reason)


def _unknown(reason):
    raise _Rejected('unknown', reason)


def _int(value, minimum=0, maximum=MAX_PRIMITIVES):
    return type(value) is int and minimum <= value <= maximum


def _float(value, cap):
    return type(value) is float and math.isfinite(value) and abs(value) <= cap


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in _HEX for c in value)


def _limits_valid(value):
    return (type(value) is Limits
            and _int(value.max_vertices, 1, MAX_VERTICES)
            and _int(value.max_triangles, 1, MAX_TRIANGLES)
            and _int(value.max_instances, 1, MAX_INSTANCES)
            and _int(value.max_primitives, 1, MAX_PRIMITIVES)
            and type(value.max_seconds) is float and math.isfinite(value.max_seconds)
            and 0.0 < value.max_seconds <= MAX_SECONDS)


class _Budget:
    def __init__(self, duration):
        self.deadline = time.monotonic() + duration
        self.work = 0

    def check(self):
        if time.monotonic() >= self.deadline:
            _unknown('time_budget')

    def step(self):
        self.work += 1
        if self.work & 255 == 0:
            self.check()


def _matrix(m):
    if (type(m) is not tuple or len(m) != 16
            or any(not _float(x, MAX_MATRIX_ABS) for x in m)
            or (m[3], m[7], m[11], m[15]) != (0., 0., 0., 1.)):
        _invalid('invalid_affine_matrix')


def _det_terms(a, b, c):
    return (a[0]*b[1]*c[2], a[1]*b[2]*c[0], a[2]*b[0]*c[1],
            -a[2]*b[1]*c[0], -a[1]*b[0]*c[2], -a[0]*b[2]*c[1])


def _stable_sign(terms):
    total = math.fsum(terms)
    magnitude = math.fsum(abs(v) for v in terms)
    # Predeclared conservative cancellation condition, not a user area tolerance.
    if abs(total) <= 8 * math.ulp(magnitude):
        return None
    return 1 if total > 0 else -1


def _determinant_sign(m):
    return _stable_sign(_det_terms(m[0:3], m[4:7], m[8:11]))


def _world_point(p, m):
    if type(p) is not tuple or len(p) != 3 or any(not _float(x, MAX_LOCAL_ABS) for x in p):
        _invalid('invalid_position')
    x, y, z = p
    w = tuple(math.fsum((m[i]*x, m[i+4]*y, m[i+8]*z, m[i+12])) for i in range(3))
    if any(not _float(q, MAX_WORLD_ABS) for q in w):
        _unknown('world_coordinate_bound')
    return w


def _subtract(a, b):
    return (a[0]-b[0], a[1]-b[1], a[2]-b[2])


def _cross(a, b):
    return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])


def _bbox(points, budget):
    lo, hi = list(points[0]), list(points[0])
    for p in points:
        budget.step()
        for i in range(3):
            lo[i] = min(lo[i], p[i]); hi[i] = max(hi[i], p[i])
    return tuple(lo), tuple(hi)


def _extents(lo, hi):
    return tuple(hi[i]-lo[i] for i in range(3))


class _Union:
    def __init__(self, size):
        self.parents = list(range(size))
        self.rank = bytearray(size)

    def root(self, a):
        while self.parents[a] != a:
            self.parents[a] = self.parents[self.parents[a]]
            a = self.parents[a]
        return a

    def join(self, a, b):
        a, b = self.root(a), self.root(b)
        if a == b:
            return
        if self.rank[a] < self.rank[b]:
            a, b = b, a
        self.parents[b] = a
        if self.rank[a] == self.rank[b]:
            self.rank[a] += 1


def _non_manifold_links(links, budget):
    """A used vertex link must be a single cycle or path (with boundary)."""
    bad = 0
    for edges in links.values():
        budget.step()
        adj = {}
        for a, b in edges:
            budget.step()
            adj.setdefault(a, []).append(b)
            adj.setdefault(b, []).append(a)
        degrees = 0
        impossible = False
        for neighbors in adj.values():
            budget.step()
            if len(neighbors) == 1:
                degrees += 1
            elif len(neighbors) != 2:
                impossible = True
        if impossible or degrees not in (0, 2):
            bad += 1
            continue
        first = next(iter(adj))
        seen, stack = {first}, [first]
        while stack:
            budget.step()
            a = stack.pop()
            for b in adj[a]:
                if b not in seen:
                    seen.add(b)
                    stack.append(b)
        if len(seen) != len(adj):
            bad += 1
    return bad


def _volume(groups, points, triangles, budget):
    """Stable per-edge-component reference point and fsum of tetrahedra.

    Return algebraic signed sum and sum of absolute component signed values.
    The absolute value is NOT a union/cavity/solid volume.
    """
    values = []
    for face_ids in groups.values():
        budget.step()
        origin = points[triangles[face_ids[0]][0]]
        dets, magnitudes = [], []
        for face in face_ids:
            budget.step()
            ia, ib, ic = triangles[face]
            a, b, c = (_subtract(points[i], origin) for i in (ia, ib, ic))
            terms = _det_terms(a, b, c)
            dets.append(math.fsum(terms))
            magnitudes.append(math.fsum(abs(q) for q in terms))
        value6 = math.fsum(dets)
        magnitude6 = math.fsum(magnitudes)
        if abs(value6) <= 8 * math.ulp(magnitude6):
            return None, None, 'unknown', 'zero_or_uncertain_signed_component'
        values.append(value6 / 6.)
    return math.fsum(values), math.fsum(abs(v) for v in values), 'observed_signed_only', 'closed_oriented_index_topology_only'


def _primitive(primitive, m, determinant_sign, budget):
    points = []
    for p in primitive.positions:
        budget.step()
        points.append(_world_point(p, m))
    inds = primitive.indices
    used = set()
    tri = []
    for i in range(0, len(inds), 3):
        budget.step()
        row = inds[i:i+3]
        if any(not _int(q, 0, len(points)-1) for q in row):
            _invalid('invalid_triangle_index')
        tri.append(row)
        used.update(row)
    # AABB covers referenced vertices, including those in degenerate faces.
    actual = []
    for i in used:
        budget.step()
        actual.append(points[i])
    lo, hi = _bbox(actual, budget)
    duplicates = degenerate = 0
    geometric_seen = set()
    uni = _Union(len(tri))
    valid_faces = []
    links = {}
    edges = {} # sorted index pair -> [first face, incidence count, winding sum]
    for fi, (a, b, c) in enumerate(tri):
        budget.step()
        pa, pb, pc = points[a], points[b], points[c]
        key = tuple(sorted((pa,pb,pc)))
        if key in geometric_seen:
            duplicates += 1
        else:
            geometric_seen.add(key)
        if len({a,b,c}) != 3 or _cross(_subtract(pb, pa), _subtract(pc, pa)) == (0.,0.,0.):
            degenerate += 1
            continue
        valid_faces.append(fi)
        for v, j, k in ((a,b,c),(b,c,a),(c,a,b)):
            links.setdefault(v, []).append((j,k))
        for i,j in ((a,b),(b,c),(c,a)):
            pair = (i,j) if i < j else (j,i)
            direction = 1 if i < j else -1
            old = edges.get(pair)
            if old is None:
                edges[pair] = [fi, 1, direction]
            else:
                uni.join(fi,old[0])
                old[1] += 1
                old[2] += direction
    boundary = non_manifold = inconsistent = 0
    for _, n, direction in edges.values():
        budget.step()
        boundary += n == 1
        non_manifold += n > 2
        inconsistent += n == 2 and direction != 0
    vertex_bad = _non_manifold_links(links, budget)
    groups = {}
    for fi in valid_faces:
        budget.step()
        groups.setdefault(uni.root(fi), []).append(fi)
    sv = av = None
    if duplicates or degenerate or non_manifold or vertex_bad or inconsistent:
        status, reason = 'invalid', 'invalid_index_topology'
    elif boundary:
        status, reason = 'unknown', 'open_index_topology'
    elif determinant_sign is None:
        status, reason = 'unknown', 'uncertain_affine_orientation'
    else:
        sv,av,status,reason = _volume(groups, points, tri, budget)
    budget.check()
    return Metrics(0,1,len(points),len(used),len(tri),lo,hi,_extents(lo,hi),
                   boundary,non_manifold,vertex_bad,duplicates,degenerate,inconsistent,
                   len(groups),sv,av,status,reason,0)


def _aggregate(rows, *, instances, reflected):
    lo = tuple(min(r.aabb_min[i] for r in rows) for i in range(3))
    hi = tuple(max(r.aabb_max[i] for r in rows) for i in range(3))
    sv = av = None
    if any(r.volume_status == 'invalid' for r in rows):
        status, reason = 'invalid', 'invalid_constituent_topology'
    elif any(r.volume_status != 'observed_signed_only' for r in rows):
        status, reason = 'unknown', 'unknown_constituent_volume'
    else:
        sv = math.fsum(r.signed_volume for r in rows)
        av = math.fsum(r.absolute_component_signed_volume_sum for r in rows)
        status, reason = 'observed_signed_only', 'closed_oriented_index_topology_only'
    return Metrics(instances,sum(r.primitive_count for r in rows),sum(r.vertex_count for r in rows),
                   sum(r.referenced_vertices for r in rows),sum(r.triangle_count for r in rows),lo,hi,_extents(lo,hi),
                   sum(r.boundary_edges for r in rows),sum(r.non_manifold_edges for r in rows),
                   sum(r.non_manifold_vertices for r in rows),sum(r.duplicate_faces for r in rows),
                   sum(r.degenerate_faces for r in rows),sum(r.inconsistent_orientation_edges for r in rows),
                   sum(r.components for r in rows),sv,av,status,reason,reflected)


def measure(parsed: ParsedGLB, *, limits: Limits = Limits()) -> GeometryMetrics:
    """Measure static selected parser output. No partial result on invalid input/cap.

    This trusts the exact reviewed parser to bind its own bytes and world matrix
    to the hierarchy. A manually constructed dataclass is just a synthetic
    observation, NOT proof of source provenance. Top-level measured means that
    triangle measurements exist; volume_status is a separate, narrower gate.
    """
    digest = None
    try:
        if not _limits_valid(limits):
            _invalid('invalid_limits')
        if type(parsed) is not ParsedGLB:
            _invalid('invalid_parser_result')
        if _digest(parsed.sha256):
            digest = parsed.sha256
        if type(parsed.status) is str and parsed.status == 'unsupported':
            _unknown('unsupported_parser_result')
        if type(parsed.status) is not str or parsed.status != 'valid':
            _invalid('invalid_parser_result')
        if digest is None or not _int(parsed.byte_length, 1, MAX_PARSER_BYTES) or not _int(parsed.scene_index,0,MAX_PARSER_OBJECTS-1):
            _invalid('invalid_parser_identity')
        if type(parsed.instances) is not tuple or not parsed.instances:
            _invalid('invalid_instance_inventory')
        if len(parsed.instances) > limits.max_instances:
            _unknown('instance_budget')
        budget = _Budget(limits.max_seconds)
        node_ids = set()
        vertices = triangles = primitives = 0
        # Preflight all cheap counts, shape and transforms before allocating
        # world data/topology. Hard aggregate caps include repeated instances.
        for ins in parsed.instances:
            budget.step()
            if (type(ins) is not MeshInstance or not _int(ins.node_index,0,MAX_PARSER_OBJECTS-1)
                    or not _int(ins.mesh_index,0,MAX_PARSER_OBJECTS-1) or ins.node_index in node_ids
                    or type(ins.primitives) is not tuple or not ins.primitives):
                _invalid('invalid_instance_inventory')
            node_ids.add(ins.node_index)
            _matrix(ins.local_matrix); _matrix(ins.world_matrix)
            primitives += len(ins.primitives)
            if primitives > limits.max_primitives:
                _unknown('primitive_budget')
            primitive_ids = set()
            for prim in ins.primitives:
                budget.step()
                if (type(prim) is not Primitive or not _int(prim.primitive_index,0,MAX_PARSER_OBJECTS-1)
                        or prim.primitive_index in primitive_ids or type(prim.positions) is not tuple
                        or not prim.positions or type(prim.indices) is not tuple or not prim.indices
                        or len(prim.indices)%3 != 0):
                    _invalid('invalid_primitive_inventory')
                primitive_ids.add(prim.primitive_index)
                vertices += len(prim.positions); triangles += len(prim.indices)//3
                if vertices > limits.max_vertices:
                    _unknown('vertex_budget')
                if triangles > limits.max_triangles:
                    _unknown('triangle_budget')
        result = []
        for ins in parsed.instances:
            budget.check()
            sign = _determinant_sign(ins.world_matrix)
            rows = tuple(PrimitiveMetrics(p.primitive_index, _primitive(p,ins.world_matrix,sign,budget)) for p in ins.primitives)
            summary = _aggregate(tuple(row.summary for row in rows),instances=1,reflected=int(sign == -1))
            result.append(InstanceMetrics(ins.node_index,ins.mesh_index,ins.local_matrix,ins.world_matrix,sign,summary,rows))
        summary = _aggregate(tuple(r.summary for r in result),instances=len(result),reflected=sum(r.summary.reflected_instances for r in result))
        budget.check()
        return GeometryMetrics('measured','world_triangle_observations',digest,summary,tuple(result))
    except _Rejected as e:
        return GeometryMetrics(e.status,e.reason,digest,None,())
    except (OverflowError, ValueError, TypeError, AttributeError, IndexError):
        # No error text or raw parser input in diagnostic results.
        return GeometryMetrics('invalid','invalid_numeric_or_typed_geometry',digest,None,())
