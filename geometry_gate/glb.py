"""Strict GLB 2.0 static indexed-triangle subset; no I/O, renderer, or repair."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import struct
from typing import Any

PARSER_PROFILE = "glb2-static-indexed-v1"
MAX_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_OBJECTS = 128
MAX_POSITIONS = 100_000  # instantiated, not just unique accessors
MAX_INDICES = 300_000
MAX_ABS_LOCAL = 1e12
MAX_ABS_WORLD = 1e15
JSON_CHUNK = 0x4E4F534A
BIN_CHUNK = 0x004E4942
Matrix = tuple[float, ...]
Vec3 = tuple[float, float, float]

IDENTITY: Matrix = (1.0, 0.0, 0.0, 0.0,
                    0.0, 1.0, 0.0, 0.0,
                    0.0, 0.0, 1.0, 0.0,
                    0.0, 0.0, 0.0, 1.0)


@dataclass(frozen=True, slots=True)
class Primitive:
    primitive_index: int
    positions: tuple[Vec3, ...]
    indices: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class NodeTransform:
    node_index: int
    parent_index: int | None
    children: tuple[int, ...]
    mesh_index: int | None
    local_matrix: Matrix
    world_matrix: Matrix


@dataclass(frozen=True, slots=True)
class MeshInstance:
    node_index: int
    mesh_index: int
    local_matrix: Matrix
    world_matrix: Matrix
    primitives: tuple[Primitive, ...]


@dataclass(frozen=True, slots=True)
class ParsedGLB:
    sha256: str | None
    byte_length: int
    status: str
    reason: str
    scene_index: int | None = None
    instances: tuple[MeshInstance, ...] = ()
    nodes: tuple[NodeTransform, ...] = ()
    scene_roots: tuple[int, ...] = ()


class _Reject(Exception):
    def __init__(self, reason: str, *, unsupported: bool = False):
        self.reason = reason
        self.status = "unsupported" if unsupported else "invalid"


def _invalid(reason: str) -> None:
    raise _Reject(reason)


def _unsupported(reason: str) -> None:
    raise _Reject(reason, unsupported=True)


def _int(value: Any, reason: str = "invalid_integer", minimum: int = 0,
         maximum: int | None = None) -> int:
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        _invalid(reason)
    return value


def _index(value: Any, length: int) -> int:
    return _int(value, "index_reference_out_of_range", maximum=length - 1)


def _number(value: Any, *, bound: float = MAX_ABS_LOCAL) -> float:
    if type(value) not in (int, float):
        _invalid("invalid_numeric_type")
    try:
        v = float(value)
    except OverflowError:
        _invalid("nonfinite_number")
    if not math.isfinite(v):
        _invalid("nonfinite_number")
    if abs(v) > bound:
        _unsupported("numeric_magnitude_limit")
    return v


def _vector(value: Any, size: int) -> tuple[float, ...]:
    if type(value) is not list or len(value) != size:
        _invalid("invalid_vector_shape")
    return tuple(_number(x) for x in value)


def _object(value: Any, allowed: set[str], required: set[str] = set()) -> dict[str, Any]:
    if type(value) is not dict:
        _invalid("invalid_object")
    if not required <= value.keys():
        _invalid("missing_required_field")
    if value.keys() - allowed:
        _unsupported("unsupported_field")
    if "name" in value and type(value["name"]) is not str:
        _invalid("invalid_name")
    return value


def _array(value: Any, *, minimum: int = 1, maximum: int = MAX_OBJECTS) -> list[Any]:
    if type(value) is not list or len(value) < minimum:
        _invalid("invalid_array")
    if len(value) > maximum:
        _unsupported("object_count_limit")
    return value


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for k, v in pairs:
        if k in result:
            _invalid("duplicate_json_key")
        result[k] = v
    return result


def _finite_json_float(text: str) -> float:
    v = float(text)
    if not math.isfinite(v):
        _invalid("nonfinite_json_number")
    return v


def _bounded_json_int(text: str) -> int:
    # More than enough for every supported field; avoid arbitrary big-int work.
    if len(text) > 32:
        _unsupported("json_integer_limit")
    return int(text)


def _no_constant(_: str) -> None:
    _invalid("nonfinite_json_number")


def _bound_json_structure(raw: bytes) -> None:
    # Avoid adversarial recursion and excessive decoded tiny containers before
    # passing JSON text to the stdlib decoder. Strings/escapes are not structural.
    depth = tokens = 0
    in_string = escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == 92:  # backslash
                escaped = True
            elif ch == 34:
                in_string = False
            continue
        if ch == 34:
            in_string = True
            tokens += 1
        elif ch in (123, 91):  # { [
            depth += 1
            tokens += 1
            if depth > 32:
                _unsupported("json_nesting_limit")
        elif ch in (125, 93):  # } ]
            depth -= 1
            if depth < 0:
                _invalid("invalid_json")
        elif ch in (44, 58):  # , :
            tokens += 1
        if tokens > 100_000:
            _unsupported("json_structure_limit")
    if depth != 0 or in_string:
        _invalid("invalid_json")


def _chunks(data: bytes) -> tuple[dict[str, Any], memoryview]:
    if len(data) < 28:
        _invalid("truncated_glb")
    magic, version, length = struct.unpack_from("<4sII", data)
    if magic != b"glTF":
        _invalid("bad_magic")
    if version != 2:
        _unsupported("unsupported_glb_version")
    if length != len(data):
        _invalid("declared_glb_length_mismatch")
    jlen, jtype = struct.unpack_from("<II", data, 12)
    if jtype != JSON_CHUNK or jlen == 0 or jlen % 4:
        _invalid("invalid_json_chunk")
    if jlen > MAX_JSON_BYTES:
        _unsupported("json_size_limit")
    jend = 20 + jlen
    if jend + 8 > len(data):
        _invalid("truncated_json_or_bin_header")
    blen, btype = struct.unpack_from("<II", data, jend)
    if btype != BIN_CHUNK:
        _unsupported("unsupported_chunk_type")
    if not blen or blen % 4:
        _invalid("invalid_bin_chunk")
    end = jend + 8 + blen
    if end > len(data):
        _invalid("truncated_bin_chunk")
    if end != len(data):
        _unsupported("additional_chunks")
    raw = data[20:jend]
    # Canonical subset: JSON ends at its object, followed by 0--3 ASCII spaces.
    # Other valid JSON representations are not claimed to be supported.
    payload = raw.rstrip(b" ")
    if len(raw) - len(payload) > 3 or not payload.endswith(b"}"):
        _unsupported("noncanonical_json_padding")
    _bound_json_structure(raw)
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                         parse_float=_finite_json_float, parse_int=_bounded_json_int,
                         parse_constant=_no_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        _invalid("invalid_json")
    if type(obj) is not dict:
        _invalid("invalid_root")
    return obj, memoryview(data)[jend + 8:end]


@dataclass(frozen=True, slots=True)
class _View:
    offset: int
    length: int
    stride: int | None
    target: int | None


@dataclass(frozen=True, slots=True)
class _Accessor:
    view: int
    offset: int
    component: int
    count: int
    kind: str
    minimum: tuple[float, ...] | None
    maximum: tuple[float, ...] | None


def _views(root: dict[str, Any], binary: memoryview) -> tuple[_View, ...]:
    buffers = _array(root["buffers"], maximum=1)
    b = _object(buffers[0], {"byteLength", "name"}, {"byteLength"})
    n = _int(b["byteLength"], "invalid_buffer_length", minimum=1)
    if n > len(binary) or len(binary) - n > 3:
        _invalid("declared_buffer_length_mismatch")
    if any(binary[n:]):
        _invalid("nonzero_bin_padding")
    out = []
    for raw in _array(root["bufferViews"]):
        v = _object(raw, {"buffer", "byteOffset", "byteLength", "byteStride", "target", "name"},
                    {"buffer", "byteLength"})
        _index(v["buffer"], 1)
        offset = _int(v.get("byteOffset", 0), "invalid_buffer_view_offset")
        length = _int(v["byteLength"], "invalid_buffer_view_length", minimum=1)
        if offset + length > n:
            _invalid("buffer_view_out_of_bounds")
        stride = None
        if "byteStride" in v:
            stride = _int(v["byteStride"], "invalid_byte_stride", minimum=4, maximum=252)
            if stride % 4:
                _invalid("invalid_byte_stride")
        target = None
        if "target" in v:
            target = _int(v["target"], "invalid_view_target")
            if target not in (34962, 34963):
                _invalid("invalid_view_target")
        out.append(_View(offset, length, stride, target))
    return tuple(out)


def _accessors(root: dict[str, Any], views: tuple[_View, ...]) -> tuple[_Accessor, ...]:
    out = []
    for raw in _array(root["accessors"]):
        a = _object(raw, {"bufferView", "byteOffset", "componentType", "count", "type",
                          "normalized", "min", "max", "name"},
                    {"bufferView", "componentType", "count", "type"})
        v = _index(a["bufferView"], len(views))
        offset = _int(a.get("byteOffset", 0), "invalid_accessor_offset")
        component = _int(a["componentType"], "invalid_component_type")
        kind = a["type"]
        if type(kind) is not str:
            _invalid("invalid_accessor_type")
        if (component, kind) == (5126, "VEC3"):
            dimensions, limit = 3, MAX_POSITIONS
        elif component in (5121, 5123, 5125) and kind == "SCALAR":
            dimensions, limit = 1, MAX_INDICES
        else:
            _unsupported("unsupported_accessor_format")
        norm = a.get("normalized", False)
        if type(norm) is not bool:
            _invalid("invalid_normalized")
        if norm:
            _unsupported("normalized_accessor")
        count = _int(a["count"], "invalid_accessor_count", minimum=1)
        if count > limit:
            _unsupported("geometry_count_limit")
        extrema = []
        for key in ("min", "max"):
            if key not in a:
                extrema.append(None)
            elif component == 5126:
                vals = _vector(a[key], dimensions)
                # glTF float32 accessors use extrema represented in the same component
                # type; JSON rounded decimal spellings are compared after float32 roundtrip.
                extrema.append(tuple(struct.unpack("<f", struct.pack("<f", x))[0] for x in vals))
            else:
                vals = a[key]
                if type(vals) is not list or len(vals) != 1:
                    _invalid("invalid_accessor_extrema")
                max_component = {5121: 255, 5123: 65535, 5125: 4294967295}[component]
                extrema.append((float(_int(vals[0], "invalid_accessor_extrema",
                                            maximum=max_component)),))
        if component == 5126 and (extrema[0] is None or extrema[1] is None):
            _invalid("missing_position_extrema")
        if extrema[0] is not None and extrema[1] is not None and any(
                x > y for x, y in zip(extrema[0], extrema[1])):
            _invalid("invalid_accessor_extrema")
        view = views[v]
        comp_size = {5121: 1, 5123: 2, 5125: 4, 5126: 4}[component]
        element = dimensions * comp_size
        if offset % comp_size or (view.offset + offset) % comp_size:
            _invalid("misaligned_accessor")
        if component == 5126 and (offset % 4 or (view.offset + offset) % 4):
            _invalid("misaligned_position")
        if component != 5126 and view.stride is not None:
            _unsupported("strided_indices")
        step = view.stride if view.stride is not None else element
        if step < element or (view.stride is not None and offset + element > step):
            _invalid("invalid_accessor_stride")
        if offset + (count - 1) * step + element > view.length:
            _invalid("accessor_out_of_bounds")
        if view.target is not None and view.target != (34962 if component == 5126 else 34963):
            _invalid("accessor_target_mismatch")
        out.append(_Accessor(v, offset, component, count, kind, extrema[0], extrema[1]))
    return tuple(out)


def _decode(accessor: _Accessor, view: _View, binary: memoryview
            ) -> tuple[Vec3, ...] | tuple[int, ...]:
    if accessor.component == 5126:
        stride = view.stride or 12
        start = view.offset + accessor.offset
        values = tuple(struct.unpack_from("<3f", binary, start + i * stride)
                       for i in range(accessor.count))
        for p in values:
            for v in p:
                if not math.isfinite(v):
                    _invalid("nonfinite_position")
                if abs(v) > MAX_ABS_LOCAL:
                    _unsupported("numeric_magnitude_limit")
        mn = tuple(min(p[d] for p in values) for d in range(3))
        mx = tuple(max(p[d] for p in values) for d in range(3))
    else:
        fmt = {5121: "<B", 5123: "<H", 5125: "<I"}[accessor.component]
        size = struct.calcsize(fmt)
        start = view.offset + accessor.offset
        values = tuple(struct.unpack_from(fmt, binary, start + i * size)[0]
                       for i in range(accessor.count))
        mn, mx = (min(values),), (max(values),)
        if mx[0] == {5121: 255, 5123: 65535, 5125: 4294967295}[accessor.component]:
            _invalid("primitive_restart_index")
    if accessor.minimum is not None and mn != accessor.minimum:
        _invalid("accessor_min_mismatch")
    if accessor.maximum is not None and mx != accessor.maximum:
        _invalid("accessor_max_mismatch")
    return values


def _matmul(a: Matrix, b: Matrix) -> Matrix:
    try:
        m = tuple(math.fsum(a[k * 4 + r] * b[c * 4 + k] for k in range(4))
                  for c in range(4) for r in range(4))
    except (ValueError, OverflowError):
        _unsupported("world_transform_limit")
    if not all(math.isfinite(x) and abs(x) <= MAX_ABS_WORLD for x in m):
        _unsupported("world_transform_limit")
    return m


def _node_matrix(node: dict[str, Any]) -> Matrix:
    if "matrix" in node:
        if any(k in node for k in ("translation", "rotation", "scale")):
            _invalid("matrix_and_trs")
        m = _vector(node["matrix"], 16)
        if (m[3], m[7], m[11], m[15]) != (0.0, 0.0, 0.0, 1.0):
            _invalid("nonaffine_matrix")
        # Node matrix must be decomposable into TRS, unlike accumulated world.
        columns = [m[i:i + 3] for i in (0, 4, 8)]
        units = [tuple(x / n for x in col) if (n := math.hypot(*col)) else None
                 for col in columns]
        for i in range(3):
            for j in range(i + 1, 3):
                if units[i] is not None and units[j] is not None and abs(
                        math.fsum(a*b for a, b in zip(units[i], units[j]))) > 1e-5:
                    _unsupported("non_trs_matrix")
        return m
    t = _vector(node.get("translation", [0.0, 0.0, 0.0]), 3)
    s = _vector(node.get("scale", [1.0, 1.0, 1.0]), 3)
    q = _vector(node.get("rotation", [0.0, 0.0, 0.0, 1.0]), 4)
    n = math.hypot(*q)
    if abs(n - 1.0) > 1e-6 or n == 0.0:
        _invalid("nonunit_quaternion")
    x, y, z, w = (v/n for v in q)
    sx, sy, sz = s
    return (
        (1.0 - 2.0*(y*y + z*z))*sx, (2.0*(x*y + z*w))*sx,
        (2.0*(x*z - y*w))*sx, 0.0,
        (2.0*(x*y - z*w))*sy, (1.0 - 2.0*(x*x + z*z))*sy,
        (2.0*(y*z + x*w))*sy, 0.0,
        (2.0*(x*z + y*w))*sz, (2.0*(y*z - x*w))*sz,
        (1.0 - 2.0*(x*x + y*y))*sz, 0.0,
        t[0], t[1], t[2], 1.0,
    )


def _hierarchy(root: dict[str, Any], mesh_count: int) -> tuple[tuple[int, ...], tuple[NodeTransform, ...]]:
    if _int(root["scene"], "invalid_scene") != 0:
        _unsupported("multiple_or_unselected_scene")
    scenes = _array(root["scenes"], maximum=1)
    scene = _object(scenes[0], {"nodes", "name"}, {"nodes"})
    raw_nodes = _array(root["nodes"])
    roots = tuple(_index(x, len(raw_nodes)) for x in _array(scene["nodes"]))
    if len(set(roots)) != len(roots):
        _invalid("duplicate_scene_root")
    children, meshes, local = [], [], []
    parents: list[int | None] = [None] * len(raw_nodes)
    for ix, raw in enumerate(raw_nodes):
        n = _object(raw, {"name", "mesh", "children", "matrix", "rotation",
                          "translation", "scale"})
        ch = tuple(_index(v, len(raw_nodes)) for v in _array(n.get("children", []), minimum=0))
        if len(set(ch)) != len(ch):
            _invalid("duplicate_child")
        for c in ch:
            if parents[c] is not None:
                _invalid("multiple_node_parents")
            parents[c] = ix
        children.append(ch)
        meshes.append(_index(n["mesh"], mesh_count) if "mesh" in n else None)
        local.append(_node_matrix(n))
    # Validate even unreachable nodes; a cycle must not hide in a discarded scene.
    marks = [0] * len(raw_nodes)
    def visit(i: int) -> None:
        if marks[i] == 1:
            _invalid("node_cycle")
        if marks[i] == 2:
            return
        marks[i] = 1
        for c in children[i]:
            visit(c)
        marks[i] = 2
    for i in range(len(raw_nodes)):
        visit(i)
    if any(parents[i] is not None for i in roots):
        _invalid("scene_root_has_parent")
    world: dict[int, Matrix] = {}
    def walk(i: int, parent: Matrix) -> None:
        m = _matmul(parent, local[i])
        world[i] = m
        for c in children[i]:
            walk(c, m)
    for i in roots:
        walk(i, IDENTITY)
    if len(world) != len(raw_nodes):
        _unsupported("unreachable_nodes")
    if set(x for x in meshes if x is not None) != set(range(mesh_count)):
        _unsupported("uninstantiated_mesh")
    return roots, tuple(NodeTransform(i, parents[i], children[i], meshes[i], local[i], world[i])
                        for i in range(len(raw_nodes)))


def _parse(data: bytes, digest: str) -> ParsedGLB:
    root, binary = _chunks(data)
    required = {"asset", "scene", "scenes", "nodes", "meshes", "buffers",
                "bufferViews", "accessors"}
    _object(root, required, required)
    asset = _object(root["asset"], {"version", "minVersion", "generator", "copyright"},
                    {"version"})
    if asset["version"] != "2.0" or asset.get("minVersion", "2.0") != "2.0":
        _unsupported("unsupported_asset_version")
    for key in ("generator", "copyright"):
        if key in asset and type(asset[key]) is not str:
            _invalid("invalid_asset_metadata")
    views = _views(root, binary)
    accessors = _accessors(root, views)
    raw_meshes = _array(root["meshes"])
    roots, nodes = _hierarchy(root, len(raw_meshes))

    mesh_specs: list[tuple[tuple[int, int], ...]] = []
    used_accessors: set[int] = set()
    view_roles: dict[int, int] = {}
    primitive_count = 0
    for raw_mesh in raw_meshes:
        mesh = _object(raw_mesh, {"name", "primitives"}, {"primitives"})
        specs = []
        for raw_primitive in _array(mesh["primitives"]):
            primitive_count += 1
            if primitive_count > MAX_OBJECTS:
                _unsupported("primitive_count_limit")
            p = _object(raw_primitive, {"attributes", "indices", "mode"},
                        {"attributes", "indices"})
            if _int(p.get("mode", 4), "invalid_primitive_mode") != 4:
                _unsupported("nontriangle_primitive")
            attrs = _object(p["attributes"], {"POSITION"}, {"POSITION"})
            pi = _index(attrs["POSITION"], len(accessors))
            ii = _index(p["indices"], len(accessors))
            pa, ia = accessors[pi], accessors[ii]
            if pa.component != 5126 or pa.kind != "VEC3" or ia.component not in (5121, 5123, 5125) or ia.kind != "SCALAR":
                _invalid("primitive_accessor_format_mismatch")
            if ia.count % 3:
                _invalid("incomplete_triangle")
            used_accessors.update((pi, ii))
            for ai in (pi, ii):
                a = accessors[ai]
                role = 34962 if a.component == 5126 else 34963
                if a.view in view_roles and view_roles[a.view] != role:
                    _unsupported("mixed_view_roles")
                view_roles[a.view] = role
            specs.append((pi, ii))
        mesh_specs.append(tuple(specs))
    if used_accessors != set(range(len(accessors))) or set(view_roles) != set(range(len(views))):
        _unsupported("unused_geometry_data")
    total_p = 0
    total_i = 0
    total_prims = 0
    for node in nodes:
        if node.mesh_index is not None:
            for pi, ii in mesh_specs[node.mesh_index]:
                total_p += accessors[pi].count
                total_i += accessors[ii].count
                total_prims += 1
                if total_p > MAX_POSITIONS or total_i > MAX_INDICES or total_prims > MAX_OBJECTS:
                    _unsupported("instantiated_geometry_limit")
    if total_prims == 0:
        _unsupported("no_indexed_geometry")

    decoded = tuple(_decode(a, views[a.view], binary) for a in accessors)
    mesh_prims = []
    for specs in mesh_specs:
        primitives = []
        for pindex, (pi, ii) in enumerate(specs):
            positions, indices = decoded[pi], decoded[ii]
            if max(indices) >= len(positions):
                _invalid("triangle_index_out_of_range")
            # Duplicate/degenerate faces are valid bytes but quality evidence downstream.
            primitives.append(Primitive(pindex, positions, indices))
        mesh_prims.append(tuple(primitives))
    instances = []
    for n in nodes:
        if n.mesh_index is None:
            continue
        prims = mesh_prims[n.mesh_index]
        m = n.world_matrix
        for p in prims:
            for x, y, z in p.positions:
                v = (m[0]*x + m[4]*y + m[8]*z + m[12],
                     m[1]*x + m[5]*y + m[9]*z + m[13],
                     m[2]*x + m[6]*y + m[10]*z + m[14])
                if not all(math.isfinite(vv) and abs(vv) <= MAX_ABS_WORLD for vv in v):
                    _unsupported("world_geometry_limit")
        instances.append(MeshInstance(n.node_index, n.mesh_index, n.local_matrix, n.world_matrix, prims))
    return ParsedGLB(digest, len(data), "valid", "bounded_static_subset", 0,
                     tuple(instances), nodes, roots)


def parse_glb(data: bytes) -> ParsedGLB:
    """Return typed exact byte evidence or fail closed, never partial geometry.

    Only already-selected immutable bytes. SHA is omitted for nonbytes/oversized
    input to bound work; every within-budget bytes input has an exact SHA.
    'valid' means accepted by this parser subset, not watertight/manifold,
    physically correct, safe object, source equivalence, or glTF conformance.
    """
    if type(data) is not bytes:
        return ParsedGLB(None, 0, "invalid", "immutable_bytes_required")
    n = len(data)
    if n > MAX_BYTES:
        return ParsedGLB(None, n, "unsupported", "glb_size_limit")
    digest = hashlib.sha256(data).hexdigest()
    try:
        return _parse(data, digest)
    except _Reject as exc:
        return ParsedGLB(digest, n, exc.status, exc.reason)
    except (struct.error, OverflowError, RecursionError):
        return ParsedGLB(digest, n, "invalid", "invalid_binary_or_numeric_structure")
