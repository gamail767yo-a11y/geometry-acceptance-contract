# Static GLB evidence parser (offline synthetic prototype)

`geometry_gate.glb.parse_glb(bytes)` reads explicitly selected immutable bytes, never a path,
URL, manifest claim, external file, texture, renderer, user project, or native modeling tool.
No package dependencies outside Python 3 stdlib. The profile ID is
`glb2-static-indexed-v1`. It returns frozen typed numeric geometry and all reachable node
transforms only if that deliberately narrow subset is supported. Non-valid results have
no partial scene, instances, nodes, or roots. Every bounded byte input is hashed exactly;
oversize/non-bytes are rejected before hashing, with absent digest. Never emit raw JSON,
names, metadata, instructions or coordinates in a public report; this is a private input
to a subsequent evidence calculator and owner-authored contract.

### Supported subset and limits

GLB 2.0, explicit single selected scene index 0, exact total length, two ordered aligned
JSON and BIN chunks only, UTF-8 JSON root object and up to 3 trailing ASCII space bytes,
strict duplicate key and finite JSON number checks. One embedded buffer, declared
unpadded byte length, at most 3 zero BIN padding bytes. All bounded nodes, meshes,
accessors and buffer views must be used by the sole scene; no cycles, duplicate child,
multiple parent or unselected scene. A mesh can be instantiated multiple times, and
all nonmesh transform parents are retained with indices, parent, children, local and
accumulated world matrices. Names, asset generator and copyright strings are ignored,
never returned. Every unknown property is unsupported instead of silently ignored.

Strict indexed triangle mode 4, POSITION float32 VEC3, explicit unsigned scalar
5121/5123/5125 indices; maximum reserved primitive-restart value forbidden. POSITION
extrema required and checked against actual float32 data, optional index extrema
checked. Aligned offsets, validated bounds, and explicit optional vertex stride
(4-byte multiples, 4–252, element contained within first stride); no index stride.
Mixed view roles unsupported. POSITION and index data read little endian. Stored
vertex positions may be unreferenced; downstream metrics must state whether they
include only referenced vertices. glTF metres and Y-up, no unit guessing or conversion.

Column-major matrices: explicit affine TRS-decomposable local matrix (nonorthogonal
basis beyond 1e-5 unsupported) OR translation/rotation/scale, never both. Quaternion
must be unit length within 1e-6 and is normalized to interpret floating serialization.
Local matrix and accumulated parent × local matrix retained; accumulated world
nonuniform scale may generate shear. Finite bounded coordinates: abs local values
<= 1e12; world transformed values/matrix <= 1e15. Singular/reflected local transforms
may parse but are not certified as physically valid.

32MiB GLB, 4MiB JSON, 128 each nodes/meshes/accessors/views/unique and instantiated
primitives, 100,000 POSITION elements and 300,000 indices aggregated over all actual
instances (shared mesh copies charged each). JSON nesting >32 levels, >100,000 structural-start/delimiter tokens, and integer tokens >32 characters
unsupported. Read-only result, no geometry repair or safety-critical calculation.

### Unsupported

Anything outside the allowlist, including external URI, extra buffers/chunks,
materials/other vertex attributes, normalization, sparse, compression, extensions,
skins/animations/morphs/cameras/lights, other primitive modes, scene ambiguity and
unreachable data, is held without interpreting an alternate representation. This
is intentionally not a generic glTF validator/renderer or complete static asset
loader. No file system I/O, network, subprocess or GPU access in the parser. No model
data is acquired, no user asset examined, and no engineering, manufacture, FEA,
or safety-critical certification is implied. Valid means only the bounded subset was
decoded consistently; not uniqueness/manifoldness, watertightness, nonintersection,
real-world dimensional accuracy or visual equivalence. Downstream contracts apply
independently declared tolerances and must reject absent/unknown evidence.

Run own benign fixture tests:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`.

Based on public GLB/glTF 2.0 specification:
https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html
