# Geometry Acceptance Contract — deterministic fixture policy

This module checks an explicit predeclared contract on original, harmless
static decorative GLB fixture bytes. It is **not** a geometry generator,
modeller, general glTF conformance checker, proof of authentic source,
owner signature/authorization, self-intersection test, physical solid or
union-volume solver, engineering or manufacturing certification. It never
opens arbitrary file paths, launches Blender, executes an instruction,
uses network/credentials, or changes/reconstructs a model. All five authority/
readiness flags are false.

## Contract and binding

`geometry_gate.policy.evaluate_contract(contract, baseline_bytes,
candidate_bytes, *, baseline_revision, candidate_revision)` accepts exact
nonempty immutable bytes up to 32 MiB each and explicit distinct canonical
revision IDs. Each revision and actual SHA-256 digest must match its own
pinned declaration. Wrong revision or changed bytes are HOLD, never cached
permission or a decision on a different artifact. The contract is a *trusted
fixture declaration*, not proof someone approved it. A real owner approval
workflow and independently stored predeclared digest are outside this
module; do not create limits from observed candidate measurements to claim
an independent acceptance test.

Exact JSON shape:

- `schema = "geometry-gate.contract.v1"`, `units = "metres"` (glTF metres).
- `baseline`, `candidate` each exactly
  `{revision_id, sha256, dimension_bounds_m, volume_bounds_m3}`;
  dimension bounds: 3 ordered [min,max] intervals for world AABB extents
  x/y/z (not object origins), finite numbers in [0,1e9] metres;
  volume bounds: ordered finite [min,max] in [0,1e27] m³.
  Baseline itself must satisfy its own independently declared bounds.
- `tolerance` exactly `{length_m,matrix_abs,volume_m3}`, explicit
  nonnegative absolute limits at most 0.001 m, 1e-6 dimensionless matrix
  entry, 1e-6 m³ respectively. Apply bound±tolerance; transform linear
  entries compare matrix_abs, translation entries and world AABB/origin
  differences compare length_m. This is a small fixture constraint,
  not a numerical or machining standard.
- `protected_nodes`: nonempty unique list of explicit exact numeric node
  indices, at most 256 (parser is tighter). No wildcard or names. In this
  MVP **all** reachable static nodes, including those not listed and
  transform-only parent/group nodes, are protected by default. Missing
  explicitly selected nodes cannot pass. No add/remove/reparent/reorder,
  mesh index change, or changed local/world transforms/origins outside
  tolerances. glTF has no independent authoring pivot metadata; local
  and world affine origin (translation indices 12–14, column-major)
  are the supported observable pivot proxy. A compensated parent pivot
  change with identical visible world mesh is still caught.
- `allowed_mesh_changes`: at most 256 unique exact rows
  `{node_index,baseline_mesh_sha256,candidate_mesh_sha256}`. These permit
  **only** the explicitly predeclared difference in indexed local mesh
  content on existing mesh instances, with both exact fingerprints,
  not blanket approval for other changes. All transforms, hierarchy,
  mesh assignments and global candidate dimension/volume requirements
  remain protected. For shared mesh instances, enumerate every affected
  node. Missing/nonmesh scopes and mismatched fingerprints cannot pass.
  Contradictory identical before/after mesh digest, duplicate scopes,
  or allowances on identical artifact bytes are invalid contract HOLD.

`contract_fingerprint` hashes the exact validated JSON declaration by
SHA-256 of compact sorted-key ASCII JSON with finite standard JSON numbers.
Array order and int/float representation remain part of the binding. A
malformed declaration raises fixed ContractError. `mesh_fingerprint`
hashes the explicit trusted parser MeshInstance's mesh index, ordered
primitive index/counts, exact local position tuples as big-endian doubles
and triangle index stream as bounded big-endian uint64, all domain separated.
The helper is selection binding, not proof of an artifact's actual bytes;
evaluation independently re-parses exact pinned bytes. Node names, arbitrary
metadata, filenames, material, animation, skin, sparse/extension geometry,
and non-static content are not inferred or certified. No topology repair.

## Actual evidence and result

Independent parser profile `glb2-static-indexed-v1` and metric engine
`indexed-world-measure-v1` are called directly in the same trusted Python
application; unknown/mismatched profiles HOLD. Acceptance-profile label
`static-glb-2.0-single-component-signed-v1` describes additional restrictions.
No injected caller status/metric dictionary. Parse/result exact dataclass
types, content SHA, byte size, scene zero, all node parent/child/roots,
mesh instances and metric-instance matrices must reconcile; aggregate
world AABB must match the union of observed per-instance AABBs. The exact
positions/indices fingerprint and unedited mesh instance AABB comparisons
are bounded to parser's limits. Dependency exceptions fail closed and
never disclose raw errors.

World AABB extents and observed indexed-triangle topology counters
are reported when available. The volume check is only the magnitude of
the measured signed quantity for **one** indexed, closed, consistently
oriented, nondegenerate triangle component with zero boundary, nonmanifold
edge/vertex, duplicate/degenerate face, and orientation defects, and
finite positive signed magnitude agreeing with the absolute-component
sum. Unsupported, open, ambiguous, multi-component, degenerate, zero or
nonfinite volume is unknown (null), not 0. This condition does not prove
absence of self-intersection, a Boolean union/solid volume, physically valid
surface, real units outside this file, or engineering readiness.

Known out-of-contract measured constraint rows are FAIL. Missing/wrong/
unsupported or unreliable evidence is HOLD. Top verdict HOLD dominates
while any evidence is unknown; measured FAIL rows still remain visible.
Otherwise FAIL if any known violation, PASS only when *every* check
passes. Even PASS is scoped fixture evidence only, never authorization,
publication or technical certification.

Private report `geometry-gate.private-report.v1`: exact contract digest
(or null), acceptance-profile, safe tolerance record or null, baseline/
candidate pinned revision+SHA after binding, scene index or null, measured
dimensions/volume and declared bounds, nine topology counters or null,
fixed check rows `{rule_id,node_index,status,reason}`. The rule and optional
node index together uniquely identify row in the selected contract; global
13 checks once each for valid contract (invalid contract one HOLD row).
At most six checks per node; a transform-only node has five, with no
world-bounds check. No raw vertices/transforms are in the report.

`public_report(...,alias_key=...)` re-evaluates the actual bytes rather
than accepting an untrusted private report. `geometry-gate.public-report.v1`
shows only bounded safety-neutral metrics, declared ranges/tolerances,
closed-coded statuses/reasons and HMAC domain-separated contract/artifact/
node/check aliases with explicit trusted 32–64-byte key. No raw digest,
revision ID (which could resemble a token), node/mesh indices, file names,
positions or matrix coefficients; alias collisions fail closed. The key
is not serialized. No authentication or recipient scope is established.

All input bytes, declarations, modules and the alias key must be controlled
by the trusted host integration during evaluation. No temporal or durable
owner-approval/replay authority in this stateless policy; revisions and
digests bind only the selected pair. Independent evidence layer is separate.

## Actual verification

5 contract-shape/private-public tests + 15 integrated tests with separately
authored actual static GLB parser and measurements, and core's own analytic
decorative box/prism fixtures. 1000× scale and volume (1e9×) failure, closed
same-AABB excess-volume failure, preserved mesh world geometry but lost
parent/child local pivot failure, explicit scoped mesh edit success and
unlisted/incorrect allowance failure, extra transform-only node/reparent
failure, baseline bound mismatch, open/duplicate/degenerate/NaN/index/
unsupported geometry HOLD, malformed/nonfinite/duplicate contracts, wrong
revision/digest/unsupported profiles, missing nodes/foreign metric digest,
runtime failure, privacy and alias collision. **20/20 PASS**, no skips.

Profiles verified in exact dependency files:
- parser glb.py b12f2a62f66a87917382c977f8b8eb4229e04541706c3a10cdee280da6d9f109
- metrics.py 766e34f4e01ac8b4a4da59290ff201ed9cebc9dfb1113290197bf703722781cc
- core fixtures.py c3249e3166787d443d4fad5004873fa36e83ed40eb8b0a9fa5b09ecede8a616b

Independent review pending. Standalone integrated tests skip if independent
candidate modules not present; the actual test run imported all three
separate candidates without copying/modifying them and reported zero skips.
