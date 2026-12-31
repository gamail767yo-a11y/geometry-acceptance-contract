# Static geometry observations (offline fixture)

Profile `indexed-world-measure-v1`. `geometry_gate.metrics.measure(parsed)` consumes the exact trusted immutable
`ParsedGLB` returned by the independently reviewed static GLB parser. It
measures benign selected scene triangles in world-space GLB metres. A typed
object manually fabricated with the same shape is only a synthetic observation:
source bytes, transform hierarchy and actual provenance are the parser/evidence
layer's responsibility. Exact `asset_sha256` is carried forward; an outer
contract must bind the selected bytes, metric profile and revisions.

The result is `GeometryMetrics(status, reason, asset_sha256, summary, instances)`;
`measured` means measurements exist, not that a model is acceptable. `unknown`
or `invalid` has no summary or partially usable instances. Each instance binds
node/mesh index, exact local/world affine column-major matrices, determinant
sign (`-1` reflected, `+1` normal, `None` uncertain) and per-primitive summary.
Totals include each selected instance, even repeated identical mesh instances.
No source scene modifications, rendering, network, repair or approval.

- AABB minimum/maximum and extents use **referenced transformed** vertices in
  world metres; stored POSITION and referenced counts differ if unused points
  exist. Triangle count includes duplicates and degenerates.
- Edge incidence is exact **primitive index** topology, with no implicit weld
  or cross-primitive/instance connectivity. Boundary means one incident
  nondegenerate face, non-manifold edge more than two. Two incidents in the
  same directed order imply inconsistent winding. Vertex link must form one
  cycle or one path; disconnected fans or branching links are non-manifold.
  Face components share edges, not merely points. Exact coincident unordered
  world-coordinate triples within a primitive count as extra duplicate faces
  (including different indices; no near-coincident tolerance). Repeated index
  or zero computed floating cross product is degenerate. Degenerate faces are
  excluded from edge/link/components, but remain counted and bounded in AABB.
- Closed, nondegenerate, nonduplicate, orientable index topology with consistent
  winding and manifold vertex links is necessary for a signed-volume observation.
  Each connected shell is translated to a reference vertex before tetrahedral
  terms are computed; `math.fsum` aggregates terms and values. The predeclared
  conservative cancellation check rejects uncertain determinant and zero/uncertain
  shell signed volume (`abs(sum)<=8*ulp(sum(abs(terms)))`). This is floating point,
  not exact arbitrary precision geometry or a user tolerance. Reflection flips
  signed orientation; a pure translation cannot change signed volume except
  floating-point representation. Singular/uncertain transforms cannot supply
  signed volume. Output `observed_signed_only` is measured algebraic m³;
  `signed_volume` sums signed shell values, while
  `absolute_component_signed_volume_sum` sums their absolute values. These
  differ under opposite winding/reflection. Either is an observation, **not**
  a physical volume, watertight/valid solid guarantee, subtractive cavity
  reasoning, union estimate, self-intersection test, or manufacturability
  certification. Overlapping/instanced shells may count repeatedly. Open index
  topology (including attribute seams) returns unknown volume; duplicates,
  degenerate faces, non-manifold or orientation mismatch invalidate volume.
  If any constituent is unknown/invalid, aggregate volume is null; no volume
  extrapolation. World bounds/triangle observations remain measured separately.

Hard caps: 100,000 stored instantiated vertices, 100,000 instantiated
triangles, 128 instances, 16,384 instantiated primitives, finite local absolute
coordinates <=1e12, matrix entries <=1e15, transformed absolute coordinates
<=1e15, and a cooperative monotonic 5-second compute deadline checked every
256 loop operations and at phase boundaries. Caller may tighten but not expand
resource/time caps. Work is bounded by input size (O(vertices+faces) expected,
subject to bounded dictionary/set hashing); the deadline is cooperative, not an
OS-enforced preemption or guaranteed real-time execution. On any cap no partial
metrics escape. Finite exact Python float coordinates/matrices, exact integral
indices and typed parser objects required. No invented tolerance after test.
At 99,996 triangles / 66,664 vertices in 8,333 analytic synthetic boxes, a
local isolated measurement completed in 2.527 seconds, approximately 140 MiB
process peak RSS including fixture and Python runtime. This is one synthetic
cloud observation, not a performance guarantee or imported-model benchmark.

Only original decorative box/triangular-prism fixtures are tested here. No
external object, material, CAD, weapon, manufacturing, arbitrary repair,
animated/skinned or inaccessible geometry is inferred. Actual provenance,
threshold/lock policy, supported parser scope and acceptance are separate gates.
