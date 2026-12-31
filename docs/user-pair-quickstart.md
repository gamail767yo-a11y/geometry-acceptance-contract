# Compare your own static GLB pair (v0.3.0rc1)

**Protect the authored origin and geometry of an export without trusting the exporter.**

Use your own benign geometry, or the [original decorative tetrahedron example](../examples/user-pair-demo/README.md).
The new local workflow is separate from the historical synthetic receipt demos. It reads only
explicitly selected regular files; never sends, repairs, opens external buffers, imports a
scene into Blender, or claims engineering/manufacturing safety.

## Run with no installation

From the repository root, Python 3.12+ (standard library only):

```sh
python -m geometry_gate.user_pair --help
```

Optional local install (no runtime dependencies; packaging needs setuptools and wheel):

```sh
python -m pip install .
geometry-pair --help
```

Use the `geometry-pair` executable instead of `python -m geometry_gate.user_pair` after
installation. The `0.3.0rc1` version is a **candidate**; no package registry publication is asserted.

## 1. Observe the actual baseline

```sh
python -m geometry_gate.user_pair inspect --glb ./before.glb > baseline-observed.json
```

This produces actual world dimensions (metres), topology counts, a signed-derived volume
only when eligible, and fingerprints of normalized indexed meshes and node indexes. It
never emits an acceptance verdict. `OBSERVED` means bounded observations were obtained,
not that the geometry is physically valid. A supported open mesh may be observed while
its volume remains unknown; invalid or unsupported input returns `HOLD` with a reason.

## 2. Declare intent and pin the revisions

If the candidate should preserve the baseline's geometry and authored local/world origins,
create a draft contract. The candidate is **hashed but not measured** in this step; all
expected bounds come from the baseline observation. An ineligible baseline cannot make a
preservation plan. Every baseline node is protected; exact mesh changes are disallowed.

```sh
python -m geometry_gate.user_pair plan-preservation \
  --baseline ./before.glb --candidate ./after.glb > pair-contract.json
```

The default length, matrix and volume tolerances are each `1e-8` in their corresponding
units (m, absolute matrix component, m³). Supply intentional tolerances if necessary:
`--length-tolerance-m`, `--matrix-tolerance-abs`, `--volume-tolerance-m3`. They are bounded
by the original policy maxima (0.001 m, 1e-6 absolute, 1e-6 m³). Exact indexed mesh and
hierarchy identity are still strict even if numeric tolerances are widened.

**Review the contract before pinning it.** If the baseline itself is wrong, preservation of
its observations is not proof of fitness. For an intended geometric edit, put your independent
expected candidate X/Y/Z metre intervals and eligible signed-derived m³ interval into the
contract. Declare an exact allowed mesh change for each intended node with `node_index`,
`baseline_mesh_sha256`, and `candidate_mesh_sha256`, available from `inspect` of the selected
files. This is a conscious scoped selection, not automatic approval. The comparison never
permits changed transforms or node hierarchy, and an allowance does not prove a design is safe.
Do not use the candidate's measured extents as a substitute for independent intended bounds.

Hash after reviewing. Save the digest separately if another process produces the contract.
Recomputing it after an unexpected edit defeats the pin's purpose.

```sh
PIN=$(python -c 'from pathlib import Path; import hashlib; print(hashlib.sha256(Path("pair-contract.json").read_bytes()).hexdigest())')
```

## 3. Compare the pinned pair

```sh
python -m geometry_gate.user_pair compare \
  --baseline ./before.glb --candidate ./after.glb \
  --contract ./pair-contract.json --contract-sha256 "$PIN" --format text
```

`--format json` (default) supports scripted checks. `--format html` writes a self-contained
local page to stdout, e.g. redirect to `pair-comparison.html` and open in a browser. Reports
include known failures even if missing evidence means the overall result is HOLD. The HTML
shows non-passing decision rows first and does not embed raw paths, source names, model bytes,
or network calls. JSON includes exact source digests and analytical quantities. Both are
potentially sensitive; review before sharing.

**Exit codes for `compare`:**

| Code | Decision |
| ---: | --- |
| 0 | PASS — selected checks passed |
| 1 | FAIL — known measured contract mismatch |
| 2 | HOLD — unsupported, invalid, missing, changed, or unmeasurable evidence |

`inspect` and `plan-preservation` use exit 0 only for successful observation/plan creation,
not PASS or authorization. This path uses no simulated receipt timestamp or independent
witness; it re-reads both snapshots, verifies the exact saved contract file SHA and GLB SHA,
then measures both actual byte arrays and applies the strict v1 policy. Nothing is written
except the caller's chosen stdout redirection. Choose unused output paths; shell redirection
may overwrite existing files independently of this tool.

## Supported profile (deliberately narrow)

Single-scene GLB 2.0 with embedded BIN, indexed triangles, float32 POSITION, and unsigned
indices; no other vertex attributes, materials, external URI, extensions, animations, skins,
compression, morphs, or sparse buffers. Limits: 32 MiB per GLB, up to 100,000 stored positions
and 300,000 indices across instances, plus the parser's object/structure bounds. The measured
profile is metres / Y-up without guessed unit conversion. Typical textured or rigged Blender
exports may HOLD; use geometry-only files that actually satisfy the strict profile or a full
format validator. **No automatic stripping, conversion, or repair is performed.**

Only a supported nondegenerate indexed closed oriented single component can have the
eligible signed-derived volume. Seam-split vertices, disconnected components, open meshes,
and singular transforms may hold even when visual geometry appears acceptable. A supported
file is not proven physically watertight, self-intersection-free or visually equivalent.
The GLB file size limit and no-follow regular-file read are not a system sandbox. Use trusted
parent directories and explicitly select only files you are authorized to inspect.

See the [static reader](static-glb-reader.md) and [policy](acceptance-policy.md) for all
v1 parser and policy constraints. For general specification validity, use the independent
[Khronos glTF Validator](https://github.com/KhronosGroup/glTF-Validator) as a complementary tool;
this project compares two selected revisions and user-declared preservation intent.
