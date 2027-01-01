# Geometry Acceptance Contract

**A contract for what actually arrived, not what a generator said it delivered.**

`v0.3.0rc1 candidate` · Local user-selected static GLB · Python 3.12+ · No runtime packages · MIT

Geometry Acceptance Contract compares exact selected static GLB revisions against a predeclared contract. It measures the actual world-space indexed triangles and protects node hierarchy and local/world transforms, rather than treating a successful export as evidence that its dimensions, volume or pivot survived.

A generated shape may look unchanged while its authored origin moves. A model can be 1,000 times too large. An open mesh can make a volume check unreliable. The gate keeps those three different problems visible.

## See the measured result before installing anything

The included original decorative tetrahedron has **1 × 2 × 3 m** dimensions and **1 m³** eligible signed-derived volume in both revisions. Its moved origin is compensated in the vertex positions, so the world-space geometry stays in place.

- **FAIL — 18 PASS / 6 FAIL:** the authored origin, transforms and exact mesh identity changed. [Actual FAIL report JSON](examples/user-pair-demo/moved-origin-report.json).
- **PASS — 24/24:** a separate metadata-only revision preserves the geometry and transforms. [Actual PASS report JSON](examples/user-pair-demo/same-geometry-report.json).

[Download the standalone FAIL report HTML](examples/user-pair-demo/moved-origin-report.html) and open it locally; GitHub's file view is not an HTML host. These are actual measurements of the supplied benign synthetic files, not a production geometry benchmark.

### Run this exact example without your own GLB files

On Linux or macOS with Python 3.12+, from a fresh checkout of this repository, run the comparison against the already included, pinned example contract (no runtime dependency install or renderer):

```sh
D=examples/user-pair-demo
python3 -B -m geometry_gate.user_pair compare \
  --baseline "$D/baseline.glb" --candidate "$D/moved-origin.glb" \
  --contract "$D/moved-origin-contract.json" \
  --contract-sha256 7033f65c70c4b10d0ee9ed086bd2f04b87ade6dd6381dcbb03979600feec211c \
  --format text
```

Expect exit **1 (FAIL)**, six failed checks and the unchanged dimensions/volume above. The example is deliberately failing; it writes no report file. [Reproduce both examples and their original inputs](examples/user-pair-demo/README.md).

## Inspect, plan, compare your own export

**New in v0.3:** explicitly choose two supported local GLB files, draft preservation expectations from the **baseline only**, pin the contract, and compare the actual bytes. No account, upload, renderer or model calls. Exit codes distinguish measured regressions from unknown evidence.

```sh
python -m geometry_gate.user_pair inspect --glb before.glb
python -m geometry_gate.user_pair plan-preservation --baseline before.glb --candidate after.glb > pair-contract.json
PIN=$(python -c 'import hashlib; print(hashlib.sha256(open("pair-contract.json","rb").read()).hexdigest())')
python -m geometry_gate.user_pair compare --baseline before.glb --candidate after.glb \
  --contract pair-contract.json --contract-sha256 "$PIN" --format text
```

Review your intent **before pinning**. The first example checks strict geometry preservation; for intended edits, supply independent dimension/volume ranges and exact node mesh allowances. See the [complete quickstart](docs/user-pair-quickstart.md). Optional local package install: `python -m pip install .` then `geometry-pair --help` (no runtime dependencies; build tooling needed).

`compare` returns `0 = PASS`, `1 = FAIL`, `2 = HOLD`. Add `--format json` or `--format html`. The new path reports actual local measurements, **not** the historical synthetic receipt workflow. A held observation is never accepted. Supported format is still narrow: geometry-only static indexed GLB, no textures, other attributes, extensions, animation, skinning, or external resources. Typical complete Blender exports may HOLD. No engineering certification, deployment authority, model repair or general glTF validity claim.

## Historical fixture report (v0.2)

![Actual browser capture of the packaged six-pair mixed report showing HOLD, 2 PASS, 3 FAIL, 1 HOLD](docs/media/batch-dashboard.png)

*The screenshot is a real browser capture of the packaged original decorative fixtures. Its measured time belongs to that particular run.*

[**Watch the real CLI walkthrough (MP4)**](docs/media/demo.mp4) · [Read the captions (SRT)](docs/media/demo.en.srt) · [Batch specification](docs/batch-v02.md)

## What it checks

| Check | What the preview does |
| --- | --- |
| Exact selection | Pin the reviewed contract and selected GLB byte identities by SHA-256; v0.2 additionally models synthetic receipt inventory. |
| World dimensions | Compute AABB extents and compare declared metre ranges and deltas. |
| Eligible volume | Measure signed-derived triangle volume only for the supported narrow topology; unreliable values remain unknown. |
| Indexed topology | Report boundary/non-manifold edges and vertices, duplicate and degenerate faces, orientation and components. |
| Authored origin | Preserve the exact reachable node hierarchy and local/world transforms, even when compensated child geometry looks unchanged. |
| Batch decisions | Evaluate up to eight selected pairs independently (64 MiB declared total), retain failures and unknowns, export redacted JSON and a responsive offline HTML report. |

## Historical v0.2 fixture quickstart

From the repository root on a POSIX system with Python 3.12. No runtime package install, API key, network service, model download or viewer is required.

```sh
python3 -m geometry_gate.batch demo --scenario-set mixed --output ./demo-run
```

Use a **new** output directory. The command generates its own benign decorative fixture GLBs, measures them, and writes:

- `demo-run/report/batch-report.json` — machine-readable independent item decisions
- `demo-run/report/batch-preview.html` — open locally in a browser
- `demo-run/report/report-manifest.json` — exact output digests

The mixed fixture produces **2 PASS / 3 FAIL / 1 HOLD**, with overall **HOLD**. The six input declarations and independently recomputed receipt results remain visible.

### Inspect the included, SHA-pinned example

```sh
python3 -m geometry_gate.batch inspect \
  --source examples/batch-v02/mixed/selected \
  --batch-sha256 c8c6dfb36ed3dae9a4fdc5a5f072bd036d6b44601ee958417e963ae1093b6d31 \
  --output ./mixed-report
```

This pins the included original batch declaration; it is not a signature or proof of owner authorization. To generate a new selected fixture without evaluating it, run:

```sh
python3 -m geometry_gate.batch fixture --scenario-set all-pass --output ./selected-batch
```

Inspect its `batch.json` independently and pin its exact SHA-256 from the command output when running `inspect`. For one exact pair, see [single-pair CLI and selection](docs/single-pair-quickstart.md).

## Learn from the actual fixtures

| Included fixture | Expected scope-specific decision |
| --- | --- |
| Unchanged decorative box | PASS |
| Explicit permitted width change | PASS |
| 1,000× dimensions | FAIL |
| Excess eligible volume with unchanged extents | FAIL |
| Lost pivot with compensated child geometry | FAIL |
| Open mesh, unavailable eligible volume | HOLD |

Open the packaged [mixed report](examples/batch-v02/mixed/report/batch-preview.html), [all-pass report](examples/batch-v02/all-pass/report/batch-preview.html) or [measured-failure report](examples/batch-v02/fail-only/report/batch-preview.html) locally. The examples have actual per-run timings and verified byte counts. They are not a general benchmark.

**PASS**: the selected synthetic fixture checks passed. **FAIL**: a reliably measured declared requirement was violated. **HOLD**: evidence is missing, unsupported or unreliable. HOLD dominates the batch; known failures are still shown. Exit 0 means the diagnostic report was generated, **not** acceptance. Invalid selection or export exits 2 with a HOLD summary.

## How it works

`selected GLB + contract → bounded decoder → world triangles → acceptance checks → exact receipt inventory → redacted report`

- [Static GLB reader](docs/static-glb-reader.md)
- [World-space measurement](docs/metrics.md)
- [Acceptance rules](docs/acceptance-policy.md)
- [Exact evidence binding](docs/evidence.md)
- [Batch contract](docs/batch-v02.md)
- [Offline dashboard](docs/offline-dashboard.md)

## Scope & important limitations

The historic v0.2 path is an **offline research prototype using original benign static decorative box/prism fixtures**. The new v0.3 candidate permits read-only explicitly chosen local files within exactly the same static parser and policy profile; it does not broaden format support or create real trusted receipts. It does not validate general CAD, STEP/BRep, animations, skins, sparse accessors, external URIs, unsupported extensions or arbitrary glTF assets. It cannot repair models, weld vertices, prove self-intersection absence, compute physical solid union, certify manufacturing or engineering safety, authenticate real-owner approval, or automatically promote/export any object. Report aliases and SHA-256 pins establish scoped identity, not authenticity. No media, assets or competitor code are downloaded or copied. Examples use original mathematical geometry; the new user-pair CLI only reads the exact local files the user selects.

## Development

```sh
python3 -m unittest discover -s tests -v
```

Node.js is also needed for the deterministic browser DOM harness invoked by the tests. The unchanged v0.2 R2 source and its 108-test regression suite are preserved; the new candidate adds selected-user workflow tests. Independent v0.3 review is still required. See [verification and provenance](docs/release-verification.md) for exact testing scope; CI on other platforms is not claimed until observed.

## Motivation and reference

Public issue reports describe volume discrepancies, conversion changes and lost origins after export: [#995](https://github.com/wrong-nebula/sculta/issues/995), [#989](https://github.com/wrong-nebula/sculta/issues/989), [#997](https://github.com/wrong-nebula/sculta/issues/997), [#976](https://github.com/wrong-nebula/sculta/issues/976). Those are reports, not reproduced defects or claims about the referenced product. The [Khronos glTF Validator](https://github.com/KhronosGroup/glTF-Validator) checks format validity; the [glTF Asset Auditor](https://github.com/KhronosGroup/gltf-asset-auditor) checks schema-defined single-asset requirements. Geometry Acceptance complements those tools with explicit pinned pair comparison and separate HOLD semantics, not general validity coverage. The format reference is the [Khronos glTF 2.0 specification](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html). Geometry Acceptance Contract is an original, independent implementation with no affiliation or copied assets.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license for original project material](LICENSE) · [Notices](NOTICE.md)
