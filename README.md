# Geometry Acceptance Contract

**A contract for what actually arrived, not what a generator said it delivered.**

`v0.2` · Offline preview · Python 3.12 · Standard-library runtime · Synthetic static GLB

Geometry Acceptance Contract compares exact selected static GLB revisions against a predeclared contract. It measures the actual world-space indexed triangles and protects node hierarchy and local/world transforms, rather than treating a successful export as evidence that its dimensions, volume or pivot survived.

A generated shape may look unchanged while its authored origin moves. A model can be 1,000 times too large. An open mesh can make a volume check unreliable. The gate keeps those three different problems visible.

![Actual browser capture of the packaged six-pair mixed report showing HOLD, 2 PASS, 3 FAIL, 1 HOLD](docs/media/batch-dashboard.png)

*The screenshot is a real browser capture of the packaged original decorative fixtures. Its measured time belongs to that particular run.*

[**Watch the real CLI walkthrough (MP4)**](docs/media/demo.mp4) · [Read the captions (SRT)](docs/media/demo.en.srt) · [Batch specification](docs/batch-v02.md)

## What it checks

| Check | What the preview does |
| --- | --- |
| Exact selection | Pin contract, selected GLB bytes, revisions and receipt inventory by SHA-256; fixed filenames and bounded local reads. |
| World dimensions | Compute AABB extents and compare declared metre ranges and deltas. |
| Eligible volume | Measure signed-derived triangle volume only for the supported narrow topology; unreliable values remain unknown. |
| Indexed topology | Report boundary/non-manifold edges and vertices, duplicate and degenerate faces, orientation and components. |
| Authored origin | Preserve the exact reachable node hierarchy and local/world transforms, even when compensated child geometry looks unchanged. |
| Batch decisions | Evaluate up to eight selected pairs independently (64 MiB declared total), retain failures and unknowns, export redacted JSON and a responsive offline HTML report. |

## Quickstart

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

This is an intentionally narrow **offline research prototype using original benign static decorative box/prism fixtures**. It does not validate general CAD, STEP/BRep, animations, skins, sparse accessors, external URIs, unsupported extensions or arbitrary glTF assets. It cannot repair models, weld vertices, prove self-intersection absence, compute physical solid union, certify manufacturing or engineering safety, authenticate real-owner approval, or automatically promote/export any object. Report aliases and SHA-256 pins establish scoped identity, not authenticity. No media, assets or competitor code are downloaded or copied. No user geometry is opened during the demonstration.

## Development

```sh
python3 -m unittest discover -s tests -v
```

Node.js is also needed for the deterministic browser DOM harness invoked by the tests. The release sources are from the independently reviewed v0.2 R2, with 108/108 tests in its reference environment. See [verification and provenance](docs/release-verification.md) for exact testing scope; CI on other platforms is not claimed until observed.

## Motivation and reference

Earlier public issue reports describe volume/scale discrepancies and lost origins after export: [#995](https://github.com/wrong-nebula/sculta/issues/995), [#989](https://github.com/wrong-nebula/sculta/issues/989), [#997](https://github.com/wrong-nebula/sculta/issues/997), [#976](https://github.com/wrong-nebula/sculta/issues/976). Those are reports, not reproduced defects or claims about the referenced product. The format reference is the [Khronos glTF 2.0 specification](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html). Geometry Acceptance Contract is an original, independent implementation with no affiliation or copied assets.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license for original project material](LICENSE) · [Notices](NOTICE.md)
