# v0.3.0rc1 selected-user candidate verification

Candidate only. The published v0.2 README Git blob `e238cab19da9ee2aae6057399aa821cbf502ba17` and `CODE-v0.2.SHA256SUMS` Git blob `f044d55564b2d3e06a186e1a39c14adec8d9aabf` matched the local public staging source via the GitHub connector. All 25 historical code/static/test entries still verify unchanged.

## Local verification

- Python 3.12.16; full suite **122/122** (108 unchanged v0.2 tests and 14 new selected-pair tests), including the original DOM harnesses. Run `python -m unittest discover -s tests -v`.
- Original independently generated mathematical tetrahedron fixture (1 × 2 × 3 m, analytic volume 1 m³) exercised actual CLI files, exact SHA pins and exit statuses. Metadata-only candidate: 24 PASS. Compensated authored-origin change: 18 PASS / 6 FAIL despite the same dimensions and volume. 1,000× scale fails. Open geometry, unsupported URI, candidate mutation, invalid/duplicate contract and out-of-scope input sizes HOLD. Exact independent edit allowance tested; mismatched digest fails.
- Local wheel built without an index, installed in a fresh virtual environment, and executable `geometry-pair inspect` and `geometry-pair compare` run outside checkout. The move-origin comparison returned actual exit 1. No package registry publication occurred.
- Standalone local HTML generation tested for real mismatch rows, matching quantities, HOLD selection errors, no scripts/network references/raw filenames. Actual browser rendering not verified here: OS Chromium wrapper lacks executable and cloud browser could not access the own loopback server. Original v0.2 actual Chrome evidence is historical and not reused as v0.3 proof.
- Original v0.2 simulated receipt behavior remains unchanged. New `user_pair` path performs actual selected-file measurements and strict v1 policy comparison, but has **no independent witness, trusted owner identity, or approval**. No real user-private models or third-party assets were used in tests.

## References and distribution positioning

- [Khronos glTF Validator](https://github.com/KhronosGroup/glTF-Validator): mature single-file format validation and accessible CLI/web tooling. Our complementary feature is exact pinned two-revision semantic measurement, not full format coverage.
- [Khronos glTF Asset Auditor](https://github.com/KhronosGroup/gltf-asset-auditor): schema-defined asset requirements and clear pass/fail/not-tested reports. Our separate pair-preservation intent plus HOLD status offers a focused alternative for export regressions within our narrow geometry-only profile.
- [Sculta issue #976](https://github.com/wrong-nebula/sculta/issues/976) reports authored origin loss in GLB conversion; [#989](https://github.com/wrong-nebula/sculta/issues/989) and [#995](https://github.com/wrong-nebula/sculta/issues/995) report unexpected volume. These are motivation, not independently reproduced upstream defects. [glTF specification](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html) establishes the format's linear units and node transform semantics.

Suggested repository description: `Compare two local static GLB exports against a pinned geometry contract: dimensions, topology, signed-derived volume and authored origins.`

Suggested accurate topics: `gltf`, `glb`, `3d-models`, `geometry-processing`, `mesh-validation`, `asset-validation`, `asset-pipeline`, `regression-testing`, `cli`, `python`, `3d-graphics`. Avoid claims about general Blender compatibility, CAD/STEP, repair, animation, or engineering certification. Existing feature scope must remain prominent. Topics and description are recommendations only; public repository has not been edited.
