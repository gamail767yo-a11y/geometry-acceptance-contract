# Batch Acceptance v0.2 — selection contract and local measurements

The batch input is an independently SHA-pinned local batch.json in one
explicitly selected directory. Exact schema geometry-gate.batch-selection.v1
with mode: offline_fixture, items of length 1–8. Every item has:
item_id matching item-[a-z0-9]{1,24} (unique), closed declared fixture
label (one original scenario name or selected_pair), distinct
baseline_revision / candidate_revision and contract, baseline,
candidate each exactly {sha256, size_bytes}. Total declared bytes
across all three inputs of all pairs at most 64 MiB. A contract has the
existing 128 KiB max and GLB the existing 32 MiB max, including their exact
selected SHA. Closed schemas reject unknown fields/duplicate keys,
path elements, unsafe labels and noninteger/Boolean sizes.

Only batch.json and then the exact declared item subdirectories' fixed
filenames contract.json, baseline.glb and candidate.glb are opened.
Input root/item directories and files do not follow their final symlink
component; item files use opened directory descriptors and no-follow and
nonblocking regular-file reads, exact size and digest. No input scanning,
manifest-provided paths, externally resolved assets or old reports/receipts.
The selected immutable contract and GLB bytes are checked independently
against the manifest and the existing exact contract declaration. The
output directory is explicitly chosen, must be fresh, and may not be in
the selected source tree. This local ordinary filesystem workflow is not
a hardened same-UID adversarial sandbox or an access authorizer.

Each selected pair invokes the unchanged original single-pair
geometry_gate.coordinator.run_gate with exact selected bytes, a fresh
per-item key and current local virtual fixture receipt generation. The
batch checks the report contract/artifact aliases against its own
independent selected byte/revision identity and fresh key. A returned
report from a different selected pair/run cannot substitute for the
current result. Old JSON or receipt files in source folders are ignored.
No prior result is a current gate input. Exact source digests are
identity, not real-owner authentication or signatures.

The batch overall is HOLD if any declared item cannot be evaluated safely
or its independently measured policy holds. Otherwise FAIL if any item
fails; otherwise PASS. Both known failures and held items are retained.
An unavailable item has no fabricated results, check counts or
receipt count. Verified bytes are summed only for fully read/pinned
three-file items. A contract identity mismatch may retain the verified
input byte count but cannot become measured acceptance. Dimension and
eligible volume deltas are computed only when both measured values
exist; indexed topology counter deltas likewise only when both
observations exist. Pivot/origin status aggregates explicit protected
node checks; unavailable or absent checks HOLD, never inferred from
stationary appearance. No raw node indices, revision identifiers,
model paths, raw matrices or digest strings appear in the public projection.

## Local measured benchmark

The included mixed fixture has six items (2 PASS, 3 FAIL, 1 HOLD).
It measures an unchanged original box, exact permitted width change,
1000× scale, an explicit excess-volume case with otherwise same extents,
group pivot loss with identical child world geometry, and an open mesh.
The all-pass fixture has two and measured-failure fixture has three.
declared_input_bytes, verified_input_bytes, per-item
elapsed_us and overall elapsed_us report measured values for the
actual run that generated each JSON/HTML example. Overall time measures
selection/read and complete actual per-item diagnostic before report
export. It is not render time, real CAD surface topology verification,
physical solid volume or a production performance guarantee.
Neither the display nor the benchmark can certify a weapon, real
engineering design, printed component or manufacturing acceptance.
