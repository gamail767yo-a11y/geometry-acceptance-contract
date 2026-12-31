# Geometry Acceptance Contract — composed fixture report

The read-only viewer consumes a `geometry-gate.composed-public.v1` projection:
the exact policy public report and the separate exact current receipt-evidence
public report. It makes no real acceptance decision by itself. It cannot
load a model, infer a hidden surface, evaluate manufacturing or engineering
fitness, certify a solid, export, or modify geometry.

## Run
```sh
python -m geometry_gate.dashboard --report selected-redacted-fixture.json --output fresh.html
```
The output path must not already exist. No external URLs or network endpoints
are embedded. Local filters and keyboard navigation only change presentation.

## Evidence semantics

* Overall PASS and FAIL require the matching policy and current exact
  receipt verdict. Otherwise HOLD. Policy HOLD includes unknown or ineligible
  checks and takes precedence over known failing checks; the individual FAIL
  rows are still displayed. The policy verdict and receipt counts/verdict are
  explicitly separate, never merged by comparing opaque aliases.
* Displayed actual dimensions are axis extents in metres, not coordinates.
  Declared baseline/candidate intervals and the exact permitted length/volume
  tolerances are shown. The viewer checks consistency of measured policy
  outcomes against interval ± tolerance, including unknown-versus-known
  availability contradictions. Valid numeric metrics become exact
  decimal strings for display; JSON/JavaScript arithmetic does not round them.
* Eligible volume means the positive magnitude of a measured signed volume of
  one eligible closed oriented indexed component. It is not a certified
  solid, watertight union, structural assessment, or printability finding.
  Extent/volume/topology observations that are null remain Unknown.
* The fixed topology inventory consists of bounded indexed vertex/triangle,
  boundary edge, non-manifold edge/vertex, duplicate/degenerate face,
  inconsistent orientation edge and component counters. Local pivot/origin,
  local/world transform, hierarchy, protected mesh identity and world bounds
  are displayed as closed rule outcomes, never raw vertices, transforms,
  coordinates, mesh bytes, names, paths or hashes.
* The receipt ledger requires a complete matching current check inventory for
  the final decision. Missing or stale receipts keep the overall decision
  HOLD. Policy measurements may still be displayed, clearly labeled as
  policy observations rather than current receipt-proven acceptance. A
  current bound receipt can itself record an unknown geometry check.
* The viewer validates closed rule/reason/status vocabulary, numeric limits,
  expected check inventory and receipt count relationships; it re-aliases
  already public policy and receipt identifiers with separate domains.
  This is presentation privacy and consistency checking, not source or
  owner authentication or authentication of a public JSON input.
* The self-contained HTML has a restrictive CSP and no remote actions.
  Mobile navigation, filter and back targets have minimum 44 × 44 CSS px;
  detail focus moves and returns through the local check ledger.

## Tests
```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p test_dashboard.py
```
Synthetic box check records and deterministic production JS DOM tests
exercise PASS, known FAIL, HOLD from invalid geometry, mixed FAIL/HOLD,
missing/stale receipts and malformed contract. This is not a real browser
render test or independent proof of geometric fitness. Real browser QA, if
authorized, is limited to the final merged synthetic report HTML.
