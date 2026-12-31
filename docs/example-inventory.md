# Original decorative fixture inventory

Each `examples/fixtures/<scenario>/` has a selected baseline/candidate
GLB, a predeclared acceptance contract and exact selection manifest.
The matching report comes from the actual `verify` CLI, and not from
a hard-coded generator verdict.

| Scenario | Expected | Independent intent |
|---|---|---|
| unchanged | PASS | 0.25 × 0.50 × 0.75 m; 0.09375 m³ |
| decorative-width-change | PASS | Exactly permitted width 0.50 m; 0.1875 m³ |
| scale-1000x | FAIL | Measured 250 × 500 × 750 m vs intended dimensions |
| excess-volume | FAIL | Same 0.25 × 0.50 × 0.75 m extents; declared prism 0.046875 m³, box 0.09375 m³; exact mesh edit does not waive volume |
| pivot-loss | FAIL | Child mesh's world geometry unchanged; authored local/group origin changed |
| open-mesh | HOLD | Observed boundary edges; no eligible volume |
| duplicate-face | HOLD | Observed duplicate face; no eligible volume |
| degenerate-face | HOLD | Observed degenerate face; no eligible volume |
| nan-position | HOLD | Malformed nonfinite geometry |
| index-out-of-range | HOLD | Malformed index |
| unsupported-extension | HOLD | Unsupported required extension |
| animation | HOLD | Animated node excluded from static scope |
| skin | HOLD | Unsupported skin declaration, deliberately not a valid working rig |
| sparse | HOLD | Unsupported sparse accessor |
| external-uri | HOLD | External buffer reference is never fetched |

Separate missing-receipt and stale reports use the unchanged closed-box
fixture; policy PASS is not the composed verdict (HOLD). The former is one
receipt short and the latter has no current verified receipts; timestamps
are an explicit deterministic virtual timeline.

Negative fixtures intentionally include malformed or unsupported GLB data
and are for testing fail-closed behavior only. These are all original,
synthetic decorative geometric examples, not real designs, benchmarks of
the upstream product, manufacturing files, or validated CAD models.
