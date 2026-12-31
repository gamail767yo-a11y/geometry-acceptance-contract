# Geometry Acceptance Contract - exact fixture evidence

**Offline synthetic fixture only.** No real user files, downloads, external
services, CAD repair, rendering, engineering/manufacturing certification,
trusted owner action, source verification or write capability. Byte/metric
hashes describe the exact selected immutable inputs and actual local fixture
calculations, not their origin, safety, standards conformance, or approval.
The parser recognizes a bounded static indexed GLB subset; volume is its
narrow single-component indexed signed-volume observation only, not a claim
about solid volume, intersection absence, manufacturing or suitability.

## Exact contract and selected bytes

The reviewed companion modules are `geometry_gate.glb`,
`geometry_gate.metrics`, and `geometry_gate.policy`. The evidence entry point
uses those actual local implementations directly; it does **not** accept a
caller-supplied verdict, metrics object, or pretend receipt. The caller must
supply independently selected, predeclared contract digest and both exact GLB
byte digests, plus exact distinct baseline/candidate revision IDs. The byte
limit is 32 MiB per selected artifact. Invalid input or pin mismatch raises a
closed `EvidenceInputError`; the caller must hold rather than publish a pass.
Invalid or unsupported GLB *inside* the exact byte pin yields the actual policy
HOLD without invented geometry values. `load_contract_json` rejects duplicate
keys, nonfinite values, malformed UTF-8, oversized/deep/invalid JSON.
Canonical SHA-256 is sorted compact ASCII JSON (no NaN, no Python type
coercion), with exact numbers and bounded data/strings/keys before encoding.

```python
from hashlib import sha256
from geometry_gate.evidence import EvidenceLedger, canonical_sha256

# These inputs must come from the caller's exact selected fixture context.
# Do not infer approval or use a filename as proof of identity.
ledger = EvidenceLedger.from_selected(
    contract, baseline_bytes, candidate_bytes,
    scope_id="decorative-fixture", baseline_revision=baseline_revision,
    candidate_revision=candidate_revision,
    expected_contract_sha256=pinned_contract_sha256,
    expected_baseline_sha256=pinned_baseline_sha256,
    expected_candidate_sha256=pinned_candidate_sha256,
    evaluated_at_ms=1, max_age_ms=100)
binding = ledger.private_binding
for receipt in ledger.expected_receipts():
    assert ledger.record(receipt, now_ms=1, expected_binding=binding).accepted
assert ledger.matches_selected(contract, baseline_bytes, candidate_bytes,
    baseline_revision=baseline_revision, candidate_revision=candidate_revision)
result = ledger.inspect(now_ms=2, expected_binding=binding)
# exact fixture decision only; no live action or approval
# public = ledger.public_report(now_ms=2, alias_key=private_view_key,
#                               expected_binding=binding)
```

`Binding` includes the exact selected-byte and canonical contract SHA256s, both
distinct revisions, selected scope, exact parser profile
`glb2-static-indexed-v1`, actual metric engine profile
`indexed-world-measure-v1`, acceptance policy profile
`static-glb-2.0-single-component-signed-v1`, both parsed scene indices (null
if unavailable), exact scene hierarchy/transform digests (body bytes bind
all mesh content), complete actual private metric digests, whole reviewed
policy report digest and exact check inventory digest. A second independent
local parser/metric pass is used for the receipt witness and checked against
the policy's actual numeric observations. The canonical report tolerance and
dimension/volume bounds must match the predeclared contract. The ledger checks
unique exact required rule/node coverage and independently reconfirms the
dimension/volume/topology result subset. Unknown evidence dominates failure;
otherwise measured mismatch fails, otherwise complete verified checks pass.
No omitted, duplicate, or invented check may become PASS.

## Receipt inventory and freshness

`expected_receipts()` returns the immutable local fixture receipts from that
exact evaluated policy report. Each receipt binds the exact private context,
attempt, sequence, rule/node, check and report hashes, both scene and metric
hashes, evaluated timestamp and status. `record` compares the complete
canonical receipt to the exact expected one; a rehashed tamper is still
wrong. Strict one receipt per required check in declared sequence. Missing
receipt yields HOLD. Duplicate/conflicting/invalid/out-of-order receipt holds
the one in-memory attempt permanently; rebuild from exact selected inputs
and reevaluate to reconcile. A random per-attempt ID prevents another
attempt's old receipt from satisfying a new attempt even when all bytes and
virtual times happen to match. A mutex serializes receipt acceptance; no
extra coverage from concurrent duplicates.

`inspect(now_ms=..., expected_binding=...)` returns a typed immutable
`EvidenceResult` including exact private binding, counts, receipt inventory
digest if completely bound, and per-check immutable `FixtureCheckResult`.
`fixture_results` is the same exact private typed check inventory, not
aliases. `private_policy_report()` returns a detached JSON copy.
The caller controls virtual fixture timestamps: observation must be within
the configured age from the actual fixture evaluation, and time cannot
regress in this ledger. Old/mismatched context reports HOLD. The current
selected bytes must be checked by the caller using `matches_selected` (or
reevaluating a new pinned context); the ledger cannot detect unseen file
changes. No persistence/rollback-resistance, trusted clock, supervisor,
signature or externally authenticated process boundary is claimed. Python
private storage and local dependencies are trusted fixture code, not a
security boundary against arbitrary code in the same process.

## Public projection

`public_report(..., alias_key=...)` accepts a private 32--64-byte HMAC key.
Only fixed statuses/reasons, bounded counts, pseudonymized scope/revision/
attempt/contract/receipt/check/rule/node aliases, and safe measured summary
dimensions, volume and topology counters are included. No raw IDs, file
paths, geometry coordinates, scene matrices, source contents or raw SHA
values; all authority/certification flags false. Use a fresh alias key for
separate views unless a trusted fixture coordinator explicitly needs
same-context alias stability. Report `verdict` is the gate outcome; a
`policy_verdict` of PASS alongside missing/stale receipt evidence is NOT a
gate PASS. Actual known selected measures may appear with missing receipts
but are not claimed fully verified; stale/conflicted/wrong context hides
measurements. A complete receipt inventory can describe FAIL or HOLD as
well as PASS. No automatic repair, commit, publishing, sending or approval.

## Local verification

Only original small decorative box fixtures and deliberate negative fixtures
are used in `tests/test_evidence.py`. The test-only reviewed dependency copies
are exact pinned bytes; compare their SHA256 against the companion freeze
records. Run:

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m unittest discover -s tests -v
```

Tests cover measured unchanged/explicitly declared mesh change, undeclared
change/pivot loss, invalid/unsupported/open/duplicate geometry, exact
byte/revision/contract and engine profile identity, strict canonical JSON,
complete/missing/duplicate/out-of-order/stale/wrong-attempt/rehashed and
concurrent receipt behavior, public privacy, and independent rejection of
fabricated numeric checks or altered inventory/tolerance. Test counts refer
to local synthetic data only, not independent external validation.
