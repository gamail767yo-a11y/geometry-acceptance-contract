# Run one selected pair

Use Python 3.12 from the repository root. Start with the original fixtures, not real engineering or private geometry:

```sh
python3 -m geometry_gate demo --scenario decorative-width-change
python3 -m geometry_gate demo --scenario scale-1000x
python3 -m geometry_gate demo --scenario pivot-loss
python3 -m geometry_gate demo --scenario unchanged --receipt-mode stale
python3 -m geometry_gate fixture --scenario decorative-width-change --output ./selected
```

Fixture generation returns exact source sizes and SHA-256s. Inspect the returned declaration, then independently pin the contract file's bytes with a trusted digest; use fresh directories. For a local generated fixture only:

```sh
CONTRACT_SHA=$(python3 -c 'import hashlib; print(hashlib.sha256(open("selected/contract.json","rb").read()).hexdigest())')
python3 -m geometry_gate verify --contract ./selected/contract.json \
  --contract-sha256 "$CONTRACT_SHA" \
  --baseline ./selected/baseline.glb --candidate ./selected/candidate.glb > single-pair.json
python3 -m geometry_gate.dashboard --report ./single-pair.json --output ./single-pair.html
```

Local hashing pins the reviewed selected bytes, not their authenticity or owner approval. Do not reuse old receipts. Verify supported benign static decorative fixtures only; missing or stale virtual receipts HOLD. Exit 0 reports an outcome, not a guarantee of PASS, and real-world engineering certification is out of scope.
