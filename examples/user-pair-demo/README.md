# Local user-pair walkthrough

Original benign mathematical tetrahedron, generated independently of the older fixtures. No downloaded or user-private asset. Known baseline extents are 1 × 2 × 3 m, analytic volume 1 m³. Both candidates preserve those extents and volume. The first changes only a metadata name; the second shifts the authored origin and compensates the vertex positions so the world geometry is in the same place.

| Candidate | Measured result | What differentiated it |
|---|---|---|
| `same-geometry.glb` | PASS (24/24) | Exact indexed geometry and hierarchy/transforms unchanged |
| `moved-origin.glb` | FAIL (18 pass, 6 fail) | Local/world transforms, pivot and exact mesh identity changed |

The recorded JSON and standalone HTML reports are actual outputs of the new local entry point for these files, not a live site or a generic 3D benchmark. Download and open the HTML locally; GitHub file view is not an interactive HTML host.

From the repository root (or after installing `geometry-pair`):

```sh
D=examples/user-pair-demo
python -m geometry_gate.user_pair inspect --glb "$D/baseline.glb"
python -m geometry_gate.user_pair plan-preservation --baseline "$D/baseline.glb" \
  --candidate "$D/moved-origin.glb" > new-intent.json
PIN=$(python -c 'import hashlib; print(hashlib.sha256(open("new-intent.json","rb").read()).hexdigest())')
python -m geometry_gate.user_pair compare --baseline "$D/baseline.glb" \
  --candidate "$D/moved-origin.glb" --contract new-intent.json --contract-sha256 "$PIN" --format text
# Expected exit 1 despite equal world-space dimensions and volume.
```

Use fresh output names. For an original fixture generation recipe, see `tests/test_user_pair.py` (`tetra`). Exact fixture artifacts are provided so the local CLI requires no download or 3D engine.
