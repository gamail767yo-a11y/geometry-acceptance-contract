"""SHA-pinned local decorative fixture selection; no remote I/O or repair."""
from __future__ import annotations

from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat

from .fixtures import SCENARIOS,fixture_pair,expected_fixture_intent

MAX_GLB_BYTES=32*1024*1024
MAX_CONTRACT_BYTES=128*1024
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
CONTRACT_SCHEMA="geometry-gate.contract.v1"
SELECTION_SCHEMA="geometry-gate.selected-fixture.v1"

class SelectionError(ValueError):
    """Fixed reason code; never echo paths, geometry content or asset IDs."""

def digest(data):
    if type(data) is not bytes:raise SelectionError("invalid_selected_bytes")
    return sha256(data).hexdigest()

def _pinned(value):
    if type(value) is not str or not _SHA.fullmatch(value):raise SelectionError("invalid_expected_sha256")
    return value

def _read(path,limit):
    f=Path(path)
    try:
        if f.is_symlink():raise SelectionError("linked_selected_file")
        fd=os.open(f,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        with os.fdopen(fd,"rb") as stream:
            meta=os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size>limit:raise SelectionError("selected_file_size_limit")
            value=stream.read(limit+1)
    except OSError as e:raise SelectionError("selected_file_unavailable") from e
    if len(value)>limit:raise SelectionError("selected_file_size_limit")
    return value

def _strict_json(data):
    """Bounded exact selected JSON, no duplicate keys/nonfinite/huge numbers."""
    def pairs(items):
        r={}
        for k,v in items:
            if k in r:raise SelectionError("duplicate_contract_key")
            r[k]=v
        return r
    def f(raw):
        if len(raw)>64:raise SelectionError("invalid_contract_number")
        value=float(raw)
        if not math.isfinite(value):raise SelectionError("invalid_contract_number")
        return value
    def i(raw):
        if len(raw)>32:raise SelectionError("invalid_contract_number")
        return int(raw)
    def invalid(_):raise SelectionError("invalid_contract_number")
    try:r=json.loads(data,object_pairs_hook=pairs,parse_float=f,parse_int=i,parse_constant=invalid)
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError) as e:raise SelectionError("invalid_contract_json") from e
    if type(r) is not dict:raise SelectionError("invalid_contract_shape")
    return r

def contract_bytes(contract):
    try:return (json.dumps(contract,sort_keys=True,ensure_ascii=True,indent=2,allow_nan=False)+"\n").encode("ascii")
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError) as e:raise SelectionError("invalid_contract_json") from e

def _canonical_contract_fingerprint(policy,contract):
    try:return _pinned(policy.contract_fingerprint(contract))
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as e:raise SelectionError("invalid_selected_contract") from e

def _check_selection(policy,contract,baseline_bytes,candidate_bytes):
    if type(contract) is not dict or type(baseline_bytes) is not bytes or type(candidate_bytes) is not bytes:
        raise SelectionError("invalid_selected_fixture")
    if max(len(baseline_bytes),len(candidate_bytes))>MAX_GLB_BYTES:raise SelectionError("selected_glb_size_limit")
    # The reviewed policy validates the exact entire predeclared contract;
    # the manual file digest is additionally pinned by its caller.
    fingerprint=_canonical_contract_fingerprint(policy,contract)
    try:
        old=contract["baseline"];new=contract["candidate"]
        old_revision=old["revision_id"];new_revision=new["revision_id"]
        expected_old=_pinned(old["sha256"]);expected_new=_pinned(new["sha256"])
    except (KeyError,TypeError) as e:raise SelectionError("invalid_selected_contract") from e
    if digest(baseline_bytes)!=expected_old or digest(candidate_bytes)!=expected_new:
        raise SelectionError("selected_glb_digest_mismatch")
    return fingerprint,old_revision,new_revision

def fixture_contract(scenario):
    """Generate exact predeclared expectations from original own fixture design."""
    from . import glb,policy
    if type(scenario) is not str or scenario not in SCENARIOS:raise SelectionError("unknown_fixture_scenario")
    baseline,candidate=fixture_pair(scenario)
    intent=expected_fixture_intent(scenario)
    def side(revision,data,dims,volume):
        return {"revision_id":revision,"sha256":digest(data),
                "dimension_bounds_m":[[x,x] for x in dims],"volume_bounds_m3":[volume,volume]}
    allowed=[]
    if intent["mesh_change_allowed"]:
        # This is a predeclared synthetic candidate choice, not a generic
        # accept-any mesh change. Bind exact expected selected mesh fingerprints
        # from both own fixtures; the gate still verifies actual world triangles.
        a=glb.parse_glb(baseline);b=glb.parse_glb(candidate)
        if a.status!="valid" or b.status!="valid" or a.sha256!=digest(baseline) or b.sha256!=digest(candidate):
            raise SelectionError("fixture_expected_geometry_unavailable")
        am=[x for x in a.instances if x.node_index==1];bm=[x for x in b.instances if x.node_index==1]
        if len(am)!=1 or len(bm)!=1:raise SelectionError("fixture_expected_mesh_identity")
        allowed.append({"node_index":1,"baseline_mesh_sha256":_pinned(policy.mesh_fingerprint(am[0])),
                        "candidate_mesh_sha256":_pinned(policy.mesh_fingerprint(bm[0]))})
    contract={"schema":CONTRACT_SCHEMA,"units":"metres",
              "baseline":side("fixture-baseline",baseline,intent["baseline_dimensions_m"],intent["baseline_volume_m3"]),
              "candidate":side("fixture-candidate",candidate,intent["candidate_dimensions_m"],intent["candidate_volume_m3"]),
              "tolerance":{"length_m":1e-8,"matrix_abs":1e-8,"volume_m3":1e-8},
              "protected_nodes":[0,1],"allowed_mesh_changes":allowed}
    _check_selection(policy,contract,baseline,candidate)
    return contract,baseline,candidate

def manual_selection(contract_path,expected_contract_sha256,baseline_path,candidate_path):
    """Explicit local regular-file inputs; digest mismatches reject before parse."""
    from . import policy
    _pinned(expected_contract_sha256)
    raw=_read(contract_path,MAX_CONTRACT_BYTES)
    if digest(raw)!=expected_contract_sha256:raise SelectionError("selected_contract_file_digest_mismatch")
    contract=_strict_json(raw)
    _canonical_contract_fingerprint(policy,contract)
    baseline=_read(baseline_path,MAX_GLB_BYTES)
    candidate=_read(candidate_path,MAX_GLB_BYTES)
    fingerprint,old,new=_check_selection(policy,contract,baseline,candidate)
    return contract,baseline,candidate

def export_fixture(scenario,output):
    """Create only a fresh explicit directory of original own GLB fixtures."""
    from . import policy
    contract,baseline,candidate=fixture_contract(scenario)
    out=Path(output)
    if out.exists() or out.is_symlink() or not out.parent.is_dir():raise SelectionError("fixture_output_not_fresh")
    raw=contract_bytes(contract)
    files={"baseline.glb":baseline,"candidate.glb":candidate,"contract.json":raw}
    manifest={"schema":SELECTION_SCHEMA,"mode":"offline_fixture","source_kind":"original_decorative_fixture",
              "scenario":scenario,"contract_fingerprint":_canonical_contract_fingerprint(policy,contract),
              "files":{name:{"sha256":digest(data),"size_bytes":len(data)} for name,data in files.items()}}
    files["selection.json"]=contract_bytes(manifest)
    # Atomic fresh-directory creation; never overwrite an existing directory
    # or a file. The selection manifest is written last. Failure leaves no
    # completed manifest, and cleanup touches only files created by this call.
    created=[]
    try:
        out.mkdir()
    except OSError as e:raise SelectionError("fixture_output_not_fresh") from e
    try:
        for name,data in files.items():
            path=out/name
            with path.open("xb") as stream:
                created.append(path)
                stream.write(data)
    except BaseException:
        for path in reversed(created):
            try:path.unlink()
            except OSError:pass
        try:out.rmdir()
        except OSError:pass
        raise
    return manifest
