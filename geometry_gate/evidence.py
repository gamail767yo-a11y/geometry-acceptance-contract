"""Exact selected-byte and policy receipt binding for synthetic geometry.

No file access, owner/source authentication, live edits, safety certification,
or action. The reviewed local parser, metrics and policy are trusted *fixture*
dependencies. A digest binds exact content, not origin or authority. Only
an explicitly pinned, in-memory selection is evaluated here.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass, fields
from hashlib import sha256
import hmac
import json
import math
import re
import secrets
import threading

MAX_GLTF_BYTES=32*1024*1024
MAX_CONTRACT_BYTES=4*1024*1024
MAX_CANONICAL_BYTES=16*1024*1024
MAX_CANONICAL_NODES=1_000_000
MAX_CHECKS=4096
MAX_INT=(1<<53)-1
MAX_AGE_MS=60*60*1000
PARSER_PROFILE="glb2-static-indexed-v1"
METRIC_PROFILE="static-glb-2.0-single-component-signed-v1"
METRICS_ENGINE_PROFILE="indexed-world-measure-v1"
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_STATUSES=frozenset(("PASS","FAIL","HOLD"))
_TOPOLOGY=frozenset(("vertex_count","triangle_count","boundary_edges","non_manifold_edges",
                     "non_manifold_vertices","duplicate_faces","degenerate_faces",
                     "inconsistent_orientation_edges","components"))
_PRIVATE_SIDE=frozenset(("revision_id","sha256","scene_index","dimensions_m","volume_m3",
                         "dimension_bounds_m","volume_bounds_m3","topology"))
_PRIVATE_REPORT=frozenset(("schema","mode","verdict","contract_sha256","metric_profile","baseline","candidate","checks",
                           "live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified","tolerance"))
_FALSE_FLAGS=("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified")


class EvidenceInputError(ValueError):
    """Fixed safe message only. No raw selected geometry or paths."""


def _id(x):return type(x) is str and len(x)<=96 and _ID.fullmatch(x) is not None
def _sha(x):return type(x) is str and len(x)==64 and _SHA.fullmatch(x) is not None
def _int(x,lo=0,hi=MAX_INT):return type(x) is int and lo<=x<=hi
def _number(x,lo=-1e100,hi=1e100):
    if type(x) is int:return lo<=x<=hi
    return type(x) is float and math.isfinite(x) and lo<=x<=hi


def _strict_json(value, *, allow_tuple=False):
    """Bounded exact JSON value clone. No alternate Python scalar coercion."""
    remaining=MAX_CANONICAL_NODES
    byte_budget=MAX_CANONICAL_BYTES
    def charge(n):
        nonlocal byte_budget
        byte_budget-=n
        if byte_budget<0:raise EvidenceInputError("canonical_byte_limit")
    def walk(v, depth=0):
        nonlocal remaining
        remaining-=1
        if remaining<0 or depth>32:raise EvidenceInputError("canonical_data_limit")
        t=type(v)
        charge(2)  # delimiters/separators
        if v is None or t is bool:charge(5);return v
        if t is str:
            if len(v)>4096:raise EvidenceInputError("canonical_string_limit")
            # Bound worst-case ensure_ascii escaping before allocating JSON.
            charge(12*len(v)+2)
            return v
        if t in (int,float):
            if not _number(v):raise EvidenceInputError("canonical_invalid_number")
            charge(len(str(v)))
            return v
        if t is dict:
            if len(v)>MAX_CANONICAL_NODES:raise EvidenceInputError("canonical_data_limit")
            result={}
            for k,item in v.items():
                if type(k) is not str or not k or len(k)>256:raise EvidenceInputError("canonical_invalid_key")
                charge(12*len(k)+3)
                result[k]=walk(item,depth+1)
            return result
        if t is list or (allow_tuple and t is tuple):
            if len(v)>MAX_CANONICAL_NODES:raise EvidenceInputError("canonical_data_limit")
            return [walk(item,depth+1) for item in v]
        raise EvidenceInputError("canonical_invalid_type")
    return walk(value)


def canonical_bytes(value, *, allow_tuple=False):
    clean=_strict_json(value,allow_tuple=allow_tuple)
    try:
        blob=json.dumps(clean,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError):
        raise EvidenceInputError("canonical_encoding_failed") from None
    if len(blob)>MAX_CANONICAL_BYTES:raise EvidenceInputError("canonical_byte_limit")
    return blob


def canonical_sha256(value, *, allow_tuple=False):
    return sha256(canonical_bytes(value,allow_tuple=allow_tuple)).hexdigest()


def load_contract_json(data):
    """Strict raw contract decoding (duplicate keys/nonfinite/oversize rejected)."""
    if type(data) is not bytes or not 1<=len(data)<=MAX_CONTRACT_BYTES:
        raise EvidenceInputError("contract_json_limit")
    def pairs(rows):
        result={}
        for k,v in rows:
            if k in result:raise ValueError("duplicate")
            result[k]=v
        return result
    def invalid(_):raise ValueError("nonfinite")
    def finite(v):
        n=float(v)
        if not math.isfinite(n):raise ValueError("nonfinite")
        return n
    try:decoded=json.loads(data.decode("utf8","strict"),object_pairs_hook=pairs,parse_constant=invalid,parse_float=finite)
    except (ValueError,UnicodeError,RecursionError,OverflowError):raise EvidenceInputError("contract_json_invalid") from None
    if type(decoded) is not dict:raise EvidenceInputError("contract_json_object_required")
    return _strict_json(decoded)


def _clone_contract(contract):
    if type(contract) is bytes:return load_contract_json(contract)
    if type(contract) is not dict:raise EvidenceInputError("contract_json_object_required")
    blob=canonical_bytes(contract)
    if len(blob)>MAX_CONTRACT_BYTES:raise EvidenceInputError("contract_json_limit")
    return json.loads(blob)


@dataclass(frozen=True,slots=True)
class Binding:
    scope_id:str
    baseline_revision:str
    candidate_revision:str
    baseline_glb_sha256:str
    candidate_glb_sha256:str
    contract_sha256:str
    parser_profile_id:str
    metric_profile_id:str
    metric_engine_profile_id:str
    baseline_scene_index:int|None
    candidate_scene_index:int|None
    baseline_scene_sha256:str
    candidate_scene_sha256:str
    baseline_metrics_sha256:str
    candidate_metrics_sha256:str
    policy_report_sha256:str
    check_inventory_sha256:str

    @property
    def binding_sha256(self):return canonical_sha256({"schema":"geometry-gate.binding.v1",**asdict(self)})


def _binding_valid(b):
    return (type(b) is Binding and _id(b.scope_id) and _id(b.baseline_revision) and _id(b.candidate_revision)
            and b.baseline_revision!=b.candidate_revision and b.parser_profile_id==PARSER_PROFILE
            and type(b.parser_profile_id) is str and b.metric_profile_id==METRIC_PROFILE and type(b.metric_profile_id) is str
            and type(b.metric_engine_profile_id) is str and b.metric_engine_profile_id==METRICS_ENGINE_PROFILE
            and all(_sha(getattr(b,f.name)) for f in fields(Binding) if f.name.endswith("_sha256"))
            and all(x is None or _int(x,0,127) for x in (b.baseline_scene_index,b.candidate_scene_index)))


@dataclass(frozen=True,slots=True)
class RequiredCheck:
    check_id:str
    rule_id:str
    node_index:int|None
    rule_sha256:str
    policy_check_sha256:str
    policy_status:str
    policy_reason:str


@dataclass(frozen=True,slots=True)
class Receipt:
    binding_sha256:str
    attempt_id:str
    check_id:str
    rule_id:str
    node_index:int|None
    rule_sha256:str
    policy_check_sha256:str
    policy_report_sha256:str
    baseline_scene_sha256:str
    candidate_scene_sha256:str
    baseline_metrics_sha256:str
    candidate_metrics_sha256:str
    status:str
    observed_at_ms:int
    sequence:int
    receipt_sha256:str


def _receipt_payload(r):
    return {"schema":"geometry-gate.receipt.v1",**{f.name:getattr(r,f.name) for f in fields(Receipt) if f.name!="receipt_sha256"}}

def _receipt_valid(r):
    return (type(r) is Receipt and all(_sha(getattr(r,f.name)) for f in fields(Receipt) if f.name.endswith("_sha256"))
            and _id(r.attempt_id) and _sha(r.check_id) and _id(r.rule_id)
            and (r.node_index is None or _int(r.node_index,0,127)) and type(r.status) is str and r.status in _STATUSES
            and _int(r.observed_at_ms) and _int(r.sequence,1,MAX_CHECKS)
            and canonical_sha256(_receipt_payload(r))==r.receipt_sha256)


@dataclass(frozen=True,slots=True)
class FixtureCheckResult:
    requirement:RequiredCheck
    binding_sha256:str
    attempt_id:str
    status:str
    reason:str
    policy_status:str
    observed_at_ms:int|None
    receipt_sha256:str|None
    receipt_verified:bool


@dataclass(frozen=True,slots=True)
class EvidenceResult:
    binding:Binding
    attempt_id:str
    verdict:str
    policy_verdict:str
    reason:str
    required_checks:int
    recorded_checks:int
    verified_checks:int
    pass_checks:int
    fail_checks:int
    hold_checks:int
    receipt_inventory_sha256:str|None
    evaluated_at_ms:int
    inspected_at_ms:int
    checks:tuple[FixtureCheckResult,...]
    simulated:bool=True
    source_authenticated:bool=False
    owner_authenticated:bool=False
    action_authorized:bool=False
    live_ready:bool=False
    engineering_certified:bool=False
    manufacturing_certified:bool=False


@dataclass(frozen=True,slots=True)
class RecordResult:
    accepted:bool
    reason:str
    recorded_checks:int


def _scene_identity(parsed,expected_sha):
    # Digest exact selected parser profile, byte identity and scene hierarchy.
    # Raw mesh positions are already bound by the artifact SHA, not exported.
    from .glb import ParsedGLB,NodeTransform
    if (type(parsed) is not ParsedGLB or parsed.sha256!=expected_sha
            or type(parsed.status) is not str or parsed.status not in ("valid","invalid","unsupported")):
        raise EvidenceInputError("parser_artifact_identity_mismatch")
    scene=getattr(parsed,"scene_index",None)
    if scene is not None and not _int(scene,0,127):raise EvidenceInputError("parser_scene_identity_invalid")
    nodes=getattr(parsed,"nodes",())
    roots=getattr(parsed,"scene_roots",())
    if type(nodes) is not tuple or len(nodes)>128 or type(roots) is not tuple or len(roots)>128:
        raise EvidenceInputError("parser_scene_inventory_invalid")
    rows=[]
    for node in nodes:
        if type(node) is not NodeTransform:raise EvidenceInputError("parser_node_inventory_invalid")
        rows.append(asdict(node))
    return canonical_sha256({"schema":"geometry-gate.scene-identity.v1","artifact_sha256":expected_sha,
                             "parser_profile":PARSER_PROFILE,"status":parsed.status,"reason":parsed.reason,
                             "scene_index":scene,"scene_roots":roots,"nodes":rows},allow_tuple=True)


def _metric_digest(metric,expected_sha):
    from .metrics import GeometryMetrics
    if type(metric) is not GeometryMetrics or metric.asset_sha256!=expected_sha:
        raise EvidenceInputError("metric_artifact_identity_mismatch")
    if getattr(metric,"status",None) not in ("measured","unknown","invalid"):
        raise EvidenceInputError("metric_status_invalid")
    return canonical_sha256({"schema":"geometry-gate.metric-witness.v1","profile":METRIC_PROFILE,"engine_profile":METRICS_ENGINE_PROFILE,"metric":asdict(metric)},allow_tuple=True)


def _vector(x):
    return type(x) is list and len(x)==3 and all(_number(n,0,1e15) for n in x)

def _bounds(x,width,limit):
    return type(x) is list and len(x)==width and all(type(pair) is list and len(pair)==2
            and all(_number(n,0,limit) for n in pair) and pair[0]<=pair[1] for pair in x)


def _side_valid(side,revision,artifact_sha,parsed,metrics):
    if type(side) is not dict or set(side)!=_PRIVATE_SIDE:return False
    if side["revision_id"] not in (None,revision) or (side["revision_id"] is not None and type(side["revision_id"]) is not str):return False
    if side["sha256"] not in (None,artifact_sha) or (side["sha256"] is not None and type(side["sha256"]) is not str):return False
    if side["scene_index"] is not None and (not _int(side["scene_index"],0,127) or side["scene_index"]!=parsed.scene_index):return False
    dims=side["dimensions_m"];vol=side["volume_m3"];top=side["topology"]
    if dims is not None:
        if not _vector(dims) or metrics.summary is None or list(metrics.summary.extents)!=dims:return False
    if vol is not None:
        if (not _number(vol,0,1e100) or metrics.summary is None or metrics.summary.volume_status!="observed_signed_only"
                or metrics.summary.components!=1 or metrics.summary.absolute_component_signed_volume_sum!=vol):return False
    if top is not None:
        if (type(top) is not dict or set(top)!=_TOPOLOGY or metrics.summary is None
                or any(not _int(v) or getattr(metrics.summary,k,None)!=v for k,v in top.items())):return False
    if side["dimension_bounds_m"] is not None and not _bounds(side["dimension_bounds_m"],3,1e9):return False
    # volume_bounds_m3 is one [low,high] vector
    if side["volume_bounds_m3"] is not None and not _bounds([side["volume_bounds_m3"]],1,1e27):return False
    return True


def _validate_policy(report,binding_inputs,parsed,metrics,contract):
    # Only reviewed evaluator output allowed, canonical copy and exact schema.
    if type(report) is not dict or set(report)!=_PRIVATE_REPORT:raise EvidenceInputError("policy_report_schema_mismatch")
    if (report["schema"]!="geometry-gate.private-report.v1" or report["mode"]!="offline_fixture"
            or type(report["verdict"]) is not str or report["verdict"] not in _STATUSES
            or report["contract_sha256"]!=binding_inputs["contract_sha256"] or report["metric_profile"]!=METRIC_PROFILE
            or any(report[k] is not False for k in _FALSE_FLAGS)):
        raise EvidenceInputError("policy_report_identity_mismatch")
    if canonical_bytes(report["tolerance"])!=canonical_bytes(contract["tolerance"]):
        raise EvidenceInputError("policy_tolerance_identity_mismatch")
    for i,side_name in enumerate(("baseline","candidate")):
        if not _side_valid(report[side_name],binding_inputs[side_name+"_revision"],binding_inputs[side_name+"_glb_sha256"],parsed[i],metrics[i]):
            raise EvidenceInputError("policy_measurement_identity_mismatch")
        if any(canonical_bytes(report[side_name][key])!=canonical_bytes(contract[side_name][key])
               for key in ("dimension_bounds_m","volume_bounds_m3")):
            raise EvidenceInputError("policy_bounds_identity_mismatch")
    checks=report["checks"]
    if type(checks) is not list or not 1<=len(checks)<=MAX_CHECKS:raise EvidenceInputError("policy_check_inventory_invalid")
    seen=set();requirements=[]
    for row in checks:
        if (type(row) is not dict or set(row)!={"rule_id","node_index","status","reason"}
                or not _id(row["rule_id"]) or not _id(row["reason"])
                or (row["node_index"] is not None and not _int(row["node_index"],0,127))
                or type(row["status"]) is not str or row["status"] not in _STATUSES):
            raise EvidenceInputError("policy_check_schema_mismatch")
        key=(row["rule_id"],row["node_index"])
        if key in seen:raise EvidenceInputError("policy_duplicate_check")
        seen.add(key)
        check_id=canonical_sha256(["geometry-gate.check.v1",binding_inputs["contract_sha256"],*key])
        rule_sha=canonical_sha256(["geometry-gate.rule.v1",binding_inputs["contract_sha256"],METRIC_PROFILE,*key])
        requirements.append(RequiredCheck(check_id,row["rule_id"],row["node_index"],rule_sha,
                                          canonical_sha256(row),row["status"],row["reason"]))
    # Independently check the expected rule inventory, including both artifact
    # sides and every common reachable node with actual geometry evidence.
    fixed={("contract",None),("node_inventory",None),("allowance_inventory",None)}
    fixed|={(side+"_"+rule,None) for side in ("baseline","candidate")
            for rule in ("binding","geometry","topology","dimensions","volume")}
    by_key={(q.rule_id,q.node_index):q.policy_status for q in requirements}
    # Independently reconfirm the small, numerical rule subset against the
    # exact bound contract and measured report; the reviewed policy owns the
    # richer mesh/layout comparison. Missing numbers can only yield HOLD.
    for i,side_name in enumerate(("baseline","candidate")):
        side=report[side_name]
        tol=contract["tolerance"]
        dims=side["dimensions_m"];volume=side["volume_m3"]
        def within(value,limits,epsilon):return limits[0]-epsilon<=value<=limits[1]+epsilon
        dims_status=("HOLD" if dims is None else "PASS" if all(
            within(value,limits,tol["length_m"]) for value,limits in zip(dims,contract[side_name]["dimension_bounds_m"])) else "FAIL")
        volume_status=("HOLD" if volume is None else "PASS" if within(volume,contract[side_name]["volume_bounds_m3"],tol["volume_m3"]) else "FAIL")
        if (by_key.get((side_name+"_dimensions",None))!=dims_status
                or by_key.get((side_name+"_volume",None))!=volume_status
                or by_key.get((side_name+"_topology",None))!=("PASS" if volume is not None else "HOLD")):
            raise EvidenceInputError("policy_measurement_rule_status_mismatch")
        if by_key.get((side_name+"_geometry",None))=="PASS" and (
                parsed[i].status!="valid" or metrics[i].status!="measured" or
                side["dimensions_m"] is None or side["topology"] is None or side["scene_index"]!=parsed[i].scene_index):
            raise EvidenceInputError("policy_geometry_status_mismatch")
    if all(by_key.get((s+"_geometry",None))=="PASS" for s in ("baseline","candidate")):
        bnodes={n.node_index:n for n in parsed[0].nodes};cnodes={n.node_index:n for n in parsed[1].nodes}
        for i in bnodes.keys()&cnodes.keys():
            fixed|={(r,i) for r in ("node_hierarchy","local_transform","world_transform","pivot_origin","mesh_identity")}
            if bnodes[i].mesh_index is not None and cnodes[i].mesh_index is not None:
                fixed.add(("world_bounds",i))
    if seen!=fixed:raise EvidenceInputError("policy_missing_or_extra_checks")
    statuses={q.policy_status for q in requirements}
    aggregate="HOLD" if "HOLD" in statuses else "FAIL" if "FAIL" in statuses else "PASS"
    if report["verdict"]!=aggregate:raise EvidenceInputError("policy_aggregate_mismatch")
    # No non-PASS policy can accidentally be promoted by completed receipts.
    if report["verdict"]=="PASS":
        if (any(q.policy_status!="PASS" for q in requirements)
                or any(p.status!="valid" or p.scene_index is None for p in parsed)
                or any(m.status!="measured" or m.summary is None for m in metrics)
                or any(report[s]["revision_id"]!=binding_inputs[s+"_revision"]
                       or report[s]["sha256"]!=binding_inputs[s+"_glb_sha256"]
                       or report[s]["scene_index"]!=parsed[i].scene_index
                       or report[s]["dimensions_m"] is None or report[s]["volume_m3"] is None or report[s]["topology"] is None
                       for i,s in enumerate(("baseline","candidate")))):
            raise EvidenceInputError("policy_pass_without_complete_measurement")
    return tuple(requirements)


def _digest_selected(blob):
    if type(blob) is not bytes or len(blob)>MAX_GLTF_BYTES:raise EvidenceInputError("selected_glb_limit")
    return sha256(blob).hexdigest()


class EvidenceLedger:
    """Bounded in-memory, one-attempt receipt tracker. No durable/auth claim."""
    def __init__(self,*_args,**_kwargs):
        raise EvidenceInputError("use_from_selected")

    @classmethod
    def from_selected(cls,contract,baseline_bytes,candidate_bytes,*,scope_id,baseline_revision,candidate_revision,
                      expected_contract_sha256,expected_baseline_sha256,expected_candidate_sha256,
                      evaluated_at_ms,max_age_ms=300_000):
        """Evaluate exact pinned bytes with reviewed fixture dependencies.

        Expected hashes are supplied by the fixture coordinator independently of
        the receipt. No paths are accepted. Unknown/invalid parsed geometry does
        not invent geometry metrics. Invalid pin/contract raises fixed input
        error (no report/approval). A policy HOLD/FAIL is retained, never green.
        """
        if (not _id(scope_id) or not _id(baseline_revision) or not _id(candidate_revision)
                or baseline_revision==candidate_revision or not _int(evaluated_at_ms)
                or not _int(max_age_ms,1,MAX_AGE_MS) or not all(_sha(s) for s in
                    (expected_contract_sha256,expected_baseline_sha256,expected_candidate_sha256))):
            raise EvidenceInputError("selected_context_invalid")
        contract=_clone_contract(contract)
        if canonical_sha256(contract)!=expected_contract_sha256:raise EvidenceInputError("selected_contract_digest_mismatch")
        if (_digest_selected(baseline_bytes)!=expected_baseline_sha256 or _digest_selected(candidate_bytes)!=expected_candidate_sha256):
            raise EvidenceInputError("selected_artifact_digest_mismatch")
        # Only trusted local fixture code; no externally supplied result object.
        from .glb import parse_glb,PARSER_PROFILE as actual_parser_profile
        from .metrics import measure,METRICS_PROFILE as actual_metric_engine_profile
        from .policy import contract_fingerprint,evaluate_contract
        if type(actual_parser_profile) is not str or actual_parser_profile!=PARSER_PROFILE:raise EvidenceInputError("parser_profile_mismatch")
        if type(actual_metric_engine_profile) is not str or actual_metric_engine_profile!=METRICS_ENGINE_PROFILE:
            raise EvidenceInputError("metrics_engine_profile_mismatch")
        try:
            fingerprint=contract_fingerprint(contract)
        except (ValueError,TypeError,KeyError,RecursionError,OverflowError):
            raise EvidenceInputError("selected_contract_invalid") from None
        if fingerprint!=expected_contract_sha256:raise EvidenceInputError("policy_contract_digest_mismatch")
        if (contract.get("baseline",{}).get("revision_id")!=baseline_revision
                or contract.get("candidate",{}).get("revision_id")!=candidate_revision
                or contract.get("baseline",{}).get("sha256")!=expected_baseline_sha256
                or contract.get("candidate",{}).get("sha256")!=expected_candidate_sha256):
            raise EvidenceInputError("contract_selection_mismatch")
        parsed=(parse_glb(baseline_bytes),parse_glb(candidate_bytes))
        metrics=tuple(measure(p) for p in parsed)
        scene_digests=tuple(_scene_identity(p,x) for p,x in zip(parsed,(expected_baseline_sha256,expected_candidate_sha256)))
        metric_digests=tuple(_metric_digest(m,x) for m,x in zip(metrics,(expected_baseline_sha256,expected_candidate_sha256)))
        binding_inputs={"scope_id":scope_id,"baseline_revision":baseline_revision,"candidate_revision":candidate_revision,
                        "baseline_glb_sha256":expected_baseline_sha256,"candidate_glb_sha256":expected_candidate_sha256,
                        "contract_sha256":expected_contract_sha256,"parser_profile_id":PARSER_PROFILE,"metric_profile_id":METRIC_PROFILE,
                        "metric_engine_profile_id":METRICS_ENGINE_PROFILE,
                        "baseline_scene_index":parsed[0].scene_index,"candidate_scene_index":parsed[1].scene_index,
                        "baseline_scene_sha256":scene_digests[0],"candidate_scene_sha256":scene_digests[1],
                        "baseline_metrics_sha256":metric_digests[0],"candidate_metrics_sha256":metric_digests[1]}
        try:raw_report=evaluate_contract(contract,baseline_bytes,candidate_bytes,baseline_revision=baseline_revision,candidate_revision=candidate_revision)
        except (ValueError,TypeError,KeyError,RecursionError,OverflowError):
            raise EvidenceInputError("policy_evaluation_failed") from None
        report=json.loads(canonical_bytes(raw_report))
        requirements=_validate_policy(report,binding_inputs,parsed,metrics,contract)
        binding=Binding(**binding_inputs,policy_report_sha256=canonical_sha256(report),
                        check_inventory_sha256=canonical_sha256([asdict(q) for q in requirements]))
        if not _binding_valid(binding):raise EvidenceInputError("derived_binding_invalid")
        ledger=object.__new__(cls)
        ledger._lock=threading.RLock()
        ledger._binding=binding
        ledger._attempt_id="attempt-"+secrets.token_hex(16)
        ledger._evaluated=evaluated_at_ms
        ledger._clock_floor=evaluated_at_ms
        ledger._age_limit=max_age_ms
        ledger._policy=report
        ledger._requirements=requirements
        ledger._received={}
        ledger._fault=None
        expected=[]
        for sequence,q in enumerate(requirements,1):
            args=dict(binding_sha256=binding.binding_sha256,attempt_id=ledger._attempt_id,check_id=q.check_id,
                      rule_id=q.rule_id,node_index=q.node_index,rule_sha256=q.rule_sha256,
                      policy_check_sha256=q.policy_check_sha256,policy_report_sha256=binding.policy_report_sha256,
                      baseline_scene_sha256=binding.baseline_scene_sha256,candidate_scene_sha256=binding.candidate_scene_sha256,
                      baseline_metrics_sha256=binding.baseline_metrics_sha256,candidate_metrics_sha256=binding.candidate_metrics_sha256,
                      status=q.policy_status,observed_at_ms=evaluated_at_ms,sequence=sequence)
            receipt=Receipt(**args,receipt_sha256=canonical_sha256({"schema":"geometry-gate.receipt.v1",**args}))
            expected.append(receipt)
        ledger._expected=tuple(expected)
        ledger._expected_by_id={r.check_id:r for r in expected}
        return ledger

    @property
    def private_binding(self):return self._binding
    @property
    def required_checks(self):return self._requirements
    @property
    def attempt_id(self):return self._attempt_id
    def private_policy_report(self):
        # Detached exact JSON. Never public without policy/evidence projection.
        return json.loads(canonical_bytes(self._policy))
    def expected_receipts(self):
        # Issued only from this ledger's reviewed byte evaluation; immutable.
        return self._expected

    def _context(self,now_ms,expected_binding):
        if not _int(now_ms) or now_ms<self._clock_floor:
            return "clock_regression"
        self._clock_floor=now_ms
        if expected_binding is not None and (not _binding_valid(expected_binding)
                or expected_binding.binding_sha256!=self._binding.binding_sha256):
            return "binding_mismatch"
        if self._fault is not None:return self._fault
        if now_ms-self._evaluated>self._age_limit:return "evidence_stale"
        return None

    def record(self,receipt,*,now_ms,expected_binding=None):
        """Strict one receipt per exact check, in declared inventory order."""
        with self._lock:
            reason=self._context(now_ms,expected_binding)
            if reason:return RecordResult(False,reason,len(self._received))
            if not _receipt_valid(receipt):
                self._fault="invalid_receipt"
                return RecordResult(False,self._fault,len(self._received))
            if receipt.check_id in self._received:
                self._fault="receipt_conflict"
                return RecordResult(False,self._fault,len(self._received))
            expected=self._expected_by_id.get(receipt.check_id)
            if expected is None or canonical_bytes(asdict(expected))!=canonical_bytes(asdict(receipt)):
                self._fault="invalid_receipt"
                return RecordResult(False,self._fault,len(self._received))
            if receipt.sequence!=len(self._received)+1:
                self._fault="out_of_order"
                return RecordResult(False,self._fault,len(self._received))
            self._received[receipt.check_id]=receipt
            return RecordResult(True,"receipt_recorded",len(self._received))

    def matches_selected(self,contract,baseline_bytes,candidate_bytes,*,baseline_revision,candidate_revision):
        """Recheck fresh supplied selected bytes/revisions/contract, not a path."""
        try:
            return (type(baseline_revision) is str and type(candidate_revision) is str
                    and baseline_revision==self._binding.baseline_revision and candidate_revision==self._binding.candidate_revision
                    and _digest_selected(baseline_bytes)==self._binding.baseline_glb_sha256
                    and _digest_selected(candidate_bytes)==self._binding.candidate_glb_sha256
                    and canonical_sha256(_clone_contract(contract))==self._binding.contract_sha256)
        except EvidenceInputError:return False

    def inspect(self,*,now_ms,expected_binding=None):
        """Current result for this exact immutable selection, not unseen files."""
        with self._lock:
            global_reason=self._context(now_ms,expected_binding)
            results=[]
            for q in self._requirements:
                r=self._received.get(q.check_id)
                verified=r is not None and global_reason is None
                if verified:
                    status=q.policy_status
                    reason={"PASS":"policy_check_bound","FAIL":"policy_check_failed","HOLD":"policy_check_held"}[status]
                else:
                    status="HOLD"
                    reason=global_reason or "missing_receipts"
                results.append(FixtureCheckResult(q,self._binding.binding_sha256,self._attempt_id,status,reason,
                                                 q.policy_status,r.observed_at_ms if r else None,
                                                 r.receipt_sha256 if verified else None,verified))
            count=len(results);recorded=len(self._received);verified=sum(r.receipt_verified for r in results)
            passed=sum(r.status=="PASS" for r in results);failed=sum(r.status=="FAIL" for r in results);held=count-passed-failed
            inventory=None
            if global_reason is not None:
                verdict="HOLD";reason=global_reason
            elif recorded!=count:
                verdict="HOLD";reason="missing_receipts"
            else:
                inventory=canonical_sha256([r.receipt_sha256 for r in self._expected])
                verdict=self._policy["verdict"]
                reason={"PASS":"all_checks_bound","FAIL":"policy_failure","HOLD":"policy_hold"}[verdict]
                if verdict=="PASS" and passed!=count:verdict="HOLD";reason="policy_hold";inventory=None
            return EvidenceResult(self._binding,self._attempt_id,verdict,self._policy["verdict"],reason,count,recorded,verified,
                                  passed,failed,held,inventory,self._evaluated,now_ms if _int(now_ms) else self._clock_floor,tuple(results))

    def fixture_results(self,*,now_ms,expected_binding=None):
        return self.inspect(now_ms=now_ms,expected_binding=expected_binding).checks

    def public_report(self,*,now_ms,alias_key,expected_binding=None):
        if type(alias_key) is not bytes or not 32<=len(alias_key)<=64:raise EvidenceInputError("alias_key_invalid")
        result=self.inspect(now_ms=now_ms,expected_binding=expected_binding)
        b=result.binding
        aliases={}
        def alias(domain,*payload):
            encoded=canonical_bytes(["geometry-gate.public-alias.v1",domain,b.binding_sha256,*payload])
            a="gg-"+domain+"-"+hmac.new(alias_key,encoded,"sha256").hexdigest()
            old=aliases.get(a)
            if old is not None and old!=encoded:raise EvidenceInputError("public_alias_collision")
            aliases[a]=encoded
            return a
        rows=[]
        for row in result.checks:
            q=row.requirement
            rows.append({"check_alias":alias("check",q.check_id),"rule_alias":alias("rule",q.rule_id),
                         "node_alias":None if q.node_index is None else alias("node",q.node_index),
                         "status":row.status,"reason":row.reason})
        def safe_side(side_name):
            side=self._policy[side_name]
            # Only validated dimensions, volume and bounded topology counters.
            # Stale/mismatched/conflicted evidence is not current measurement.
            if result.reason in ("evidence_stale","clock_regression","binding_mismatch","receipt_conflict","invalid_receipt","out_of_order"):
                return {"dimensions_m":None,"volume_m3":None,"topology":None}
            return {k:json.loads(canonical_bytes(side[k])) for k in ("dimensions_m","volume_m3","topology")}
        return {"schema":"geometry-gate.evidence-public.v1","mode":"offline_fixture","verdict":result.verdict,
                "policy_verdict":result.policy_verdict,"reason":result.reason,"scope_alias":alias("scope",b.scope_id),
                "baseline_revision_alias":alias("baseline",b.baseline_revision),"candidate_revision_alias":alias("candidate",b.candidate_revision),
                "attempt_alias":alias("attempt",result.attempt_id),"contract_alias":alias("contract",b.contract_sha256),
                "receipt_inventory_alias":alias("receipts",result.receipt_inventory_sha256) if result.receipt_inventory_sha256 else None,
                "required_checks":result.required_checks,"recorded_checks":result.recorded_checks,"verified_checks":result.verified_checks,
                "pass_checks":result.pass_checks,"fail_checks":result.fail_checks,"hold_checks":result.hold_checks,
                "baseline":safe_side("baseline"),"candidate":safe_side("candidate"),"checks":rows,
                "simulated":True,"source_authenticated":False,"owner_authenticated":False,"action_authorized":False,
                "live_ready":False,"engineering_certified":False,"manufacturing_certified":False}
