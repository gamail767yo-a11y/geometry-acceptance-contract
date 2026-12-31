"""Offline presentation of exact redacted Geometry Acceptance fixture reports.

No model loader, coordinates, asset execution, network, export, engineering
assessment or manufacturing certification. Public aliases are re-aliased
for presentation; that is not authentication of the report.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
from pathlib import Path
import re
import secrets
import sys

SCHEMA="geometry-gate.public-report.v1"
STATIC=Path(__file__).with_name("static")
MAX_BYTES=1_048_576
MAX_CHECKS=1552
MAX_NODES=256
MAX_DIMENSION=1e9
MAX_VOLUME=1e27
MAX_COUNTER=2**31-1
STATES=frozenset({"PASS","FAIL","HOLD"})
FLAGS=("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified")
REPORT_KEYS=frozenset({"schema","mode","verdict","contract_alias","baseline","candidate","checks","tolerance",*FLAGS})
ARTIFACT_KEYS=frozenset({"artifact_alias","dimensions_m","volume_m3","dimension_bounds_m","volume_bounds_m3","topology"})
CHECK_KEYS=frozenset({"check_alias","rule_id","node_alias","status","reason"})
TOPOLOGY_KEYS=frozenset({"vertex_count","triangle_count","boundary_edges","non_manifold_edges",
 "non_manifold_vertices","duplicate_faces","degenerate_faces","inconsistent_orientation_edges","components"})
DEFECT_KEYS=TOPOLOGY_KEYS-{"vertex_count","triangle_count","components"}

RULE_LABELS={
 "contract":"Declared contract",
 "baseline_binding":"Baseline artifact binding",
 "candidate_binding":"Candidate artifact binding",
 "baseline_geometry":"Baseline static geometry",
 "candidate_geometry":"Candidate static geometry",
 "baseline_topology":"Baseline indexed topology",
 "candidate_topology":"Candidate indexed topology",
 "baseline_dimensions":"Baseline dimension range",
 "candidate_dimensions":"Candidate dimension range",
 "baseline_volume":"Baseline eligible volume range",
 "candidate_volume":"Candidate eligible volume range",
 "node_inventory":"Selected node inventory",
 "allowance_inventory":"Declared mesh-change scope",
 "node_hierarchy":"Protected node hierarchy",
 "local_transform":"Protected local transform",
 "world_transform":"Protected world transform",
 "pivot_origin":"Protected local pivot / origin",
 "mesh_identity":"Protected indexed mesh identity",
 "world_bounds":"Protected world bounds",
}
NODE_RULES=frozenset({"node_hierarchy","local_transform","world_transform","pivot_origin","mesh_identity","world_bounds"})
GLOBAL_RULES=frozenset(RULE_LABELS)-NODE_RULES
RULE_REASONS={
 "contract":{"contract_valid":"PASS","invalid_contract":"HOLD"},
 "node_inventory":{"static_node_inventory_preserved":"PASS","static_node_inventory_changed":"FAIL","protected_node_missing":"HOLD","node_inventory_unknown":"HOLD"},
 "allowance_inventory":{"declared_mesh_scope_valid":"PASS","declared_mesh_scope_mismatch":"FAIL","node_inventory_unknown":"HOLD"},
 "node_hierarchy":{"hierarchy_preserved":"PASS","hierarchy_changed":"FAIL","node_evidence_unknown":"HOLD"},
 "mesh_identity":{"mesh_identity_preserved":"PASS","mesh_identity_changed":"FAIL","declared_mesh_change_matched":"PASS","declared_mesh_change_mismatch":"FAIL","node_evidence_unknown":"HOLD"},
 "world_bounds":{"world_bounds_preserved":"PASS","world_bounds_changed":"FAIL","world_bounds_edit_scoped":"PASS","node_evidence_unknown":"HOLD"}
}
for side in ("baseline","candidate"):
 RULE_REASONS[side+"_binding"]={"artifact_binding_matched":"PASS","artifact_binding_mismatch":"HOLD"}
 RULE_REASONS[side+"_geometry"]={"static_geometry_measured":"PASS","invalid_geometry":"HOLD","unsupported_geometry":"HOLD","missing_geometry_evidence":"HOLD"}
 RULE_REASONS[side+"_topology"]={"indexed_closed_component_observed":"PASS","topology_defect_or_unknown":"HOLD"}
 RULE_REASONS[side+"_dimensions"]={"dimension_bounds_match":"PASS","dimension_bounds_exceeded":"FAIL","dimensions_unknown":"HOLD"}
 RULE_REASONS[side+"_volume"]={"volume_bounds_match":"PASS","volume_bounds_exceeded":"FAIL","volume_unknown":"HOLD"}
for rule in ("local_transform","world_transform","pivot_origin"):
 RULE_REASONS[rule]={"transform_preserved":"PASS","transform_changed":"FAIL","node_evidence_unknown":"HOLD"}

REASON_LABELS={
 "contract_valid":"The declared synthetic fixture contract is valid.",
 "invalid_contract":"A valid exact contract is not established.",
 "artifact_binding_matched":"The selected artifact matches the exact fixture binding.",
 "artifact_binding_mismatch":"The selected artifact binding does not match or is unavailable.",
 "static_geometry_measured":"Supported static indexed geometry was measured.",
 "invalid_geometry":"The recorded geometry is invalid or cannot be evaluated.",
 "unsupported_geometry":"This geometry is outside the supported analytic fixture scope.",
 "missing_geometry_evidence":"Required geometry evidence is unavailable.",
 "indexed_closed_component_observed":"One eligible closed, oriented indexed component was observed. This is not solid certification.",
 "topology_defect_or_unknown":"Topology has a recorded defect or lacks eligible evidence; no pass is established.",
 "dimension_bounds_match":"Recorded axis extents are within their declared interval bounds.",
 "dimension_bounds_exceeded":"At least one measured axis extent is outside its declared interval.",
 "dimensions_unknown":"Required extent measurement or interval evidence is unknown.",
 "volume_bounds_match":"Eligible volume magnitude is within the declared interval.",
 "volume_bounds_exceeded":"Eligible volume magnitude is outside the declared interval.",
 "volume_unknown":"An eligible bounded volume observation is not available.",
 "static_node_inventory_preserved":"The recorded static node inventory is preserved.",
 "static_node_inventory_changed":"The selected static node inventory changed beyond its declared scope.",
 "protected_node_missing":"A required protected node is missing from the observed inventory.",
 "node_inventory_unknown":"The required node inventory evidence is unknown.",
 "declared_mesh_scope_valid":"The declared mesh-change scope is consistent with the selected fixture.",
 "declared_mesh_scope_mismatch":"The declared mesh-change scope and observed inventory do not agree.",
 "hierarchy_preserved":"The selected node hierarchy is preserved.",
 "hierarchy_changed":"The selected protected hierarchy changed.",
 "node_evidence_unknown":"Required protected node evidence is unavailable.",
 "transform_preserved":"The selected protected transform or local origin is preserved.",
 "transform_changed":"The selected protected transform or local origin changed.",
 "mesh_identity_preserved":"The selected indexed mesh identity is preserved.",
 "mesh_identity_changed":"The selected protected indexed mesh identity changed.",
 "declared_mesh_change_matched":"The declared selected mesh change matches the fixture allowance.",
 "declared_mesh_change_mismatch":"The selected mesh change does not match the declared allowance.",
 "world_bounds_preserved":"The selected protected world bounds are preserved.",
 "world_bounds_changed":"The selected protected world bounds changed outside the allowed scope.",
 "world_bounds_edit_scoped":"The recorded world-bounds edit is confined to the declared fixture scope.",
}
class ReportError(ValueError):
    """Generic error codes only, never untrusted payloads."""

def _require(ok,code):
    if not ok:raise ReportError(code)

def _keys(value,keys):
    _require(type(value) is dict and set(value)==keys,"invalid_object_keys")

def _alias_ok(value,domain,nullable=False):
    return value is None and nullable or type(value) is str and re.fullmatch(re.escape(domain)+r":[0-9a-f]{32}",value) is not None

def _numeric(value,maximum):
    return type(value) in (int,float) and 0<=value<=maximum and (type(value) is int or math.isfinite(value))

def _number_or_none(value,maximum):
    return value is None or _numeric(value,maximum)

def _vector(value,n,maximum):
    return value is None or (type(value) is list and len(value)==n and all(_numeric(x,maximum) for x in value))

def _interval(value,maximum):
    return value is None or (_vector(value,2,maximum) and value[0]<=value[1])

def _dimension_bounds(value):
    return value is None or (type(value) is list and len(value)==3 and all(x is not None and _interval(x,MAX_DIMENSION) for x in value))

def _topology_eligible(topology):
    return topology is not None and topology["components"]==1 and topology["vertex_count"]>=4 and topology["triangle_count"]>=4 and all(topology[k]==0 for k in DEFECT_KEYS)

def _artifact(a):
    _keys(a,ARTIFACT_KEYS)
    _require(_alias_ok(a["artifact_alias"],"artifact",True),"invalid_artifact_alias")
    _require(_vector(a["dimensions_m"],3,MAX_DIMENSION) and _number_or_none(a["volume_m3"],MAX_VOLUME)
        and _dimension_bounds(a["dimension_bounds_m"]) and _interval(a["volume_bounds_m3"],MAX_VOLUME),"invalid_metric_values")
    topology=a["topology"]
    if topology is not None:
        _keys(topology,TOPOLOGY_KEYS)
        _require(all(type(v) is int and 0<=v<=MAX_COUNTER for v in topology.values()),"invalid_topology_counters")
    if a["artifact_alias"] is None:_require(a["dimensions_m"] is None and a["volume_m3"] is None and topology is None,"unbound_observations")
    if a["volume_m3"] is not None:_require(a["volume_m3"]>0 and _topology_eligible(topology),"ineligible_volume")
    return a

def _view_key(key):
    if key is None:return secrets.token_bytes(32)
    _require(type(key) is bytes and 32<=len(key)<=64,"invalid_alias_key")
    return key

def _alias(key,domain,value,seen):
    if value is None:return None
    digest=hmac.new(key,("geometry-view-v1\0"+domain+"\0"+value).encode(),hashlib.sha256).hexdigest()[:20]
    result=domain.upper()+"-"+digest
    _require(result not in seen or seen[result]==(domain,value),"opaque_alias_collision")
    seen[result]=(domain,value);return result

def _as_text(v):
    # Display exact public numeric representation, not JavaScript arithmetic.
    if v is None:return None
    if type(v) is list:return [_as_text(x) for x in v]
    return str(v)

def _view_artifact(a,key,seen):
    return {"artifact_alias":_alias(key,"art",a["artifact_alias"],seen),
      **{k:_as_text(a[k]) for k in ("dimensions_m","volume_m3","dimension_bounds_m","volume_bounds_m3")},
      "topology":None if a["topology"] is None else dict(a["topology"])}

def _metric_consistency(check,a,tolerance):
    status,rule=check["status"],check["rule_id"]
    if rule.endswith("_binding"):
        _require((a["artifact_alias"] is not None)==(status=="PASS"),"artifact_binding_contradiction")
    if rule.endswith("_geometry"):
        if status=="PASS":
            _require(a["artifact_alias"] is not None and a["dimensions_m"] is not None and a["topology"] is not None,"missing_geometry_pass_evidence")
        else:
            _require(a["dimensions_m"] is None and a["volume_m3"] is None and a["topology"] is None,"unsupported_geometry_observations")
    if rule.endswith("_topology"):
        eligible=_topology_eligible(a["topology"]) and a["volume_m3"] is not None
        _require((status=="PASS")==eligible,"topology_check_contradiction")
    if rule.endswith("_dimensions"):
        values,bounds=a["dimensions_m"],a["dimension_bounds_m"]
        known=values is not None and bounds is not None
        _require((status!="HOLD")==known,"dimension_availability_contradiction")
        if known:
            _require(tolerance is not None,"missing_dimension_tolerance")
            tol=tolerance["length_m"]
            matches=all(lo-tol<=actual<=hi+tol for actual,(lo,hi) in zip(values,bounds))
            _require(matches==(status=="PASS"),"dimension_check_contradiction")
    if rule.endswith("_volume"):
        value,bounds=a["volume_m3"],a["volume_bounds_m3"]
        known=value is not None and bounds is not None
        _require((status!="HOLD")==known,"volume_availability_contradiction")
        if known:
            _require(tolerance is not None,"missing_volume_tolerance")
            tol=tolerance["volume_m3"]
            _require((bounds[0]-tol<=value<=bounds[1]+tol)==(status=="PASS"),"volume_check_contradiction")

def _normalize_policy(report,*,alias_key=None):
    """Strict geometry policy projection with fixture-only observations."""
    _keys(report,REPORT_KEYS)
    _require(report["schema"]==SCHEMA and report["mode"]=="offline_fixture"
             and all(report[x] is False for x in FLAGS),"invalid_report_mode")
    verdict=report["verdict"]
    _require(type(verdict) is str and verdict in STATES,"invalid_verdict")
    contract=report["contract_alias"]
    _require(_alias_ok(contract,"contract",True),"invalid_contract_alias")
    tolerance=report["tolerance"]
    if contract is None:_require(tolerance is None,"unexpected_contract_tolerance")
    else:
        _keys(tolerance,{"length_m","matrix_abs","volume_m3"})
        _require(_numeric(tolerance["length_m"],0.001) and _numeric(tolerance["matrix_abs"],1e-6)
                 and _numeric(tolerance["volume_m3"],1e-6),"invalid_tolerance")
    baseline,candidate=(_artifact(report[k]) for k in ("baseline","candidate"))
    _require(baseline["artifact_alias"] is None or candidate["artifact_alias"] is None or baseline["artifact_alias"]!=candidate["artifact_alias"],"artifact_alias_collision")
    checks=report["checks"]
    _require(type(checks) is list and 1<=len(checks)<=MAX_CHECKS,"invalid_check_count")
    key=_view_key(alias_key);seen={};ids=set();pairs=set();node_groups={};glob=set();out=[]
    for c in checks:
        _keys(c,CHECK_KEYS)
        check_alias,node,rule,status,reason=(c[k] for k in ("check_alias","node_alias","rule_id","status","reason"))
        _require(_alias_ok(check_alias,"check") and check_alias not in ids,"invalid_check_alias")
        ids.add(check_alias)
        _require(type(rule) is str and rule in RULE_LABELS and type(status) is str and status in STATES,"invalid_rule")
        _require(type(reason) is str and RULE_REASONS[rule].get(reason)==status,"invalid_reason")
        if rule in NODE_RULES:
            _require(_alias_ok(node,"node"),"invalid_node_alias");node_groups.setdefault(node,set()).add(rule)
        else:
            _require(node is None,"global_rule_node_binding");glob.add(rule)
        _require((rule,node) not in pairs,"duplicate_rule_binding");pairs.add((rule,node))
        if rule.startswith("baseline_"):_metric_consistency(c,baseline,tolerance)
        if rule.startswith("candidate_"):_metric_consistency(c,candidate,tolerance)
        if rule=="contract" and status=="PASS":_require(contract is not None,"unbound_contract_pass")
        out.append({"check_alias":_alias(key,"chk",check_alias,seen),"node_alias":_alias(key,"nod",node,seen),
                    "rule_label":RULE_LABELS[rule],"status":status,"reason_label":REASON_LABELS[reason],
                    "category":"protected" if rule in NODE_RULES else "global"})
    _require("contract" in glob and len(node_groups)<=MAX_NODES,"invalid_rule_inventory")
    actual="HOLD" if any(c["status"]=="HOLD" for c in checks) else "FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS"
    _require(actual==verdict,"verdict_mismatch")
    required_node_rules=NODE_RULES-{"world_bounds"}
    if contract is None:
        _require(len(checks)==1 and checks[0]["rule_id"]=="contract" and checks[0]["status"]=="HOLD"
                 and all(v is None for a in (baseline,candidate) for v in a.values()),"invalid_contract_evidence")
    else:
        _require(all(a["dimension_bounds_m"] is not None and a["volume_bounds_m3"] is not None for a in (baseline,candidate)),"missing_declared_bounds")
        _require(glob==GLOBAL_RULES and all(r in REASON_LABELS for r in [c["reason"] for c in checks])
                 and any(c["rule_id"]=="contract" and c["status"]=="PASS" for c in checks)
                 and all(required_node_rules<=rules<=NODE_RULES for rules in node_groups.values()),"incomplete_rule_inventory")
    if verdict=="PASS":
        _require(contract is not None and bool(node_groups) and any("world_bounds" in rules for rules in node_groups.values()),"incomplete_pass_inventory")
    return {"schema":SCHEMA,"mode":"offline_fixture","verdict":verdict,**{f:False for f in FLAGS},
            "contract_alias":_alias(key,"ctr",contract,seen),
            "baseline":_view_artifact(baseline,key,seen),"candidate":_view_artifact(candidate,key,seen),
            "checks":out,"tolerance":None if tolerance is None else {k:_as_text(v) for k,v in tolerance.items()},
            "identity_mode":"opaque_per_view","numeric_display_mode":"exact_decimal_text"}

COMPOSED_SCHEMA="geometry-gate.composed-public.v1"
EVIDENCE_SCHEMA="geometry-gate.evidence-public.v1"
COMPOSED_KEYS=frozenset({"schema","mode","verdict","authorized","certified","policy","evidence"})
EVIDENCE_FLAGS=("source_authenticated","owner_authenticated","action_authorized","live_ready","engineering_certified","manufacturing_certified")
EVIDENCE_ALIASES={"scope_alias":"scope","baseline_revision_alias":"baseline","candidate_revision_alias":"candidate",
                  "attempt_alias":"attempt","contract_alias":"contract","receipt_inventory_alias":"receipts"}
COUNT_KEYS=("required_checks","recorded_checks","verified_checks","pass_checks","fail_checks","hold_checks")
EVIDENCE_KEYS=frozenset({"schema","mode","verdict","policy_verdict","reason","baseline","candidate","checks","simulated",
                        *EVIDENCE_FLAGS,*EVIDENCE_ALIASES,*COUNT_KEYS})
EVIDENCE_SIDE_KEYS=frozenset({"dimensions_m","volume_m3","topology"})
EVIDENCE_CHECK_KEYS=frozenset({"check_alias","rule_alias","node_alias","status","reason"})
GLOBAL_FAULTS=frozenset({"evidence_stale","clock_regression","binding_mismatch","receipt_conflict","invalid_receipt","out_of_order"})
BOUND_REASONS={"all_checks_bound":"PASS","policy_failure":"FAIL","policy_hold":"HOLD"}
RECEIPT_CHECK_REASONS={"policy_check_bound":"PASS","policy_check_failed":"FAIL","policy_check_held":"HOLD",
                       "missing_receipts":"HOLD",**{r:"HOLD" for r in GLOBAL_FAULTS}}
RECEIPT_REASON_LABELS={
 "all_checks_bound":"Every required current fixture receipt is bound to the recorded policy check inventory.",
 "policy_failure":"The current exact receipt inventory records a policy failure.",
 "policy_hold":"The current exact receipt inventory includes ineligible or unknown policy evidence.",
 "missing_receipts":"One or more required receipts are missing. Policy observations alone are not acceptance.",
 "evidence_stale":"The receipt evidence is older than the allowed fixture observation window.",
 "clock_regression":"A recorded observation clock moved backward. Receipt evidence is not current.",
 "binding_mismatch":"The supplied evidence does not bind to the selected fixture attempt.",
 "receipt_conflict":"Conflicting receipts prevent a trusted result.",
 "invalid_receipt":"A receipt did not match the selected fixture inventory.",
 "out_of_order":"Receipt ordering was inconsistent with the selected attempt.",
}
RECEIPT_CHECK_LABELS={"policy_check_bound":"Receipt-bound passing policy observation",
 "policy_check_failed":"Receipt-bound failing policy observation","policy_check_held":"Receipt-bound HOLD policy observation",
 **{k:v for k,v in RECEIPT_REASON_LABELS.items() if k not in BOUND_REASONS}}

def _evidence_alias_ok(v,domain,nullable=False):
    return v is None and nullable or type(v) is str and re.fullmatch("gg-"+re.escape(domain)+r"-[0-9a-f]{64}",v) is not None

def _normalize_evidence(e,raw_policy,*,key,seen):
    _keys(e,EVIDENCE_KEYS)
    _require(e["schema"]==EVIDENCE_SCHEMA and e["mode"]=="offline_fixture" and e["simulated"] is True
        and all(e[f] is False for f in EVIDENCE_FLAGS),"invalid_receipt_mode")
    status=e["verdict"];policy_verdict=e["policy_verdict"];reason=e["reason"]
    _require(type(status) is str and status in STATES and policy_verdict==raw_policy["verdict"]
             and type(reason) is str and reason in RECEIPT_REASON_LABELS,"receipt_verdict_mismatch")
    for k,d in EVIDENCE_ALIASES.items():
        _require(_evidence_alias_ok(e[k],d,k=="receipt_inventory_alias"),"invalid_receipt_alias")
    _require(all(type(e[k]) is int and 0<=e[k]<=MAX_CHECKS for k in COUNT_KEYS),"invalid_receipt_counts")
    required,recorded,verified,passed,failed,held=(e[k] for k in COUNT_KEYS)
    _require(required==len(raw_policy["checks"]) and 1<=required<=MAX_CHECKS
             and verified<=recorded<=required and passed+failed+held==required,"receipt_count_inconsistency")
    rows=e["checks"];_require(type(rows) is list and len(rows)==required,"invalid_receipt_check_inventory")
    ids=set();pairs=set();row_counts={"PASS":0,"FAIL":0,"HOLD":0};receipt_bound={"PASS":0,"FAIL":0,"HOLD":0};breakdown={}
    for c in rows:
        _keys(c,EVIDENCE_CHECK_KEYS)
        alias,rule,node,s,r=(c[k] for k in ("check_alias","rule_alias","node_alias","status","reason"))
        _require(_evidence_alias_ok(alias,"check") and alias not in ids and _evidence_alias_ok(rule,"rule")
                 and _evidence_alias_ok(node,"node",True) and (rule,node) not in pairs,"invalid_evidence_check_alias")
        ids.add(alias);pairs.add((rule,node))
        _require(type(s) is str and s in STATES and type(r) is str and RECEIPT_CHECK_REASONS.get(r)==s,"invalid_receipt_check")
        row_counts[s]+=1;breakdown[r]=breakdown.get(r,0)+1
        if r.startswith("policy_check_"):receipt_bound[s]+=1
        elif reason=="missing_receipts":_require(r=="missing_receipts","mixed_missing_receipt_reasons")
        elif reason in GLOBAL_FAULTS:_require(r==reason,"conflicting_receipt_fault")
        else:raise ReportError("unbound_current_receipt")
    policy_counts={s:sum(c["status"]==s for c in raw_policy["checks"]) for s in STATES}
    _require(row_counts=={"PASS":passed,"FAIL":failed,"HOLD":held} and sum(receipt_bound.values())==verified
             and all(receipt_bound[s]<=policy_counts[s] for s in STATES),"receipt_check_count_mismatch")
    inventory=e["receipt_inventory_alias"]
    if reason in BOUND_REASONS:
        _require(status==BOUND_REASONS[reason]==policy_verdict and recorded==verified==required
                 and inventory is not None and receipt_bound==policy_counts,"unbound_final_decision")
    elif reason=="missing_receipts":
        _require(status=="HOLD" and verified==recorded<required and inventory is None,"missing_receipt_mismatch")
    else:
        _require(status=="HOLD" and verified==0 and inventory is None,"invalid_receipt_fault")
    for side in ("baseline","candidate"):
        a=e[side];_keys(a,EVIDENCE_SIDE_KEYS)
        _require(_vector(a["dimensions_m"],3,MAX_DIMENSION) and _number_or_none(a["volume_m3"],MAX_VOLUME),"invalid_receipt_metrics")
        if a["topology"] is not None:
            _keys(a["topology"],TOPOLOGY_KEYS)
            _require(all(type(v) is int and 0<=v<=MAX_COUNTER for v in a["topology"].values()),"invalid_receipt_topology")
        if reason in GLOBAL_FAULTS:_require(all(a[k] is None for k in EVIDENCE_SIDE_KEYS),"stale_metric_observation")
        else:_require(all(a[k]==raw_policy[side][k] for k in EVIDENCE_SIDE_KEYS),"receipt_metric_mismatch")
    return {"verdict":status,"policy_verdict":policy_verdict,"reason_label":RECEIPT_REASON_LABELS[reason],
            **{k:e[k] for k in COUNT_KEYS},
            **{k:_alias(key,"ev"+d,e[k],seen) for k,d in EVIDENCE_ALIASES.items()},
            "reason_counts":[{"label":RECEIPT_CHECK_LABELS[r],"count":n} for r,n in sorted(breakdown.items())],
            "metrics_current":reason not in GLOBAL_FAULTS and verified==required}

def normalize_public_report(report,*,alias_key=None):
    """Validate the composed policy and evidence projections without alias joins."""
    _keys(report,COMPOSED_KEYS)
    _require(report["schema"]==COMPOSED_SCHEMA and report["mode"]=="offline_fixture"
             and report["authorized"] is False and report["certified"] is False,"invalid_composed_mode")
    key=_view_key(alias_key);seen={}
    policy=_normalize_policy(report["policy"],alias_key=key)
    evidence=_normalize_evidence(report["evidence"],report["policy"],key=key,seen=seen)
    expected=evidence["verdict"] if evidence["verdict"]==policy["verdict"] and evidence["verdict"] in ("PASS","FAIL") else "HOLD"
    _require(report["verdict"]==expected,"composed_verdict_mismatch")
    return {**policy,"schema":COMPOSED_SCHEMA,"verdict":expected,"policy_verdict":policy["verdict"],
            "certified":False,"receipt":evidence}

def _model_json(value):
    return json.dumps(value,ensure_ascii=True,separators=(",",":")).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")

def render_contract_report(report,*,alias_key=None):
    model=normalize_public_report(report,alias_key=alias_key)
    html=(STATIC/"contract.html").read_text(encoding="utf-8")
    css=(STATIC/"contract.css").read_text(encoding="utf-8")
    script=(STATIC/"contract.js").read_text(encoding="utf-8")
    digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return html.replace("{{CSS}}",css).replace("{{HASH}}",digest).replace("{{MODEL}}",_model_json(model)).replace("{{SCRIPT}}",script)

def _unique_object(pairs):
    result={}
    for k,v in pairs:
        _require(k not in result,"duplicate_json_key")
        result[k]=v
    return result

def _bad_constant(_):raise ReportError("invalid_json_constant")

def main(argv=None):
    p=argparse.ArgumentParser(description="Render exact redacted offline geometry fixture report")
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args(argv)
    try:
        with args.report.open("rb") as f:raw=f.read(MAX_BYTES+1)
        _require(len(raw)<=MAX_BYTES,"report_too_large")
        report=json.loads(raw,object_pairs_hook=_unique_object,parse_constant=_bad_constant)
        html=render_contract_report(report)
        with args.output.open("x",encoding="utf-8") as f:f.write(html)
    except (OSError,ValueError,TypeError,OverflowError,RecursionError):
        print("GEOMETRY_REPORT_UNAVAILABLE",file=sys.stderr);return 2
    print("OFFLINE_GEOMETRY_REPORT_CREATED");return 0

if __name__=="__main__":raise SystemExit(main())
