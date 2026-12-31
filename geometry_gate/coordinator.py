"""Compose exact selected fixture policy, geometry measurements and receipts.

The selected decorative static GLB bytes are measured independently by the
reviewed policy and evidence components. No trusted generator flag, no
caller-supplied metric dict, no real owner approval, certification or action.
Only exact current bound receipt inventory can surface the private policy
verdict as the composed public verdict. Missing or stale receipts hold.
"""
from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
import hmac
import json
import secrets
import re

from .selection import (_check_selection,fixture_contract,manual_selection,SelectionError)

_SCHEMA="geometry-gate.composed-public.v1"
_PARSER_PROFILE="glb2-static-indexed-v1"
_METRIC_ENGINE="indexed-world-measure-v1"
_METRIC_POLICY="static-glb-2.0-single-component-signed-v1"
_STATUSES=frozenset(("PASS","FAIL","HOLD"))
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_POLICY_FLAGS=("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified")
_EVIDENCE_FLAGS=("source_authenticated","owner_authenticated","action_authorized","live_ready","engineering_certified","manufacturing_certified")

class IntegrationError(ValueError):
    """Fixed reason; never expose actual file paths/raw node or digest IDs."""

def _json(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _hash(value):return sha256(_json(value)).hexdigest()

def _sha(value):return type(value) is str and _SHA.fullmatch(value) is not None

def _expect(condition,reason):
    if condition is not True:raise IntegrationError(reason)

def _flags(mapping,keys):
    return all(mapping.get(k) is False for k in keys)

def _policy_status(checks):
    statuses={row["status"] for row in checks}
    # Incomplete/unsupported/unreliable measurement cannot be claimed as a
    # measured contract failure, even when other known failure rows remain.
    return "HOLD" if "HOLD" in statuses else "FAIL" if "FAIL" in statuses else "PASS"


def _check_policy_report(report,contract,contract_sha,baseline_revision,candidate_revision):
    keys={"schema","mode","verdict","contract_sha256","metric_profile","baseline","candidate","checks","tolerance",*_POLICY_FLAGS}
    _expect(type(report) is dict and set(report)==keys and report["schema"]=="geometry-gate.private-report.v1" and
            report["mode"]=="offline_fixture" and _flags(report,_POLICY_FLAGS) and report["contract_sha256"]==contract_sha and
            report["metric_profile"]==_METRIC_POLICY and _json(report["tolerance"])==_json(contract["tolerance"]),"invalid_private_policy_report")
    for label,rev in (("baseline",baseline_revision),("candidate",candidate_revision)):
        side=report[label]
        _expect(type(side) is dict and side.get("revision_id")==rev and side.get("sha256")==contract[label]["sha256"] and
                _json(side.get("dimension_bounds_m"))==_json(contract[label]["dimension_bounds_m"]) and _json(side.get("volume_bounds_m3"))==_json(contract[label]["volume_bounds_m3"]),
                "policy_artifact_binding_mismatch")
    checks=report["checks"]
    _expect(type(checks) is list and 0<len(checks)<=2048,"policy_check_inventory_invalid")
    seen=set()
    for row in checks:
        _expect(type(row) is dict and set(row)=={"rule_id","node_index","status","reason"} and
             type(row["rule_id"]) is str and type(row["reason"]) is str and
             (row["node_index"] is None or type(row["node_index"]) is int and 0<=row["node_index"]<128) and
             type(row["status"]) is str and row["status"] in _STATUSES,"invalid_policy_check")
        key=(row["rule_id"],row["node_index"])
        _expect(key not in seen,"duplicate_policy_check")
        seen.add(key)
    _expect(report["verdict"]==_policy_status(checks),"policy_verdict_mismatch")
    return checks


def _check_binding(ledger,evidence,report,contract,contract_sha,scope_id,old_revision,new_revision):
    b=ledger.private_binding
    _expect(type(b) is evidence.Binding and
            (b.scope_id,b.baseline_revision,b.candidate_revision,b.baseline_glb_sha256,b.candidate_glb_sha256,b.contract_sha256,
             b.parser_profile_id,b.metric_profile_id,b.metric_engine_profile_id,b.policy_report_sha256,
             b.baseline_scene_index,b.candidate_scene_index)==
            (scope_id,old_revision,new_revision,contract["baseline"]["sha256"],contract["candidate"]["sha256"],contract_sha,
             _PARSER_PROFILE,_METRIC_POLICY,_METRIC_ENGINE,_hash(report),report["baseline"]["scene_index"],report["candidate"]["scene_index"]),
            "geometry_evidence_binding_mismatch")
    _expect(all(_sha(getattr(b,k)) for k in ("binding_sha256","baseline_scene_sha256","candidate_scene_sha256",
        "baseline_metrics_sha256","candidate_metrics_sha256","policy_report_sha256","check_inventory_sha256")),
        "geometry_evidence_digest_missing")
    _expect(b.binding_sha256==_hash({"schema":"geometry-gate.binding.v1",**asdict(b)}),"geometry_evidence_binding_digest_mismatch")
    _expect(ledger.private_policy_report()==report,"geometry_evidence_policy_mismatch")
    return b


def _check_receipt_inventory(ledger,evidence,b,checks,evaluated):
    requirements=ledger.required_checks;receipts=ledger.expected_receipts();attempt=ledger.attempt_id
    _expect(type(requirements) is tuple and type(receipts) is tuple and len(requirements)==len(receipts)==len(checks) and
            type(attempt) is str and attempt.startswith("attempt-"),"geometry_evidence_inventory_mismatch")
    _expect(b.check_inventory_sha256==_hash([asdict(q) for q in requirements]),"geometry_check_inventory_digest_mismatch")
    receipt_ids=set()
    for sequence,(row,q,r) in enumerate(zip(checks,requirements,receipts),1):
        _expect(type(q) is evidence.RequiredCheck and type(r) is evidence.Receipt,"geometry_evidence_receipt_type")
        pair=(row["rule_id"],row["node_index"])
        check_id=_hash(["geometry-gate.check.v1",b.contract_sha256,*pair])
        rule_sha=_hash(["geometry-gate.rule.v1",b.contract_sha256,_METRIC_POLICY,*pair])
        row_sha=_hash(row)
        _expect((q.check_id,q.rule_id,q.node_index,q.rule_sha256,q.policy_check_sha256,q.policy_status,q.policy_reason)==
                (check_id,*pair,rule_sha,row_sha,row["status"],row["reason"]),"geometry_check_binding_mismatch")
        _expect((r.binding_sha256,r.attempt_id,r.check_id,r.rule_id,r.node_index,r.rule_sha256,r.policy_check_sha256,
                r.policy_report_sha256,r.baseline_scene_sha256,r.candidate_scene_sha256,r.baseline_metrics_sha256,
                r.candidate_metrics_sha256,r.status,r.observed_at_ms,r.sequence)==
                (b.binding_sha256,attempt,check_id,*pair,rule_sha,row_sha,b.policy_report_sha256,
                 b.baseline_scene_sha256,b.candidate_scene_sha256,b.baseline_metrics_sha256,b.candidate_metrics_sha256,
                 row["status"],evaluated,sequence)
                and type(r.sequence) is int and type(r.observed_at_ms) is int,"geometry_receipt_binding_mismatch")
        payload=asdict(r);receipt_hash=payload.pop("receipt_sha256")
        _expect(receipt_hash==_hash({"schema":"geometry-gate.receipt.v1",**payload}) and check_id not in receipt_ids,
                "geometry_receipt_digest_mismatch")
        receipt_ids.add(check_id)
    return requirements,receipts,attempt


def _verify_evidence_result(result,ledger,evidence,b,requirements,receipts,recorded,attempt,report,now,evaluated,receipt_mode):
    _expect(type(result) is evidence.EvidenceResult and result.binding==b and result.attempt_id==attempt and
            result.policy_verdict==report["verdict"] and all(getattr(result,f) is False for f in _EVIDENCE_FLAGS) and
            result.simulated is True and type(result.evaluated_at_ms) is int and type(result.inspected_at_ms) is int and
            result.evaluated_at_ms==evaluated and result.inspected_at_ms==now and
            all(type(getattr(result,k)) is int for k in ("required_checks","recorded_checks","verified_checks","pass_checks","fail_checks","hold_checks")),
            "geometry_evidence_result_identity")
    _expect(type(result.checks) is tuple and len(result.checks)==len(requirements),"geometry_evidence_result_inventory")
    result_again=ledger.fixture_results(now_ms=now,expected_binding=b)
    _expect(type(result_again) is tuple and len(result_again)==len(result.checks) and
            all(type(row) is evidence.FixtureCheckResult for row in result_again) and
            _json([asdict(row) for row in result_again])==_json([asdict(row) for row in result.checks]),"geometry_evidence_current_result_mismatch")
    verified_expected=0 if receipt_mode=="stale" else recorded
    counts={k:0 for k in _STATUSES}
    for i,(row,q,r) in enumerate(zip(result.checks,requirements,receipts)):
        verified=i<recorded and receipt_mode!="stale"
        expected_status=q.policy_status if verified else "HOLD"
        expected_reason={"PASS":"policy_check_bound","FAIL":"policy_check_failed","HOLD":"policy_check_held"}[q.policy_status] if verified else (
            "evidence_stale" if receipt_mode=="stale" else "missing_receipts")
        _expect(type(row) is evidence.FixtureCheckResult and row.requirement==q and row.binding_sha256==b.binding_sha256 and
                row.attempt_id==attempt and row.policy_status==q.policy_status and row.status==expected_status and row.reason==expected_reason and
                row.receipt_verified is verified and row.receipt_sha256==(r.receipt_sha256 if verified else None) and
                (type(row.observed_at_ms) is int if i<recorded else row.observed_at_ms is None) and row.observed_at_ms==(evaluated if i<recorded else None),"geometry_evidence_row_identity")
        counts[expected_status]+=1
    expected_verdict=report["verdict"] if receipt_mode=="current" else "HOLD"
    expected_reason={"PASS":"all_checks_bound","FAIL":"policy_failure","HOLD":"policy_hold"}[expected_verdict] if receipt_mode=="current" else (
        "evidence_stale" if receipt_mode=="stale" else "missing_receipts")
    inv=_hash([r.receipt_sha256 for r in receipts]) if receipt_mode=="current" else None
    _expect((result.required_checks,result.recorded_checks,result.verified_checks,result.pass_checks,result.fail_checks,result.hold_checks)==
            (len(requirements),recorded,verified_expected,counts["PASS"],counts["FAIL"],counts["HOLD"]) and
            result.verdict==expected_verdict and result.reason==expected_reason and result.receipt_inventory_sha256==inv,
            "geometry_evidence_verdict_mismatch")
    return expected_verdict


def _validate_public_policy(projected,private,key):
    keys={"schema","mode","verdict","contract_alias","baseline","candidate","checks","tolerance",*_POLICY_FLAGS}
    _expect(type(projected) is dict and set(projected)==keys and projected["schema"]=="geometry-gate.public-report.v1" and
            projected["mode"]=="offline_fixture" and _flags(projected,_POLICY_FLAGS) and projected["verdict"]==private["verdict"] and
            _json(projected["tolerance"])==_json(private["tolerance"]),"geometry_public_policy_mismatch")
    digest=private["contract_sha256"]
    def alias(domain,value):
        return domain+":"+hmac.new(key,_json(("geometry-gate-public-v1",domain,value)),sha256).hexdigest()[:32]
    _expect(projected["contract_alias"]==alias("contract",digest),"geometry_public_contract_alias_mismatch")
    for side in ("baseline","candidate"):
        a=private[side];b=projected[side]
        shadow={"artifact_alias":alias("artifact",(digest,side,a["revision_id"],a["sha256"])) if a["sha256"] is not None else None,
                **{k:a[k] for k in ("dimensions_m","volume_m3","dimension_bounds_m","volume_bounds_m3","topology")}}
        _expect(_json(b)==_json(shadow),"geometry_public_artifact_mismatch")
    rows=[]
    for row in private["checks"]:
        i=row["node_index"]
        rows.append({"check_alias":alias("check",(digest,row["rule_id"],i)),"rule_id":row["rule_id"],
                     "node_alias":None if i is None else alias("node",(digest,i)),"status":row["status"],"reason":row["reason"]})
    _expect(_json(projected["checks"])==_json(rows) and len({r["check_alias"] for r in rows})==len(rows),"geometry_public_policy_check_mismatch")


def _validate_public_evidence(projected,result,report,b,key,receipt_mode):
    # Reconstruct only exact approved public fields from the already verified
    # private result, not from a supplied opaque alias order.
    aliases={}
    def alias(domain,*payload):
        data=_json(["geometry-gate.public-alias.v1",domain,b.binding_sha256,*payload])
        a="gg-"+domain+"-"+hmac.new(key,data,"sha256").hexdigest()
        if a in aliases and aliases[a]!=data:raise IntegrationError("geometry_public_alias_collision")
        aliases[a]=data
        return a
    rows=[]
    for row in result.checks:
        q=row.requirement
        rows.append({"check_alias":alias("check",q.check_id),"rule_alias":alias("rule",q.rule_id),
                     "node_alias":None if q.node_index is None else alias("node",q.node_index),"status":row.status,"reason":row.reason})
    def side(name):
        return ({k:None for k in ("dimensions_m","volume_m3","topology")} if receipt_mode=="stale"
                else {k:report[name][k] for k in ("dimensions_m","volume_m3","topology")})
    expected={"schema":"geometry-gate.evidence-public.v1","mode":"offline_fixture","verdict":result.verdict,
        "policy_verdict":result.policy_verdict,"reason":result.reason,"scope_alias":alias("scope",b.scope_id),
        "baseline_revision_alias":alias("baseline",b.baseline_revision),"candidate_revision_alias":alias("candidate",b.candidate_revision),
        "attempt_alias":alias("attempt",result.attempt_id),"contract_alias":alias("contract",b.contract_sha256),
        "receipt_inventory_alias":alias("receipts",result.receipt_inventory_sha256) if result.receipt_inventory_sha256 else None,
        **{k:getattr(result,k) for k in ("required_checks","recorded_checks","verified_checks","pass_checks","fail_checks","hold_checks")},
        "baseline":side("baseline"),"candidate":side("candidate"),"checks":rows,"simulated":True,
        **{k:False for k in _EVIDENCE_FLAGS}}
    _expect(type(projected) is dict and _json(projected)==_json(expected),"geometry_public_evidence_projection_mismatch")


def run_gate(contract,baseline,candidate,*,alias_key=None,receipt_mode="current"):
    """One exact selected decorative static fixture contract, no real authority."""
    from . import glb,metrics,policy,evidence
    if type(receipt_mode) is not str or receipt_mode not in ("current","missing_receipt","stale"):
        raise IntegrationError("invalid_fixture_receipt_mode")
    if alias_key is None:alias_key=secrets.token_bytes(32)
    _expect(type(alias_key) is bytes and 32<=len(alias_key)<=64,"invalid_fixture_alias_key")
    _expect(glb.PARSER_PROFILE==_PARSER_PROFILE and metrics.METRICS_PROFILE==_METRIC_ENGINE and policy.METRIC_PROFILE==_METRIC_POLICY,
            "geometry_semantics_profile_mismatch")
    contract_sha,old,new=_check_selection(policy,contract,baseline,candidate)
    direct=policy.evaluate_contract(contract,baseline,candidate,baseline_revision=old,candidate_revision=new)
    checks=_check_policy_report(direct,contract,contract_sha,old,new)
    scope="fixture-scope-"+contract_sha[:32]
    evaluated=1
    max_age=100
    ledger=evidence.EvidenceLedger.from_selected(contract,baseline,candidate,scope_id=scope,baseline_revision=old,candidate_revision=new,
        expected_contract_sha256=contract_sha,expected_baseline_sha256=contract["baseline"]["sha256"],expected_candidate_sha256=contract["candidate"]["sha256"],
        evaluated_at_ms=evaluated,max_age_ms=max_age)
    _expect(type(ledger) is evidence.EvidenceLedger,"invalid_geometry_evidence_ledger")
    binding=_check_binding(ledger,evidence,direct,contract,contract_sha,scope,old,new)
    reqs,receipts,attempt=_check_receipt_inventory(ledger,evidence,binding,checks,evaluated)
    recorded=len(receipts) if receipt_mode!="missing_receipt" else len(receipts)-1
    for i,r in enumerate(receipts[:recorded],1):
        record=ledger.record(r,now_ms=evaluated,expected_binding=binding)
        _expect(type(record) is evidence.RecordResult and record.accepted is True and record.reason=="receipt_recorded" and
                type(record.recorded_checks) is int and record.recorded_checks==i,"geometry_receipt_record_mismatch")
    _expect(ledger.matches_selected(contract,baseline,candidate,baseline_revision=old,candidate_revision=new) is True,
            "geometry_current_selection_mismatch")
    now=evaluated+max_age+1 if receipt_mode=="stale" else evaluated+1
    observed=ledger.inspect(now_ms=now,expected_binding=binding)
    verdict=_verify_evidence_result(observed,ledger,evidence,binding,reqs,receipts,recorded,attempt,direct,now,evaluated,receipt_mode)
    public_policy=policy.public_report(contract,baseline,candidate,baseline_revision=old,candidate_revision=new,alias_key=alias_key)
    public_evidence=ledger.public_report(now_ms=now,alias_key=alias_key,expected_binding=binding)
    _validate_public_policy(public_policy,direct,alias_key)
    _validate_public_evidence(public_evidence,observed,direct,binding,alias_key,receipt_mode)
    return {"schema":_SCHEMA,"mode":"offline_fixture","verdict":verdict,"authorized":False,"certified":False,
            "policy":public_policy,"evidence":public_evidence}


def demo(scenario,*,alias_key=None,receipt_mode="current"):
    return run_gate(*fixture_contract(scenario),alias_key=alias_key,receipt_mode=receipt_mode)


def verify(contract_path,expected_contract_sha256,baseline_path,candidate_path,*,alias_key=None):
    return run_gate(*manual_selection(contract_path,expected_contract_sha256,baseline_path,candidate_path),alias_key=alias_key)
