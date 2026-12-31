"""Bounded batch acceptance of explicitly selected benign static GLB fixtures.

Every item is independently SHA-pinned, parsed, measured and evaluated by the
unchanged single-pair gate. The importer never consumes cached reports or
receipts, discovers geometry, traverses manifest paths, or authorizes actions.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import hmac
import html
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time

from .coordinator import run_gate,IntegrationError
from .selection import (fixture_contract,contract_bytes,digest as file_digest,_strict_json,
                        MAX_CONTRACT_BYTES,MAX_GLB_BYTES,SelectionError)
from .fixtures import SCENARIOS
from .policy import contract_fingerprint

SCHEMA="geometry-gate.batch-selection.v1"
REPORT_SCHEMA="geometry-gate.batch-public.v1"
MAX_ITEMS=8
MAX_BATCH_BYTES=64*1024*1024
MAX_MANIFEST_BYTES=64*1024
_ITEM=re.compile(r"item-[a-z0-9]{1,24}\Z",re.ASCII)
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_TOP={"schema","mode","items"}
_ITEM_KEYS={"item_id","label","contract","baseline","candidate","baseline_revision","candidate_revision"}
_FILE_KEYS={"sha256","size_bytes"}
_NAMES={"contract":"contract.json","baseline":"baseline.glb","candidate":"candidate.glb"}
_STATES=("PASS","FAIL","HOLD")
_LABELS={x:x.replace("-"," ").capitalize() for x in SCENARIOS};_LABELS["selected_pair"]="Selected pair"
# Closed reviewed comparator rule/reason vocabulary, not arbitrary names.
_TOPO=("vertex_count","triangle_count","boundary_edges","non_manifold_edges","non_manifold_vertices",
       "duplicate_faces","degenerate_faces","inconsistent_orientation_edges","components")

class BatchError(ValueError):
    """Fixed safe diagnostics, never selected file names, paths or geometry."""

def _fail(reason):raise BatchError(reason)
def _sha(x):return type(x) is str and _SHA.fullmatch(x) is not None
def _int(x,lo=0,hi=2**53-1):return type(x) is int and lo<=x<=hi
def _id(x):return type(x) is str and _ID.fullmatch(x) is not None
def _exact(x,keys):return type(x) is dict and set(x)==keys
def _json(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def _agg(states):return "HOLD" if "HOLD" in states else "FAIL" if "FAIL" in states else "PASS"
def _now():return time.perf_counter_ns()
def _elapsed(start):return max(0,(_now()-start)//1000)

def _parse_manifest(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_MANIFEST_BYTES:_fail("batch_manifest_limit")
    try:x=_strict_json(raw)
    except SelectionError:_fail("batch_manifest_invalid")
    if not _exact(x,_TOP) or x["schema"]!=SCHEMA or x["mode"]!="offline_fixture":_fail("batch_manifest_invalid")
    items=x["items"]
    if type(items) is not list or not 1<=len(items)<=MAX_ITEMS:_fail("batch_item_limit")
    names=set();total=0
    for row in items:
        if not _exact(row,_ITEM_KEYS) or type(row["item_id"]) is not str or not _ITEM.fullmatch(row["item_id"]) or row["item_id"] in names:
            _fail("batch_item_identity_invalid")
        names.add(row["item_id"])
        if type(row["label"]) is not str or row["label"] not in _LABELS:_fail("batch_label_invalid")
        if not _id(row["baseline_revision"]) or not _id(row["candidate_revision"]) or row["baseline_revision"]==row["candidate_revision"]:
            _fail("batch_revision_invalid")
        for kind in _NAMES:
            f=row[kind];cap=MAX_CONTRACT_BYTES if kind=="contract" else MAX_GLB_BYTES
            if not _exact(f,_FILE_KEYS) or not _sha(f["sha256"]) or not _int(f["size_bytes"],1,cap):_fail("batch_file_declaration_invalid")
            total+=f["size_bytes"]
            if total>MAX_BATCH_BYTES:_fail("batch_total_byte_limit")
    return x,total

def _open_directory(path,dirfd=None):
    try:
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0)|getattr(os,"O_NOFOLLOW",0),dir_fd=dirfd)
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            os.close(fd);_fail("selected_directory_unavailable")
        return fd
    except OSError:_fail("selected_directory_unavailable")

def _read_at(dirfd,name,limit,expected_size=None):
    if name not in {"batch.json",*_NAMES.values()}:_fail("internal_fixed_filename_required")
    try:
        fd=os.open(name,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0),dir_fd=dirfd)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>limit or (expected_size is not None and st.st_size!=expected_size):
                _fail("selected_file_limit_or_size")
            b=stream.read(limit+1)
    except OSError:_fail("selected_file_unavailable")
    if len(b)>limit or (expected_size is not None and len(b)!=expected_size):_fail("selected_file_limit_or_size")
    return b

def _read_bundle(rootfd,row):
    sub=_open_directory(row["item_id"],rootfd)
    try:
        files={}
        for kind,name in _NAMES.items():
            spec=row[kind]
            raw=_read_at(sub,name,spec["size_bytes"],spec["size_bytes"])
            if file_digest(raw)!=spec["sha256"]:_fail("item_file_digest_mismatch")
            files[kind]=raw
    finally:os.close(sub)
    return files

def _declared_bytes(row):return sum(row[n]["size_bytes"] for n in _NAMES)

def _selection(files,row):
    try:
        contract=_strict_json(files["contract"])
        contract_fingerprint(contract)
    except (SelectionError,ValueError,TypeError,KeyError,OverflowError,RecursionError):_fail("item_contract_invalid")
    for side in ("baseline","candidate"):
        if contract[side]["revision_id"]!=row[side+"_revision"] or contract[side]["sha256"]!=row[side]["sha256"]:
            _fail("item_contract_identity_mismatch")
    return contract,files["baseline"],files["candidate"]

def _numeric(v):return type(v) in (int,float) and math.isfinite(v)
def _side(side):
    if type(side) is not dict:_fail("item_report_invalid")
    dims=side.get("dimensions_m");vol=side.get("volume_m3");top=side.get("topology")
    if dims is not None and (type(dims) is not list or len(dims)!=3 or not all(_numeric(x) and 0<=x<=1e9 for x in dims)):_fail("item_report_invalid")
    if vol is not None and (not _numeric(vol) or not 0<=vol<=1e27):_fail("item_report_invalid")
    if top is not None and (not _exact(top,set(_TOPO)) or not all(_int(x,0,(1<<31)-1) for x in top.values())):_fail("item_report_invalid")
    return {"dimensions_m":dims,"volume_m3":vol,"topology":top,
            "declared_dimension_bounds_m":side["dimension_bounds_m"],"declared_volume_bounds_m3":side["volume_bounds_m3"]}

def _delta(a,b):
    d=[y-x for x,y in zip(a["dimensions_m"],b["dimensions_m"])] if a["dimensions_m"] is not None and b["dimensions_m"] is not None else None
    vol=b["volume_m3"]-a["volume_m3"] if a["volume_m3"] is not None and b["volume_m3"] is not None else None
    top={k:b["topology"][k]-a["topology"][k] for k in _TOPO} if a["topology"] is not None and b["topology"] is not None else None
    return {"dimensions_m":d,"volume_m3":vol,"topology":top}

def _project_report(r,contract,baseline,candidate,key):
    from .dashboard import RULE_LABELS,REASON_LABELS  # existing closed UI vocab
    if (type(r) is not dict or r.get("schema")!="geometry-gate.composed-public.v1" or r.get("mode")!="offline_fixture" or
            r.get("verdict") not in _STATES or r.get("authorized") is not False or r.get("certified") is not False):
        _fail("item_report_invalid")
    p=r["policy"];e=r["evidence"];v=r["verdict"]
    # A cached or swapped report from another item/run cannot match the
    # independently selected contract, byte identities and fresh per-item key.
    cd=contract_fingerprint(contract)
    def alias(domain,value):
        return domain+":"+hmac.new(key,_json(("geometry-gate-public-v1",domain,value)),sha256).hexdigest()[:32]
    if p.get("contract_alias")!=alias("contract",cd) or _json(p.get("tolerance"))!=_json(contract["tolerance"]):
        _fail("item_report_binding_mismatch")
    for side,raw in (("baseline",baseline),("candidate",candidate)):
        goal=contract[side];actual=p[side]
        if (actual.get("artifact_alias")!=alias("artifact",(cd,side,goal["revision_id"],file_digest(raw))) or
                _json(actual.get("dimension_bounds_m"))!=_json(goal["dimension_bounds_m"]) or
                _json(actual.get("volume_bounds_m3"))!=_json(goal["volume_bounds_m3"])):
            _fail("item_report_binding_mismatch")
    if (p["verdict"]!=v or e["verdict"]!=v or not _int(e["verified_checks"],1,2048) or
            e["verified_checks"]!=e["required_checks"] or not _int(e["required_checks"],1,2048) or
            type(e.get("receipt_inventory_alias")) is not str or not re.fullmatch(r"gg-receipts-[0-9a-f]{64}",e["receipt_inventory_alias"],re.ASCII)):
        _fail("item_receipt_inventory_unverified")
    if any(p[k] is not False for k in ("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified")) or any(e[k] is not False for k in ("source_authenticated","owner_authenticated","action_authorized","live_ready","engineering_certified","manufacturing_certified")):
        _fail("item_report_invalid")
    a,b=_side(p["baseline"]),_side(p["candidate"])
    counts={s:0 for s in _STATES};bad=[];pivots=[]
    checks=p["checks"]
    if type(checks) is not list or len(checks)!=e["required_checks"]:_fail("item_report_invalid")
    for x in checks:
        if (not _exact(x,{"check_alias","rule_id","node_alias","status","reason"}) or x["status"] not in _STATES or
                x["rule_id"] not in RULE_LABELS or x["reason"] not in REASON_LABELS or
                x["node_alias"] is not None and (type(x["node_alias"]) is not str or not re.fullmatch(r"node:[0-9a-f]{32}",x["node_alias"],re.ASCII))):
            _fail("item_report_invalid")
        counts[x["status"]]+=1
        if x["rule_id"]=="pivot_origin":pivots.append(x["status"])
        if x["status"]!="PASS":
            bad.append({"rule":x["rule_id"],"rule_label":RULE_LABELS[x["rule_id"]],"node_alias":x["node_alias"],
                        "status":x["status"],"reason":x["reason"],"reason_label":REASON_LABELS[x["reason"]]})
    if _agg([s for s,n in counts.items() if n])!=v:_fail("item_verdict_mismatch")
    return {"verdict":v,"reason":"independently_recomputed_fixture_gate","measurements":{"baseline":a,"candidate":b,"delta":_delta(a,b)},
            "pivot_status":_agg(pivots) if pivots else "HOLD",
            "check_counts":counts,"failed_or_held_checks":bad,
            "receipts":{"required":e["required_checks"],"verified":e["verified_checks"]}}

def _item(rootfd,row,ordinal,key,manifest_sha):
    start=_now()
    alias="pair-"+hmac.new(key,_json(["geometry-gate.batch-item.v1",manifest_sha,row["item_id"],row["contract"]["sha256"],row["baseline"]["sha256"],row["candidate"]["sha256"]]),"sha256").hexdigest()[:16]
    result={"ordinal":ordinal,"item_alias":alias,"declared_label":row["label"],"declared_input_bytes":_declared_bytes(row),
            "verified_input_bytes":None,"verdict":"HOLD","reason":"item_unavailable","measurements":None,
            "pivot_status":"HOLD","check_counts":None,"failed_or_held_checks":[],"receipts":None}
    try:
        files=_read_bundle(rootfd,row);result["verified_input_bytes"]=sum(len(x) for x in files.values())
        contract,a,b=_selection(files,row)
        derived=hmac.new(key,_json(["geometry-gate.batch-pair-key.v1",alias])+secrets.token_bytes(32),"sha256").digest()
        gate=run_gate(contract,a,b,alias_key=derived,receipt_mode="current")
        result.update(_project_report(gate,contract,a,b,derived))
    except BatchError as e:
        # Internal labels are fixed; no paths or parser-supplied error text
        # is ever published. A failed item cannot stop independent pairs.
        reason=str(e)
        allowed={"selected_directory_unavailable","selected_file_limit_or_size","selected_file_unavailable",
                 "item_file_digest_mismatch","item_contract_invalid","item_contract_identity_mismatch",
                 "item_report_invalid","item_report_binding_mismatch","item_receipt_inventory_unverified","item_verdict_mismatch"}
        result["reason"]=reason if reason in allowed else "item_gate_unavailable"
    except (SelectionError,IntegrationError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,OSError):
        result["reason"]="item_gate_unavailable"
    result["elapsed_us"]=_elapsed(start)
    return result

def inspect_batch(source,expected_manifest_sha256,*,alias_key=None):
    """Evaluate each bounded exact declared item, no writes or old receipts."""
    if not _sha(expected_manifest_sha256):_fail("invalid_batch_manifest_sha256")
    if alias_key is None:alias_key=secrets.token_bytes(32)
    if type(alias_key) is not bytes or not 32<=len(alias_key)<=64:_fail("invalid_batch_alias_key")
    start=_now();rootfd=_open_directory(source)
    try:
        raw=_read_at(rootfd,"batch.json",MAX_MANIFEST_BYTES)
        if file_digest(raw)!=expected_manifest_sha256:_fail("batch_manifest_digest_mismatch")
        m,declared_bytes=_parse_manifest(raw)
        rows=[_item(rootfd,row,i,alias_key,expected_manifest_sha256) for i,row in enumerate(m["items"],1)]
    finally:os.close(rootfd)
    if len({r["item_alias"] for r in rows})!=len(rows):_fail("batch_public_alias_collision")
    totals={k:sum(r["verdict"]==k for r in rows) for k in _STATES}
    return {"schema":REPORT_SCHEMA,"mode":"offline_fixture","version":"0.2","verdict":_agg([r["verdict"] for r in rows]),
            "authorized":False,"certified":False,"engineering_certified":False,"manufacturing_certified":False,
            "source_authenticated":False,"actual_owner_approval":False,
            "item_count":len(rows),"counts":totals,"declared_input_bytes":declared_bytes,
            "verified_input_bytes":sum(r["verified_input_bytes"] for r in rows if r["verified_input_bytes"] is not None),
            "verified_input_items":sum(r["verified_input_bytes"] is not None for r in rows),
            "elapsed_us":_elapsed(start),"timing_scope":"actual_local_selected_batch_diagnostic_before_export",
            "items":rows}

def _fresh_dir(path):
    p=Path(path)
    if p.exists() or p.is_symlink() or not p.parent.is_dir():_fail("output_directory_not_fresh")
    try:p.mkdir()
    except OSError:_fail("output_directory_not_fresh")
    return p

def _write_new(path,data):
    try:
        with path.open("xb") as out:out.write(data)
    except OSError:_fail("output_write_failed")

def export_fixture_batch(output,*,scenario_set="mixed"):
    """Generate only original own benign static box/prism fixture pairs."""
    choices={"mixed":("unchanged","decorative-width-change","scale-1000x","excess-volume","pivot-loss","open-mesh"),
             "all-pass":("unchanged","decorative-width-change"),"fail-only":("unchanged","pivot-loss","scale-1000x")}
    if type(scenario_set) is not str or scenario_set not in choices:_fail("unknown_fixture_batch")
    root=_fresh_dir(output);items=[]
    for i,scenario in enumerate(choices[scenario_set],1):
        c,b,d=fixture_contract(scenario)
        ident="item-"+f"{i:02d}";folder=_fresh_dir(root/ident)
        bundle={"contract":contract_bytes(c),"baseline":b,"candidate":d}
        for side,raw in bundle.items():_write_new(folder/_NAMES[side],raw)
        items.append({"item_id":ident,"label":scenario,"baseline_revision":c["baseline"]["revision_id"],"candidate_revision":c["candidate"]["revision_id"],
                      **{k:{"sha256":file_digest(v),"size_bytes":len(v)} for k,v in bundle.items()}})
    m={"schema":SCHEMA,"mode":"offline_fixture","items":items}
    raw=contract_bytes(m);_parse_manifest(raw);_write_new(root/"batch.json",raw)
    return {"schema":"geometry-gate.fixture-batch-export.v1","mode":"offline_fixture","item_count":len(items),
            "batch_manifest_sha256":file_digest(raw),"batch_manifest_size_bytes":len(raw),"authorized":False}

_CSS=r"""
:root{--ground:#edf0f2;--paper:#fff;--ink:#172630;--muted:#52616e;--line:#d4dce1;--nav:#20343f;--accent:#345b76;--pass:#25604e;--pass-bg:#e7f1ed;--fail:#9a3f3c;--fail-bg:#f7e7e6;--hold:#80511a;--hold-bg:#f7eddb;--mono:ui-monospace,SFMono-Regular,Monaco,Consolas,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--ground);color:var(--ink);font:14px/1.5 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overflow-wrap:anywhere}h1,h2,h3,p{margin:0}a{color:inherit;text-decoration:none}.mast{background:var(--nav);color:#f5f8fa;padding:15px max(22px,calc((100vw - 1190px)/2));display:flex;justify-content:space-between;align-items:center;gap:16px}.brand{font-size:16px;font-weight:760;letter-spacing:-.03em}.brand span{display:block;font-size:11px;color:#c7d5dc;font-weight:520;letter-spacing:.075em}.nav{display:flex;gap:6px;flex-wrap:wrap}.nav a{display:flex;align-items:center;min-height:44px;min-width:44px;padding:8px 11px;border:1px solid #4d6573;border-radius:5px;font-size:12px}.nav a:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}.nav a:focus-visible{outline-color:#c6e8ff}main{max-width:1230px;margin:auto;padding:30px 22px 60px}.hero{display:grid;grid-template-columns:1.5fr 1fr;gap:24px;align-items:end;margin-bottom:20px}.kicker{font:650 11px/1.35 var(--mono);letter-spacing:.04em;text-transform:uppercase;color:var(--accent);margin-bottom:8px}h1{font-size:clamp(32px,5vw,52px);line-height:1.06;letter-spacing:-.05em}.hero p{color:var(--muted);max-width:65ch;margin-top:10px;font-size:15px}.verdict{padding:16px 19px;border:1px solid var(--line);border-left:5px solid;min-width:0;background:var(--paper);border-radius:4px}.verdict strong{display:block;font-size:36px;line-height:1;font-weight:800;letter-spacing:-.06em;margin:8px 0}.verdict p{font-size:12px;line-height:1.4;margin:0}.pass{color:var(--pass);background:var(--pass-bg)}.fail{color:var(--fail);background:var(--fail-bg)}.hold{color:var(--hold);background:var(--hold-bg)}.counts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:14px 0 28px}.stat{border:1px solid var(--line);background:var(--paper);border-radius:6px;padding:12px;min-width:0}.stat b{display:block;font-size:22px;line-height:1.12;font-variant-numeric:tabular-nums;margin-top:6px}.stat span{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;font-weight:600}.stat small{font-size:11px;color:var(--muted);display:block;margin-top:6px}.note{border:1px solid #cfb88c;background:#fbf4e5;padding:12px 15px;border-radius:6px;font-size:13px;color:#554123;margin-bottom:22px}.note strong{display:block;color:var(--hold);margin-bottom:3px}section{margin-bottom:27px;scroll-margin-top:12px}h2{font-size:24px;line-height:1.15;letter-spacing:-.03em;margin-bottom:6px}.section-note{color:var(--muted);font-size:13px;margin-bottom:12px}.items{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.item{border:1px solid var(--line);background:var(--paper);border-radius:7px;min-width:0;overflow:hidden}.item-head{padding:14px 16px;display:flex;align-items:flex-start;justify-content:space-between;gap:10px;flex-wrap:wrap;border-bottom:1px solid var(--line)}.item h3{font-size:17px;line-height:1.25}.alias{font:11px/1.35 var(--mono);color:var(--muted);margin-top:4px}.badge{font:700 11px/1.4 var(--mono);padding:4px 8px;border:1px solid currentColor;border-radius:4px;white-space:normal}.item-body{padding:13px 16px}.metricrow{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin:5px 0 13px}.cell{background:#f3f6f8;border:1px solid #dbe2e7;border-radius:4px;padding:7px;min-width:0}.cell small{display:block;font-size:10px;color:var(--muted);font-weight:650;text-transform:uppercase}.cell b{font:600 12px/1.42 var(--mono);display:block;margin-top:5px;overflow-wrap:anywhere}.field-label{font-size:12px;font-weight:700;color:var(--muted)}.row{display:flex;justify-content:space-between;align-items:center;gap:8px;border-top:1px solid var(--line);padding:9px 0;font-size:12px;color:var(--muted);flex-wrap:wrap}.row b{color:var(--ink);font-weight:700}.unknown{color:var(--muted);background:#eef1f3;border:1px solid var(--line);padding:11px;font-size:12px;margin:6px 0}.item details{border-top:1px solid var(--line);padding:4px 0 8px}.item details summary{min-height:44px;font-size:13px;font-weight:700;display:flex;align-items:center;cursor:pointer;gap:8px;list-style:none}.item details summary:before{content:"+";color:var(--accent);font-size:20px;font-weight:600}.item details[open] summary:before{content:"−"}.topo-row{display:grid;grid-template-columns:minmax(0,1.6fr) repeat(3,minmax(0,.7fr));gap:4px;border-bottom:1px solid #e2e6ea;padding:6px 2px;font-size:11px}.topo-row span:not(:first-child){font-family:var(--mono);text-align:right;overflow-wrap:anywhere}.reason{border-bottom:1px solid var(--line);padding:9px 0;font-size:12px;color:var(--muted)}.reason strong{color:var(--ink);font-weight:690;display:block}.reason .badge{display:inline-block;margin:5px 4px 4px 0}.foot{border-top:1px solid var(--line);padding-top:14px;font-size:12px;color:var(--muted)}
@media(max-width:850px){.hero{grid-template-columns:1fr}.items{grid-template-columns:1fr}.counts{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:460px){.mast{padding:11px 12px;align-items:flex-start;flex-direction:column;gap:9px}.nav{width:100%}.nav a{padding:7px 10px}.hero{gap:13px}main{padding:18px 10px 33px}.item-head,.item-body{padding:12px}.metricrow{gap:4px}.cell{padding:6px}.cell b{font-size:11px}.stat{padding:10px}.stat b{font-size:19px}.topo-row{font-size:10px}.verdict strong{font-size:30px}}
"""
_REASON={"independently_recomputed_fixture_gate":"Current fixture checks independently recomputed.",
         "selected_directory_unavailable":"Selected item directory unavailable or linked.",
         "selected_file_limit_or_size":"Selected item file size or regular-file limit failed.",
         "selected_file_unavailable":"Exact selected file unavailable.",
         "item_file_digest_mismatch":"Selected file digest mismatch.",
         "item_contract_invalid":"Selected contract invalid.",
         "item_contract_identity_mismatch":"Contract revision or selected byte identity did not match.",
         "item_report_invalid":"Independent report unavailable.",
         "item_report_binding_mismatch":"Returned report identity did not match the fresh selected pair.",
         "item_receipt_inventory_unverified":"Fresh fixture receipt inventory unavailable.",
         "item_verdict_mismatch":"Independent verdict inconsistency.",
         "item_gate_unavailable":"Independent evaluation unavailable."}

def _fmt(v,*,signed=False):
    if v is None:return "Unknown"
    if type(v) is list:return " × ".join(_fmt(x,signed=signed) for x in v)
    if type(v) is int or (type(v) is float and v.is_integer()):text=str(int(v))
    else:text=repr(v)
    return ("+" if signed and v>0 else "")+text

def _badge(state):
    if state not in _STATES:_fail("invalid_batch_render_state")
    return '<span class="badge '+state.lower()+'">'+html.escape(state)+"</span>"

def _metric(label,a,b,d,unit):
    return '<div class="field-label">'+html.escape(label)+' · '+unit+'</div><div class="metricrow">'+''.join(
        '<div class="cell"><small>'+caption+'</small><b>'+html.escape(_fmt(value,signed=caption=="Delta"))+"</b></div>"
        for caption,value in (("Baseline",a),("Candidate",b),("Delta",d)))+"</div>"

def _render_batch(report):
    if (report.get("schema")!=REPORT_SCHEMA or report.get("verdict") not in _STATES or any(report.get(k) is not False for k in
        ("authorized","certified","engineering_certified","manufacturing_certified","source_authenticated","actual_owner_approval"))):
        _fail("invalid_batch_render_report")
    cards=[]
    for row in report["items"]:
        measure=row["measurements"];checks=row["check_counts"];r=row["receipts"]
        label=_LABELS[row["declared_label"]]
        body='<p class="section-note">'+html.escape(_REASON[row["reason"]])+"</p>"
        if measure is None:
            body+='<div class="unknown">No verified geometry measurements. This item is held; other selected pairs continue.</div>'
        else:
            a,b,d=(measure[k] for k in ("baseline","candidate","delta"))
            body+=_metric("Dimensions",a["dimensions_m"],b["dimensions_m"],d["dimensions_m"],"m")
            body+=_metric("Signed-derived eligible volume",a["volume_m3"],b["volume_m3"],d["volume_m3"],"m³")
            body+='<div class="row"><b>Protected pivot / origin</b>'+_badge(row["pivot_status"])+"</div>"
            top=[]
            for k in _TOPO:
                top.append('<div class="topo-row"><span>'+html.escape(k.replace("_"," "))+"</span>"+''.join(
                    '<span>'+html.escape(_fmt(side["topology"].get(k) if side["topology"] is not None else None,signed=signed))+"</span>"
                    for side,signed in ((a,False),(b,False),(d,True)))+"</div>")
            body+='<details><summary>Topology change</summary><div class="topo-row"><span>Counter</span><span>Old</span><span>New</span><span>Δ</span></div>'+''.join(top)+"</details>"
            body+='<div class="row"><b>Checks</b><span>'+str(checks["PASS"])+" pass · "+str(checks["FAIL"])+" fail · "+str(checks["HOLD"])+" hold</span></div>"
            body+='<div class="row"><b>Fresh fixture receipts</b><span>'+str(r["verified"])+"/"+str(r["required"])+"</span></div>"
            reasons=[]
            for reason in row["failed_or_held_checks"]:
                reasons.append('<div class="reason"><strong>'+html.escape(reason["rule_label"])+'</strong>'+_badge(reason["status"])+' '+html.escape(reason["reason_label"])+
                               ('<div class="alias">'+html.escape(reason["node_alias"])+'</div>' if reason["node_alias"] else '')+'</div>')
            body+='<details'+(' open' if reasons else '')+'><summary>Failed or held checks ('+str(len(reasons))+')</summary>'+(''.join(reasons) if reasons else '<p class="section-note">No known failing or held fixture checks.</p>')+'</details>'
        body+='<div class="row"><b>Verified selected input</b><span>'+html.escape(_fmt(row["verified_input_bytes"]))+' / '+str(row["declared_input_bytes"])+' B</span></div>'
        body+='<div class="row"><b>Measured local item time</b><span>'+str(row["elapsed_us"])+' µs</span></div>'
        cards.append('<article class="item"><header class="item-head"><div><h3>'+str(row["ordinal"])+'. '+html.escape(label)+'</h3><div class="alias">'+html.escape(row["item_alias"])+' · declared label</div></div>'+_badge(row["verdict"])+'</header><div class="item-body">'+body+"</div></article>")
    states=report["counts"]
    summary=[("Pass",states["PASS"],"Exact selected fixture checks"),("Fail",states["FAIL"],"Measured contract violations"),
             ("Hold",states["HOLD"],"Insufficient / unsupported"),("Elapsed",str(report["elapsed_us"])+" µs","Actual local diagnostic before export")]
    stats=''.join('<div class="stat"><span>'+k+'</span><b>'+str(v)+'</b><small>'+description+'</small></div>' for k,v,description in summary)
    verdict=report["verdict"];pills="All items independently evaluated. HOLD dominates any unknown; known failures remain visible."
    return ("""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Geometry Acceptance Contract · Batch</title><style>"""+_CSS+"""</style></head><body>
<header class="mast"><div class="brand">GEOMETRY ACCEPTANCE CONTRACT<span>Batch review · v0.2 offline fixture</span></div><nav class="nav" aria-label="Report sections"><a href="#items">Items</a><a href="#scope">Scope & timing</a></nav></header><main>
<div class="hero"><div><div class="kicker">Selected revisions / independent evidence</div><h1>One batch. Separate decisions.</h1><p>Compare each exact selected static decorative GLB pair. Every item is re-parsed, re-measured and independently checked against its own contract. Never reuse an old receipt.</p></div><div class="verdict """+verdict.lower()+""""><span>Overall fixture verdict</span><strong>"""+verdict+"""</strong><p>"""+pills+"""</p></div></div><div class="counts">"""+stats+"""</div>
<div class="note"><strong>Not engineering certification</strong>Only exact selected benign static indexed triangle specimens. No manufacturing certification, solid union, hidden-surface repair, real owner approval or automatic promotion.</div>
<section id="items"><div class="kicker">Independent item inventory</div><h2>Dimensions, volume and protected changes</h2><p class="section-note">"""+str(report["item_count"])+""" items · """+str(report["verified_input_bytes"])+""" of """+str(report["declared_input_bytes"])+""" declared input bytes verified. Declared labels are descriptions, not proof. Unknown values remain Unknown.</p><div class="items">"""+''.join(cards)+"""</div></section>
<section id="scope"><div class="kicker">Benchmark scope</div><h2>Measured locally, exact selected inputs.</h2><p class="section-note">Elapsed microseconds report actual local selection, reading, re-parse, measurement and fresh synthetic evidence evaluation before export. They do not describe CAD throughput, cloud speed, real-world geometry integrity or a performance guarantee.</p><div class="note"><strong>No transfer, repair or authority.</strong>Static read-only diagnostic. Unsupported or malformed geometry stays HOLD; exact item identities are checked, old reports and receipts are not inputs.</div></section><footer class="foot">Geometry Acceptance Contract v0.2 · offline synthetic fixture preview · no engineering, manufacturing or authorization claim.</footer></main></body></html>""").encode("utf-8")

def _export_report(report,output):
    raw=(json.dumps(report,indent=2,sort_keys=True,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
    data={"batch-report.json":raw,"batch-preview.html":_render_batch(report)}
    manifest={"schema":"geometry-gate.batch-report-export.v1","mode":"offline_fixture","verdict":report["verdict"],"files":{
        k:{"sha256":file_digest(v),"size_bytes":len(v)} for k,v in data.items()}}
    root=_fresh_dir(output)
    for name,b in data.items():_write_new(root/name,b)
    _write_new(root/"report-manifest.json",_json(manifest))
    return manifest

def verify_batch(source,expected_manifest_sha256,output,*,alias_key=None):
    # Source stays read-only, including descendants. No manifest path may
    # determine output location or cause overwrite.
    source_path=Path(source);out=Path(output)
    if out.exists() or out.is_symlink() or not out.parent.is_dir():_fail("output_directory_not_fresh")
    try:
        if out.resolve().is_relative_to(source_path.resolve(strict=True)):_fail("output_inside_selected_source")
    except OSError:_fail("selected_directory_unavailable")
    report=inspect_batch(source,expected_manifest_sha256,alias_key=alias_key)
    return _export_report(report,output)

def demo(output,*,scenario_set="mixed"):
    root=_fresh_dir(output)
    declaration=export_fixture_batch(root/"selected",scenario_set=scenario_set)
    return verify_batch(root/"selected",declaration["batch_manifest_sha256"],root/"report")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest="op",required=True)
    for name in ("fixture","demo"):
        x=subs.add_parser(name);x.add_argument("--scenario-set",choices=("mixed","all-pass","fail-only"),default="mixed");x.add_argument("--output",required=True)
    x=subs.add_parser("inspect");x.add_argument("--source",required=True);x.add_argument("--batch-sha256",required=True);x.add_argument("--output",required=True)
    a=p.parse_args(argv)
    try:
        if a.op=="fixture":result=export_fixture_batch(a.output,scenario_set=a.scenario_set)
        elif a.op=="demo":result=demo(a.output,scenario_set=a.scenario_set)
        else:result=verify_batch(a.source,a.batch_sha256,a.output)
    except BatchError as e:
        print(json.dumps({"schema":"geometry-gate.batch-selection-hold.v1","mode":"offline_fixture","verdict":"HOLD",
                          "authorized":False,"certified":False,"reason":str(e)},sort_keys=True));return 2
    except (ValueError,TypeError,OSError,AttributeError,KeyError,OverflowError,RecursionError):
        print(json.dumps({"schema":"geometry-gate.batch-selection-hold.v1","mode":"offline_fixture","verdict":"HOLD",
                          "authorized":False,"certified":False,"reason":"batch_evaluation_unavailable"},sort_keys=True));return 2
    print(json.dumps(result,sort_keys=True,indent=2));return 0
if __name__=="__main__":raise SystemExit(main())
