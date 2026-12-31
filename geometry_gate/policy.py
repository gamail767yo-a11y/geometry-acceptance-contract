"""Fixture-only predeclared geometry acceptance. No source auth or certification.

The trusted application supplies exact selected immutable GLB bytes, distinct
revision IDs, and a complete contract. Re-parse and re-measure; caller labels,
unbound metric dictionaries and raw filenames are never evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import math
import re
import struct

SCHEMA="geometry-gate.contract.v1"
PRIVATE_SCHEMA="geometry-gate.private-report.v1"
PUBLIC_SCHEMA="geometry-gate.public-report.v1"
METRIC_PROFILE="static-glb-2.0-single-component-signed-v1"
PARSER_PROFILE="glb2-static-indexed-v1"
ENGINE_PROFILE="indexed-world-measure-v1"
MAX_BYTES=32*1024*1024
MAX_NODES=256
MAX_PRIMITIVES=128
MAX_POSITIONS=100_000
MAX_INDICES=300_000
MAX_DIMENSION=1e9
MAX_VOLUME=1e27
MAX_COUNTER=(1<<31)-1
MAX_CHECKS=6*MAX_NODES+13
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_SHA=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_TOP={"schema","units","baseline","candidate","tolerance","protected_nodes","allowed_mesh_changes"}
_SIDE={"revision_id","sha256","dimension_bounds_m","volume_bounds_m3"}
_TOL={"length_m","matrix_abs","volume_m3"}
_ALLOW={"node_index","baseline_mesh_sha256","candidate_mesh_sha256"}
_TOPO=("vertex_count","triangle_count","boundary_edges","non_manifold_edges",
       "non_manifold_vertices","duplicate_faces","degenerate_faces",
       "inconsistent_orientation_edges","components")
_DEFECTS=_TOPO[2:-1]
_MATRIX_TRANSLATION=(12,13,14)


class ContractError(ValueError):
    """Closed generic input error; never echo attacker-controlled values."""


def _fail():
    raise ContractError("invalid_contract") from None


def _exact(v,keys):
    return (type(v) is dict and len(v)==len(keys) and
            all(type(k) is str for k in v) and v.keys()==keys)


def _int(v,lo=0,hi=MAX_COUNTER):
    return type(v) is int and lo<=v<=hi


def _num(v,lo=0,hi=MAX_DIMENSION):
    if type(v) not in (int,float):return False
    # Bound before float conversion (arbitrary precision malicious ints).
    return lo<=v<=hi and (type(v) is int or math.isfinite(v))


def _sha(v):
    return type(v) is str and _SHA.fullmatch(v) is not None


def _id(v):
    return type(v) is str and _ID.fullmatch(v) is not None


def _json(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def _bounds(v,hi):
    if type(v) is not list or len(v)!=2 or not all(_num(x,0,hi) for x in v) or v[0]>v[1]:_fail()
    return list(v)


def _side(v):
    if not _exact(v,_SIDE) or not _id(v["revision_id"]) or not _sha(v["sha256"]):_fail()
    dims=v["dimension_bounds_m"]
    if type(dims) is not list or len(dims)!=3:_fail()
    return {"revision_id":v["revision_id"],"sha256":v["sha256"],
            "dimension_bounds_m":[_bounds(x,MAX_DIMENSION) for x in dims],
            "volume_bounds_m3":_bounds(v["volume_bounds_m3"],MAX_VOLUME)}


def _contract(value):
    if not _exact(value,_TOP) or type(value["schema"]) is not str or value["schema"]!=SCHEMA or type(value["units"]) is not str or value["units"]!="metres":_fail()
    b,c=_side(value["baseline"]),_side(value["candidate"])
    if b["revision_id"]==c["revision_id"]:_fail()
    t=value["tolerance"]
    if not _exact(t,_TOL) or not _num(t["length_m"],0,.001) or not _num(t["matrix_abs"],0,1e-6) or not _num(t["volume_m3"],0,1e-6):_fail()
    protected=value["protected_nodes"]
    if type(protected) is not list or not 1<=len(protected)<=MAX_NODES or any(not _int(x) for x in protected) or len(set(protected))!=len(protected):_fail()
    raw=value["allowed_mesh_changes"]
    if type(raw) is not list or len(raw)>MAX_NODES:_fail()
    allowances=[]; seen=set()
    for row in raw:
        if (not _exact(row,_ALLOW) or not _int(row["node_index"]) or row["node_index"] in seen
                or not _sha(row["baseline_mesh_sha256"]) or not _sha(row["candidate_mesh_sha256"])
                or row["baseline_mesh_sha256"]==row["candidate_mesh_sha256"]):_fail()
        seen.add(row["node_index"])
        allowances.append(dict(row))
    if allowances and b["sha256"]==c["sha256"]:_fail()
    return {"schema":SCHEMA,"units":"metres","baseline":b,"candidate":c,
            "tolerance":dict(t),"protected_nodes":list(protected),"allowed_mesh_changes":allowances}


def contract_fingerprint(value):
    """SHA256 of validated exact canonical JSON declaration, not owner signature."""
    return sha256(_json(_contract(value))).hexdigest()


def _deps():
    from .glb import PARSER_PROFILE as parser_profile,ParsedGLB,NodeTransform,MeshInstance,Primitive,parse_glb
    from .metrics import METRICS_PROFILE as engine_profile,GeometryMetrics,Metrics,InstanceMetrics,measure
    if parser_profile!=PARSER_PROFILE or engine_profile!=ENGINE_PROFILE:raise ImportError("unsupported_geometry_profile")
    return ParsedGLB,NodeTransform,MeshInstance,Primitive,parse_glb,GeometryMetrics,Metrics,InstanceMetrics,measure


def _matrix(v):
    return type(v) is tuple and len(v)==16 and all(_num(x,-1e15,1e15) for x in v) and v[3]==v[7]==v[11]==0 and v[15]==1


def _vec(v,lo=-1e15,hi=1e15):
    return type(v) is tuple and len(v)==3 and all(_num(x,lo,hi) for x in v)


def _mesh_digest(instance,instance_type,primitive_type):
    # Exact normalized local indexed mesh stream, no filenames or raw node
    # names. Explicit binary framing preserves order, type and float bits.
    if type(instance) is not instance_type or not _int(instance.mesh_index) or type(instance.primitives) is not tuple or not 1<=len(instance.primitives)<=MAX_PRIMITIVES:raise ContractError("invalid_mesh_evidence")
    digest=sha256(b"geometry-gate.mesh-fingerprint.v1\0")
    u64=struct.Struct(">Q"); coord=struct.Struct(">ddd")
    def n(x):digest.update(u64.pack(x))
    n(instance.mesh_index);n(len(instance.primitives))
    positions=indices=0; seen=set()
    for primitive in instance.primitives:
        if (type(primitive) is not primitive_type or not _int(primitive.primitive_index)
                or primitive.primitive_index in seen or type(primitive.positions) is not tuple
                or type(primitive.indices) is not tuple or not primitive.positions or not primitive.indices
                or len(primitive.indices)%3):raise ContractError("invalid_mesh_evidence")
        seen.add(primitive.primitive_index)
        positions+=len(primitive.positions);indices+=len(primitive.indices)
        if positions>MAX_POSITIONS or indices>MAX_INDICES:raise ContractError("invalid_mesh_evidence")
        n(primitive.primitive_index);n(len(primitive.positions));n(len(primitive.indices))
        for point in primitive.positions:
            if not _vec(point,-1e12,1e12):raise ContractError("invalid_mesh_evidence")
            digest.update(coord.pack(*point))
        for index in primitive.indices:
            if not _int(index,0,len(primitive.positions)-1):raise ContractError("invalid_mesh_evidence")
            n(index)
    return digest.hexdigest()


def mesh_fingerprint(instance):
    """Canonical selected MeshInstance identity for predeclaring exact edits.

    Only trusted parser instances; does not prove that arbitrary hand-created
    dataclass data came from an artifact. Evaluation reparses actual bytes.
    """
    try:
        from .glb import MeshInstance,Primitive
        return _mesh_digest(instance,MeshInstance,Primitive)
    except (ImportError,AttributeError,ValueError,TypeError,OverflowError,struct.error):
        raise ContractError("invalid_mesh_evidence") from None


def _artifact_view(side=None):
    return {"revision_id":None,"sha256":None,"scene_index":None,
            "dimensions_m":None,"volume_m3":None,
            "dimension_bounds_m":None if side is None else side["dimension_bounds_m"],
            "volume_bounds_m3":None if side is None else side["volume_bounds_m3"],
            "topology":None}


def _check(checks,rule,status,reason,node=None):
    checks.append({"rule_id":rule,"node_index":node,"status":status,"reason":reason})


def _within(value,pair,tolerance):
    return pair[0]-tolerance<=value<=pair[1]+tolerance


@dataclass(frozen=True)
class _Scene:
    roots:tuple
    nodes:dict
    meshes:dict
    bounds:dict


def _scene(parsed,metric,deps):
    ParsedGLB,NodeTransform,MeshInstance,Primitive,_,GeometryMetrics,Metrics,InstanceMetrics,_=deps
    if (type(parsed) is not ParsedGLB or parsed.scene_index!=0 or type(parsed.scene_index) is not int
            or type(parsed.nodes) is not tuple or not 1<=len(parsed.nodes)<=MAX_NODES
            or type(parsed.scene_roots) is not tuple or not parsed.scene_roots or len(parsed.scene_roots)>MAX_NODES
            or any(not _int(x) for x in parsed.scene_roots) or len(set(parsed.scene_roots))!=len(parsed.scene_roots)
            or type(parsed.instances) is not tuple or not 1<=len(parsed.instances)<=MAX_NODES
            or type(metric) is not GeometryMetrics or type(metric.instances) is not tuple
            or len(metric.instances)!=len(parsed.instances)):
        raise ContractError("missing_node_evidence")
    nodes={}
    for node in parsed.nodes:
        if (type(node) is not NodeTransform or not _int(node.node_index) or node.node_index in nodes
                or node.parent_index is not None and not _int(node.parent_index)
                or node.mesh_index is not None and not _int(node.mesh_index)
                or type(node.children) is not tuple or len(node.children)>MAX_NODES
                or any(not _int(x) for x in node.children) or len(set(node.children))!=len(node.children)
                or not _matrix(node.local_matrix) or not _matrix(node.world_matrix)):
            raise ContractError("missing_node_evidence")
        nodes[node.node_index]=node
    if set(parsed.scene_roots)!={i for i,n in nodes.items() if n.parent_index is None}:raise ContractError("missing_node_evidence")
    visited=set(); todo=list(parsed.scene_roots)
    while todo:
        idx=todo.pop()
        if idx in visited or idx not in nodes:raise ContractError("missing_node_evidence")
        visited.add(idx); node=nodes[idx]
        for child in node.children:
            if child not in nodes or nodes[child].parent_index!=idx:raise ContractError("missing_node_evidence")
        todo.extend(node.children)
    if visited!=set(nodes):raise ContractError("missing_node_evidence")
    mesh_ids={i for i,n in nodes.items() if n.mesh_index is not None}
    meshes={}; bounds={}
    positions=indices=primitives=0
    for inst in parsed.instances:
        if (type(inst) is not MeshInstance or not _int(inst.node_index) or inst.node_index not in mesh_ids
                or inst.node_index in meshes or type(inst.mesh_index) is not int
                or inst.mesh_index!=nodes[inst.node_index].mesh_index
                or inst.local_matrix!=nodes[inst.node_index].local_matrix
                or inst.world_matrix!=nodes[inst.node_index].world_matrix
                or not _matrix(inst.local_matrix) or not _matrix(inst.world_matrix)
                or type(inst.primitives) is not tuple or not 1<=len(inst.primitives)<=MAX_PRIMITIVES):
            raise ContractError("missing_node_evidence")
        # Check aggregate budget before hashing. Parser already enforces the
        # same bounded actual instance totals; this avoids trusting partial data.
        for prim in inst.primitives:
            if type(prim) is not Primitive or type(prim.positions) is not tuple or type(prim.indices) is not tuple:raise ContractError("missing_node_evidence")
            positions+=len(prim.positions);indices+=len(prim.indices);primitives+=1
            if positions>MAX_POSITIONS or indices>MAX_INDICES or primitives>MAX_PRIMITIVES:raise ContractError("missing_node_evidence")
        meshes[inst.node_index]=_mesh_digest(inst,MeshInstance,Primitive)
    if set(meshes)!=mesh_ids:raise ContractError("missing_node_evidence")
    for im in metric.instances:
        if (type(im) is not InstanceMetrics or not _int(im.node_index) or im.node_index not in meshes
                or im.node_index in bounds or type(im.mesh_index) is not int
                or im.mesh_index!=nodes[im.node_index].mesh_index or type(im.summary) is not Metrics
                or im.local_matrix!=nodes[im.node_index].local_matrix or im.world_matrix!=nodes[im.node_index].world_matrix
                or not _matrix(im.local_matrix) or not _matrix(im.world_matrix)
                or not _vec(im.summary.aabb_min) or not _vec(im.summary.aabb_max)
                or any(x>y for x,y in zip(im.summary.aabb_min,im.summary.aabb_max))):
            raise ContractError("missing_node_evidence")
        bounds[im.node_index]=(im.summary.aabb_min,im.summary.aabb_max)
    if set(bounds)!=meshes.keys():raise ContractError("missing_node_evidence")
    return _Scene(parsed.scene_roots,nodes,meshes,bounds)


def _artifact(label,side,data,revision,tol,checks):
    view=_artifact_view(side)
    prefix=label+"_"
    direct=(type(data) is bytes and 0<len(data)<=MAX_BYTES and _id(revision) and revision==side["revision_id"])
    if not direct or not hmac.compare_digest(sha256(data).hexdigest(),side["sha256"]):
        _check(checks,prefix+"binding","HOLD","artifact_binding_mismatch")
        _check(checks,prefix+"geometry","HOLD","missing_geometry_evidence")
        _check(checks,prefix+"topology","HOLD","topology_defect_or_unknown")
        _check(checks,prefix+"dimensions","HOLD","dimensions_unknown")
        _check(checks,prefix+"volume","HOLD","volume_unknown")
        return view,None
    view["revision_id"]=revision;view["sha256"]=side["sha256"]
    _check(checks,prefix+"binding","PASS","artifact_binding_matched")
    geometry_reason="missing_geometry_evidence"; scene=None
    topo=None; dimensions=None; volume=None
    try:
        deps=_deps()
        ParsedGLB,_,_,_,parse_glb,GeometryMetrics,Metrics,_,measure=deps
        parsed=parse_glb(data)
        if (type(parsed) is ParsedGLB and parsed.sha256==view["sha256"] and type(parsed.status) is str
                and type(parsed.byte_length) is int and parsed.byte_length==len(data)):
            if parsed.status=="invalid":geometry_reason="invalid_geometry"
            elif parsed.status=="unsupported":geometry_reason="unsupported_geometry"
            elif parsed.status=="valid" and type(parsed.scene_index) is int and parsed.scene_index==0:
                view["scene_index"]=0
                metric=measure(parsed)
                if (type(metric) is GeometryMetrics and metric.asset_sha256==view["sha256"]
                        and type(metric.status) is str and metric.status=="measured"
                        and type(metric.summary) is Metrics):
                    m=metric.summary
                    if all(_int(getattr(m,k,None)) for k in _TOPO):
                        topo={k:getattr(m,k) for k in _TOPO}
                    if (_vec(m.extents,0,MAX_DIMENSION) and _vec(m.aabb_min) and _vec(m.aabb_max)
                            and all(x<=y and math.isclose(y-x,d,rel_tol=1e-12,abs_tol=1e-12)
                                    for x,y,d in zip(m.aabb_min,m.aabb_max,m.extents))):
                        dimensions=list(m.extents)
                    # Restrict volume to exactly one measured, nondegenerate
                    # indexed closed oriented component. Neither solid/union
                    # volume nor self-intersection absence is established.
                    if (topo is not None and topo["components"]==1 and topo["triangle_count"]>=4 and topo["vertex_count"]>=4
                            and all(topo[k]==0 for k in _DEFECTS)
                            and type(m.volume_status) is str and m.volume_status=="observed_signed_only"
                            and _num(m.signed_volume,-MAX_VOLUME,MAX_VOLUME)
                            and _num(m.absolute_component_signed_volume_sum,0,MAX_VOLUME)
                            and m.absolute_component_signed_volume_sum>0
                            and math.isclose(abs(m.signed_volume),m.absolute_component_signed_volume_sum,rel_tol=1e-12,abs_tol=0)):
                        volume=m.absolute_component_signed_volume_sum
                    scene=_scene(parsed,metric,deps)
                    if (topo is not None and dimensions is not None
                            and _int(m.instance_count,1,MAX_NODES) and m.instance_count==len(scene.meshes)
                            and all(m.aabb_min[j]==min(v[0][j] for v in scene.bounds.values())
                                    and m.aabb_max[j]==max(v[1][j] for v in scene.bounds.values())
                                    for j in range(3))):
                        geometry_reason="static_geometry_measured"
    except Exception:
        # Trusted dependency failure is missing evidence, not a successful
        # validation. Never echo external exception text in a report.
        scene=None
    if geometry_reason!="static_geometry_measured":
        # No partial measurements on malformed parser/metric identity.
        topo=None; dimensions=None; volume=None; scene=None
    _check(checks,prefix+"geometry","PASS" if scene is not None else "HOLD",geometry_reason)
    view["topology"]=topo;view["dimensions_m"]=dimensions;view["volume_m3"]=volume
    _check(checks,prefix+"topology","PASS" if volume is not None else "HOLD",
           "indexed_closed_component_observed" if volume is not None else "topology_defect_or_unknown")
    if dimensions is None:_check(checks,prefix+"dimensions","HOLD","dimensions_unknown")
    else:
        ok=all(_within(x,interval,tol["length_m"]) for x,interval in zip(dimensions,side["dimension_bounds_m"]))
        _check(checks,prefix+"dimensions","PASS" if ok else "FAIL","dimension_bounds_match" if ok else "dimension_bounds_exceeded")
    if volume is None:_check(checks,prefix+"volume","HOLD","volume_unknown")
    else:
        ok=_within(volume,side["volume_bounds_m3"],tol["volume_m3"])
        _check(checks,prefix+"volume","PASS" if ok else "FAIL","volume_bounds_match" if ok else "volume_bounds_exceeded")
    return view,scene


def _compare(checks,baseline,candidate,contract):
    if baseline is None or candidate is None:
        _check(checks,"node_inventory","HOLD","node_inventory_unknown")
        _check(checks,"allowance_inventory","HOLD","node_inventory_unknown")
        return
    b,c=baseline,candidate
    if b.nodes.keys()!=c.nodes.keys() or b.roots!=c.roots:
        _check(checks,"node_inventory","FAIL","static_node_inventory_changed")
    elif not set(contract["protected_nodes"])<=b.nodes.keys():
        _check(checks,"node_inventory","HOLD","protected_node_missing")
    else:_check(checks,"node_inventory","PASS","static_node_inventory_preserved")
    allowed={row["node_index"]:row for row in contract["allowed_mesh_changes"]}
    exact_allow=all(i in b.meshes and i in c.meshes for i in allowed)
    _check(checks,"allowance_inventory","PASS" if exact_allow else "FAIL",
           "declared_mesh_scope_valid" if exact_allow else "declared_mesh_scope_mismatch")
    tol=contract["tolerance"]
    for i in sorted(b.nodes.keys()&c.nodes.keys()):
        bn,cn=b.nodes[i],c.nodes[i]
        ok=(bn.parent_index,bn.children,bn.mesh_index)==(cn.parent_index,cn.children,cn.mesh_index)
        _check(checks,"node_hierarchy","PASS" if ok else "FAIL","hierarchy_preserved" if ok else "hierarchy_changed",i)
        for rule,bm,cm in (("local_transform",bn.local_matrix,cn.local_matrix),("world_transform",bn.world_matrix,cn.world_matrix)):
            ok=all(abs(x-y)<= (tol["length_m"] if j in _MATRIX_TRANSLATION else tol["matrix_abs"])
                   for j,(x,y) in enumerate(zip(bm,cm)))
            _check(checks,rule,"PASS" if ok else "FAIL","transform_preserved" if ok else "transform_changed",i)
        ok=all(abs(bm[j]-cm[j])<=tol["length_m"] for bm,cm in
               ((bn.local_matrix,cn.local_matrix),(bn.world_matrix,cn.world_matrix)) for j in _MATRIX_TRANSLATION)
        _check(checks,"pivot_origin","PASS" if ok else "FAIL","transform_preserved" if ok else "transform_changed",i)
        bh,ch=b.meshes.get(i),c.meshes.get(i)
        rule=allowed.get(i)
        if rule is None:
            ok=bh==ch; reason="mesh_identity_preserved" if ok else "mesh_identity_changed"
        else:
            ok=(bh==rule["baseline_mesh_sha256"] and ch==rule["candidate_mesh_sha256"] and bh!=ch)
            reason="declared_mesh_change_matched" if ok else "declared_mesh_change_mismatch"
        _check(checks,"mesh_identity","PASS" if ok else "FAIL",reason,i)
        if bh is not None and ch is not None:
            if rule is not None and ok:
                _check(checks,"world_bounds","PASS","world_bounds_edit_scoped",i)
            else:
                same=all(abs(x-y)<=tol["length_m"] for bv,cv in zip(b.bounds[i],c.bounds[i])
                         for x,y in zip(bv,cv))
                _check(checks,"world_bounds","PASS" if same else "FAIL","world_bounds_preserved" if same else "world_bounds_changed",i)


def _flags():
    return {"mode":"offline_fixture","live_ready":False,"authorized":False,
            "source_authenticated":False,"engineering_certified":False,"manufacturing_certified":False}


def evaluate_contract(contract,baseline_bytes,candidate_bytes,*,baseline_revision,candidate_revision):
    """Private decision from exact selected bytes and predeclared contract.

    No caller-supplied metrics, verdict, scope callback or mutable file path.
    FAIL = measured constraint mismatch. HOLD = invalid/unsupported/missing
    or unreliable evidence. HOLD dominates until evidence is reliable, but
    explicit known FAIL rows remain visible. Neither can become PASS.
    """
    checks=[]
    try:c=_contract(contract)
    except (ContractError,KeyError,TypeError,ValueError,OverflowError,RecursionError):
        _check(checks,"contract","HOLD","invalid_contract")
        return {"schema":PRIVATE_SCHEMA,**_flags(),"verdict":"HOLD","contract_sha256":None,
                "metric_profile":METRIC_PROFILE,"tolerance":None,"baseline":_artifact_view(),"candidate":_artifact_view(),"checks":checks}
    digest=sha256(_json(c)).hexdigest()
    _check(checks,"contract","PASS","contract_valid")
    b,bs=_artifact("baseline",c["baseline"],baseline_bytes,baseline_revision,c["tolerance"],checks)
    d,ds=_artifact("candidate",c["candidate"],candidate_bytes,candidate_revision,c["tolerance"],checks)
    _compare(checks,bs,ds,c)
    statuses={x["status"] for x in checks}
    verdict="HOLD" if "HOLD" in statuses else "FAIL" if "FAIL" in statuses else "PASS"
    return {"schema":PRIVATE_SCHEMA,**_flags(),"verdict":verdict,"contract_sha256":digest,
            "metric_profile":METRIC_PROFILE,"tolerance":c["tolerance"],"baseline":b,"candidate":d,"checks":checks}


def public_report(contract,baseline_bytes,candidate_bytes,*,baseline_revision,candidate_revision,alias_key):
    """Fresh independent evaluation, HMAC aliases only; never accepts forged decision."""
    if type(alias_key) is not bytes or not 32<=len(alias_key)<=64:raise ContractError("trusted_alias_key_required")
    r=evaluate_contract(contract,baseline_bytes,candidate_bytes,baseline_revision=baseline_revision,candidate_revision=candidate_revision)
    def alias(domain,value):
        return domain+":"+hmac.new(alias_key,_json(("geometry-gate-public-v1",domain,value)),sha256).hexdigest()[:32]
    digest=r["contract_sha256"]
    artifact=[]
    for side in ("baseline","candidate"):
        raw=r[side]
        opaque=None if raw["sha256"] is None else alias("artifact",(digest,side,raw["revision_id"],raw["sha256"]))
        artifact.append({"artifact_alias":opaque,"dimensions_m":raw["dimensions_m"],"volume_m3":raw["volume_m3"],
                         "dimension_bounds_m":raw["dimension_bounds_m"],"volume_bounds_m3":raw["volume_bounds_m3"],
                         "topology":raw["topology"]})
    rows=[]
    node_aliases={}
    for row in r["checks"]:
        i=row["node_index"]
        if i is not None and i not in node_aliases:node_aliases[i]=alias("node",(digest,i))
        rows.append({"check_alias":alias("check",(digest,row["rule_id"],i)),
                     "rule_id":row["rule_id"],"node_alias":None if i is None else node_aliases[i],
                     "status":row["status"],"reason":row["reason"]})
    if (len(rows)>MAX_CHECKS or len({x["check_alias"] for x in rows})!=len(rows)
            or len(set(node_aliases.values()))!=len(node_aliases)
            or artifact[0]["artifact_alias"] is not None and artifact[0]["artifact_alias"]==artifact[1]["artifact_alias"]):
        raise ContractError("opaque_alias_collision")
    return {"schema":PUBLIC_SCHEMA,**_flags(),"verdict":r["verdict"],
            "contract_alias":None if digest is None else alias("contract",digest),
            "tolerance":r["tolerance"],"baseline":artifact[0],"candidate":artifact[1],"checks":rows}
