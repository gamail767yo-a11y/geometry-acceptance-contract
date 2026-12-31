import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from geometry_gate.dashboard import (normalize_public_report,render_contract_report,ReportError,STATIC,STATES,GLOBAL_RULES,NODE_RULES)

KEY=b"G"*32
def palias(d,n):return d+":"+("%032x"%n)
def ealias(d,n):return "gg-"+d+"-"+("%064x"%n)
TOPO={"vertex_count":8,"triangle_count":12,"boundary_edges":0,"non_manifold_edges":0,
      "non_manifold_vertices":0,"duplicate_faces":0,"degenerate_faces":0,"inconsistent_orientation_edges":0,"components":1}
PASS_REASONS={"contract":"contract_valid","node_inventory":"static_node_inventory_preserved",
 "allowance_inventory":"declared_mesh_scope_valid","node_hierarchy":"hierarchy_preserved",
 "local_transform":"transform_preserved","world_transform":"transform_preserved","pivot_origin":"transform_preserved",
 "mesh_identity":"mesh_identity_preserved","world_bounds":"world_bounds_preserved"}
for side in ("baseline","candidate"):
 for kind,reason in (("binding","artifact_binding_matched"),("geometry","static_geometry_measured"),
 ("topology","indexed_closed_component_observed"),("dimensions","dimension_bounds_match"),("volume","volume_bounds_match")):
  PASS_REASONS[side+"_"+kind]=reason

def fixture(kind="pass"):
    def side(n):
     return {"artifact_alias":palias("artifact",n),"dimensions_m":[0.12,0.08,0.05],
             "volume_m3":0.00048,"dimension_bounds_m":[[0.119,0.121],[0.079,0.081],[0.049,0.051]],
             "volume_bounds_m3":[0.00047,0.00049],"topology":dict(TOPO)}
    p={"schema":"geometry-gate.public-report.v1","mode":"offline_fixture","live_ready":False,"authorized":False,
       "source_authenticated":False,"engineering_certified":False,"manufacturing_certified":False,"verdict":"PASS",
       "contract_alias":palias("contract",1),"baseline":side(2),"candidate":side(3),
       "tolerance":{"length_m":0.0001,"matrix_abs":1e-7,"volume_m3":1e-8},"checks":[]}
    for n,rule in enumerate(sorted(GLOBAL_RULES)+sorted(NODE_RULES),1):
     p["checks"].append({"check_alias":palias("check",n),"rule_id":rule,"node_alias":palias("node",1) if rule in NODE_RULES else None,
                         "status":"PASS","reason":PASS_REASONS[rule]})
    def change(rule,status,reason):
     row=next(x for x in p["checks"] if x["rule_id"]==rule);row.update(status=status,reason=reason)
    if kind in ("fail","mixed"):
     p["candidate"]["dimension_bounds_m"][0]=[0.10,0.11]
     change("candidate_dimensions","FAIL","dimension_bounds_exceeded");p["verdict"]="FAIL"
    if kind in ("hold","mixed"):
     p["candidate"]["topology"]["boundary_edges"]=4;p["candidate"]["volume_m3"]=None
     change("candidate_topology","HOLD","topology_defect_or_unknown")
     change("candidate_volume","HOLD","volume_unknown");p["verdict"]="HOLD"
    if kind=="invalid":
     for k in ("baseline","candidate"):p[k]={x:None for x in p[k]}
     p.update(verdict="HOLD",contract_alias=None,tolerance=None,
      checks=[{"check_alias":palias("check",1),"rule_id":"contract","node_alias":None,"status":"HOLD","reason":"invalid_contract"}])
    # Evidence uses independently scoped aliases, never a join on rule/node identities.
    status=p["verdict"];rows=[];required=len(p["checks"])
    reason={"PASS":"all_checks_bound","FAIL":"policy_failure","HOLD":"policy_hold"}[status]
    recorded=verified=required;inventory=ealias("receipts",7)
    if kind=="missing":
     status="HOLD";reason="missing_receipts";recorded=verified=required-1;inventory=None
    if kind=="stale":
     status="HOLD";reason="evidence_stale";verified=0;inventory=None
    for i,c in enumerate(p["checks"]):
     val=c["status"] if i<verified else "HOLD"
     row_reason={"PASS":"policy_check_bound","FAIL":"policy_check_failed","HOLD":"policy_check_held"}[val] if i<verified else reason
     rows.append({"check_alias":ealias("check",i+1),"rule_alias":ealias("rule",i+1),
                  "node_alias":ealias("node",1) if c["node_alias"] is not None else None,"status":val,"reason":row_reason})
    e={"schema":"geometry-gate.evidence-public.v1","mode":"offline_fixture","simulated":True,"source_authenticated":False,
       "owner_authenticated":False,"action_authorized":False,"live_ready":False,"engineering_certified":False,
       "manufacturing_certified":False,"verdict":status,"policy_verdict":p["verdict"],"reason":reason,
       "scope_alias":ealias("scope",1),"baseline_revision_alias":ealias("baseline",2),"candidate_revision_alias":ealias("candidate",3),
       "attempt_alias":ealias("attempt",4),"contract_alias":ealias("contract",5),"receipt_inventory_alias":inventory,
       "required_checks":required,"recorded_checks":recorded,"verified_checks":verified,
       "pass_checks":sum(x["status"]=="PASS" for x in rows),"fail_checks":sum(x["status"]=="FAIL" for x in rows),
       "hold_checks":sum(x["status"]=="HOLD" for x in rows),"checks":rows}
    for k in ("baseline","candidate"):
     e[k]={x:None if kind=="stale" else copy.deepcopy(p[k][x]) for x in ("dimensions_m","volume_m3","topology")}
    return {"schema":"geometry-gate.composed-public.v1","mode":"offline_fixture","verdict":status,
            "authorized":False,"certified":False,"policy":p,"evidence":e}

def embedded(html):
 return json.loads(re.search(r'<script id="geometry-model" type="application/json">(.*?)</script>',html,re.S)[1])

class DashboardTests(unittest.TestCase):
 def invalid(self,r):
  with self.assertRaises(ReportError):normalize_public_report(r,alias_key=KEY)
 def test_composed_pass_fail_hold_and_invalid(self):
  for name in ("pass","fail","hold","mixed","missing","stale","invalid"):
   with self.subTest(name=name):
    r=fixture(name);m=normalize_public_report(r,alias_key=KEY)
    self.assertEqual(m["verdict"],r["verdict"])
    self.assertEqual(m["policy_verdict"],r["policy"]["verdict"])
    self.assertEqual(m["receipt"]["verified_checks"],r["evidence"]["verified_checks"])
    self.assertFalse(m["authorized"]);self.assertFalse(m["certified"])
    h=render_contract_report(r,alias_key=KEY);self.assertIn("not certification",h)
  m=normalize_public_report(fixture("hold"),alias_key=KEY)
  self.assertIsNone(m["candidate"]["volume_m3"]);self.assertEqual(m["candidate"]["topology"]["boundary_edges"],4)
  self.assertIsNone(normalize_public_report(fixture("invalid"),alias_key=KEY)["contract_alias"])
 def test_missing_stale_no_false_composite_pass(self):
  for name in ("missing","stale"):
   r=fixture(name);bad=copy.deepcopy(r);bad["verdict"]="PASS";self.invalid(bad)
   m=normalize_public_report(r,alias_key=KEY);self.assertEqual(m["policy_verdict"],"PASS")
   self.assertFalse(m["receipt"]["metrics_current"]);self.assertEqual(m["verdict"],"HOLD")
  r=fixture("mixed");r["policy"]["verdict"]="FAIL";self.invalid(r)
 def test_metric_consistency_and_tolerance(self):
  r=fixture();r["policy"]["candidate"]["dimensions_m"][0]=0.12105;r["evidence"]["candidate"]["dimensions_m"][0]=0.12105
  m=normalize_public_report(r,alias_key=KEY)
  self.assertEqual(m["candidate"]["dimensions_m"][0],"0.12105")
  self.assertEqual(m["tolerance"]["length_m"],"0.0001")
  bad=copy.deepcopy(r);bad["policy"]["candidate"]["dimensions_m"][0]=0.123;bad["evidence"]["candidate"]["dimensions_m"][0]=0.123;self.invalid(bad)
  for field,badval in [("dimensions_m",[0,True,0]),("volume_m3",float("nan")),("volume_m3",-1),("volume_m3",0),("dimensions_m",[1e10,1,1]),("dimension_bounds_m",[[2,1],[0,1],[0,1]]),("topology",{"vertex_count":8})]:
   b=fixture();b["policy"]["candidate"][field]=badval;self.invalid(b)
  r=fixture();r["policy"]["candidate"]["topology"]["boundary_edges"]=2;self.invalid(r)
  r=fixture();r["policy"]["tolerance"]["length_m"]=0.002;self.invalid(r)
 def test_known_value_cannot_be_simultaneously_unknown(self):
  for rule,reason in [("candidate_dimensions","dimensions_unknown"),("candidate_volume","volume_unknown"),("candidate_topology","topology_defect_or_unknown")]:
   with self.subTest(rule=rule):
    r=fixture("pass");p=r["policy"];e=r["evidence"]
    i=next(i for i,c in enumerate(p["checks"]) if c["rule_id"]==rule)
    p["checks"][i].update(status="HOLD",reason=reason);p["verdict"]="HOLD"
    e["checks"][i].update(status="HOLD",reason="policy_check_held")
    e.update(verdict="HOLD",policy_verdict="HOLD",reason="policy_hold",
             pass_checks=e["pass_checks"]-1,hold_checks=e["hold_checks"]+1)
    r["verdict"]="HOLD";self.invalid(r)
 def test_exact_inventory_rule_and_reason(self):
  for patch in [
   {"rule_id":"token:private"}, {"reason":"<script>"},
   {"status":"FAIL"}, {"node_alias":palias("node",42)}]:
   r=fixture();r["policy"]["checks"][0].update(patch);self.invalid(r)
  r=fixture();r["policy"]["checks"].pop();self.invalid(r)
  r=fixture();r["policy"]["checks"][1]["check_alias"]=r["policy"]["checks"][0]["check_alias"];self.invalid(r)
  r=fixture();r["policy"]["baseline"]["artifact_alias"]=None;self.invalid(r)
  r=fixture();r["policy"]["candidate"]["artifact_alias"]=r["policy"]["baseline"]["artifact_alias"];self.invalid(r)
 def test_receipt_flags_inventory_and_current_metrics(self):
  for key,val in [("authorized",True),("certified",True)]:
   r=fixture();r[key]=val;self.invalid(r)
  for key in ("live_ready","action_authorized","owner_authenticated","engineering_certified","source_authenticated"):
   r=fixture();r["evidence"][key]=True;self.invalid(r)
  for key,val in [("verified_checks",0),("recorded_checks",0),("required_checks",1553),("pass_checks",0),
                  ("receipt_inventory_alias",None),("reason","private raw log")]:
   r=fixture();r["evidence"][key]=val;self.invalid(r)
  r=fixture();r["evidence"]["checks"][0]["status"]="HOLD";self.invalid(r)
  r=fixture();r["evidence"]["candidate"]["dimensions_m"][1]=0.09;self.invalid(r)
  r=fixture("stale");r["evidence"]["candidate"]["dimensions_m"]=[0.12,0.08,0.05];self.invalid(r)
  r=fixture();r["evidence"]["candidate"]["topology"]["boundary_edges"]=False;self.invalid(r)
 def test_privacy_safe_aliases_and_no_raw_payload(self):
  r=fixture();h=render_contract_report(r,alias_key=KEY);m=embedded(h)
  for k in ("contract_alias",):self.assertNotIn(r["policy"][k],h)
  self.assertNotIn(r["policy"]["baseline"]["artifact_alias"],h)
  self.assertNotIn(r["evidence"]["scope_alias"],h)
  self.assertNotIn(r["evidence"]["checks"][0]["rule_alias"],h)
  self.assertNotEqual(m["contract_alias"],embedded(render_contract_report(r,alias_key=b"H"*32))["contract_alias"])
  for k in ("vertices","positions","local_pivot","path","mesh_hash"):
   b=copy.deepcopy(r);b["policy"]["candidate"][k]="PRIVATE_SENTINEL";self.invalid(b)
  b=copy.deepcopy(r);b["policy"]["candidate"]["artifact_alias"]="artifact:1234:secret";self.invalid(b)
  b=copy.deepcopy(r);b["evidence"]["scope_alias"]="gg-scope-<script>";self.invalid(b)
 def test_offline_csp_mobile_and_no_export(self):
  h=render_contract_report(fixture(),alias_key=KEY);script=(STATIC/"contract.js").read_text()
  digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
  self.assertIn("script-src 'sha256-"+digest+"'",h)
  for s in ("connect-src 'none'","img-src 'none'","form-action 'none'","object-src 'none'","frame-src 'none'"):self.assertIn(s,h)
  self.assertIn("disabled>Accept / export unavailable",h)
  self.assertNotRegex(script,r"\b(fetch|WebSocket|XMLHttpRequest|eval)\s*\(|\binnerHTML\b")
  mobile=(STATIC/"contract.css").read_text().split("@media(max-width:640px)",1)[1]
  self.assertRegex(mobile,r"\.filters button\{min-height:44px;min-width:44px;")
  self.assertNotIn("https://",h)
 def test_cli_no_overwrite_and_generic_error(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);src=p/"report.json";dest=p/"report.html";src.write_text(json.dumps(fixture()))
   cmd=[sys.executable,"-m","geometry_gate.dashboard","--report",str(src),"--output",str(dest)]
   self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,0)
   original=dest.read_bytes();self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,2);self.assertEqual(dest.read_bytes(),original)
   for invalid in ('{"schema":"x","schema":"y"}','{"schema":NaN}','{"schema":"PRIVATE_SENTINEL"}'):
    src.write_text(invalid);res=subprocess.run(cmd[:-1]+[str(p/"bad.html")],capture_output=True)
    self.assertEqual(res.returncode,2);self.assertNotIn(b"PRIVATE_SENTINEL",res.stderr)
 def test_production_dom_all_decisions(self):
  if not shutil.which("node"):self.fail("Node required for deterministic DOM testing")
  with tempfile.TemporaryDirectory() as d:
   file=Path(d)/"view.json";harness=Path(__file__).with_name("geometry_dom_harness.js")
   for kind in ("pass","fail","hold","mixed","missing","stale","invalid"):
    m=normalize_public_report(fixture(kind),alias_key=KEY);file.write_text(json.dumps(m))
    res=subprocess.run(["node",str(harness),str(file),str(STATIC/"contract.js")],capture_output=True,text=True)
    self.assertEqual(res.returncode,0,res.stderr);self.assertIn("GEOMETRY_DOM_OK "+m["verdict"],res.stdout)
if __name__=="__main__":unittest.main()
