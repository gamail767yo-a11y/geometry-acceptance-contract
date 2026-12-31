import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from geometry_gate import evidence,glb,metrics,policy
from geometry_gate.coordinator import demo,run_gate,IntegrationError
from geometry_gate.fixtures import SCENARIOS
from geometry_gate.selection import fixture_contract,SelectionError,contract_bytes,digest

KEY=b"test-only-fixed-alias-key".ljust(32,b"!")
ROOT=Path(__file__).resolve().parents[1]

def cli(*args):
    p=subprocess.run([sys.executable,"-m","geometry_gate",*args],cwd=ROOT,capture_output=True,text=True,timeout=15)
    return p.returncode,json.loads(p.stdout)

class CoordinatorTest(unittest.TestCase):
    def check_no_authority(self,r):
        self.assertFalse(r["authorized"]);self.assertFalse(r["certified"])
        for field in ("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified"):
            self.assertIs(r["policy"][field],False)
        for field in ("source_authenticated","owner_authenticated","action_authorized","live_ready","engineering_certified","manufacturing_certified"):
            self.assertIs(r["evidence"][field],False)
        self.assertIs(r["evidence"]["simulated"],True)

    def test_all_actual_fixtures(self):
        outcomes=["PASS","PASS","FAIL","FAIL","FAIL"]+["HOLD"]*10
        for scenario,expected in zip(SCENARIOS,outcomes):
            with self.subTest(scenario=scenario):
                r=demo(scenario,alias_key=KEY);self.check_no_authority(r)
                self.assertEqual(r["verdict"],expected)
                self.assertEqual(r["policy"]["verdict"],expected)
                e=r["evidence"]
                self.assertEqual(e["verdict"],expected)
                self.assertEqual(e["recorded_checks"],e["required_checks"])
                self.assertEqual(e["verified_checks"],e["required_checks"])
                self.assertEqual(sum(e[x] for x in ("pass_checks","fail_checks","hold_checks")),e["required_checks"])
                self.assertTrue(e["receipt_inventory_alias"])

    def test_analytical_closed_box_and_approved_width(self):
        for scenario,dims,volume in (("unchanged",[.25,.5,.75],.09375),("decorative-width-change",[.5,.5,.75],.1875)):
            r=demo(scenario,alias_key=KEY)
            self.assertEqual(r["policy"]["candidate"]["dimensions_m"],dims)
            self.assertEqual(r["policy"]["candidate"]["volume_m3"],volume)
            self.assertEqual(r["evidence"]["candidate"]["dimensions_m"],dims)
            self.assertEqual(r["evidence"]["candidate"]["volume_m3"],volume)
            self.assertEqual(r["policy"]["candidate"]["topology"]["triangle_count"],12)
            self.assertEqual(r["policy"]["candidate"]["topology"]["boundary_edges"],0)
            self.assertEqual(r["verdict"],"PASS")
            self.assertEqual(r["policy"]["baseline"]["volume_m3"],.09375)
            self.assertEqual(r["evidence"]["verified_checks"],24)

    def test_actual_scale_and_intended_mesh_not_volume_override(self):
        r=demo("scale-1000x",alias_key=KEY)
        self.assertEqual(r["policy"]["candidate"]["dimensions_m"],[250.,500.,750.])
        self.assertEqual(r["policy"]["candidate"]["volume_m3"],93750000.)
        self.assertEqual(r["verdict"],"FAIL")
        contract,b,c=fixture_contract("excess-volume")
        self.assertEqual(len(contract["allowed_mesh_changes"]),1)
        r=run_gate(contract,b,c,alias_key=KEY)
        self.assertEqual(r["policy"]["baseline"]["dimensions_m"],r["policy"]["candidate"]["dimensions_m"])
        self.assertEqual(r["policy"]["baseline"]["volume_m3"],.046875)
        self.assertEqual(r["policy"]["candidate"]["volume_m3"],.09375)
        failed=[row["rule_id"] for row in r["policy"]["checks"] if row["status"]=="FAIL"]
        self.assertEqual(failed,["candidate_volume"])
        self.assertEqual(r["verdict"],"FAIL")

    def test_pivot_world_geometry_identical_but_protected_origin_lost(self):
        contract,b,c=fixture_contract("pivot-loss")
        a,z=glb.parse_glb(b),glb.parse_glb(c)
        self.assertEqual(a.instances[0].world_matrix,z.instances[0].world_matrix)
        self.assertNotEqual(a.nodes[0].local_matrix,z.nodes[0].local_matrix)
        self.assertEqual(metrics.measure(a).summary.extents,metrics.measure(z).summary.extents)
        r=run_gate(contract,b,c,alias_key=KEY)
        self.assertEqual(r["policy"]["candidate"]["volume_m3"],r["policy"]["baseline"]["volume_m3"])
        failures=[row for row in r["policy"]["checks"] if row["status"]=="FAIL"]
        self.assertTrue(any(row["rule_id"]=="pivot_origin" for row in failures))
        self.assertEqual(r["verdict"],"FAIL")

    def test_topology_errors_observed_not_solid_volume(self):
        for scenario,key,value in (("open-mesh","boundary_edges",4),("duplicate-face","duplicate_faces",1),("degenerate-face","degenerate_faces",1)):
            r=demo(scenario,alias_key=KEY)
            p=r["policy"]["candidate"]
            self.assertEqual(p["topology"][key],value)
            self.assertIsNone(p["volume_m3"]);self.assertEqual(r["verdict"],"HOLD")
            self.assertIsNone(r["evidence"]["candidate"]["volume_m3"])
        for scenario in SCENARIOS[8:]:
            r=demo(scenario,alias_key=KEY)
            self.assertEqual(r["verdict"],"HOLD")
            for k in ("volume_m3","dimensions_m","topology"):
                self.assertIsNone(r["policy"]["candidate"][k])
                self.assertIsNone(r["evidence"]["candidate"][k])

    def test_missing_and_stale_receipts_never_promote(self):
        missing=demo("unchanged",alias_key=KEY,receipt_mode="missing_receipt")
        stale=demo("unchanged",alias_key=KEY,receipt_mode="stale")
        for r in (missing,stale):
            self.check_no_authority(r);self.assertEqual(r["policy"]["verdict"],"PASS")
            self.assertEqual(r["verdict"],"HOLD");self.assertIsNone(r["evidence"]["receipt_inventory_alias"])
        self.assertEqual(missing["evidence"]["recorded_checks"],23)
        self.assertEqual(missing["evidence"]["verified_checks"],23)
        self.assertEqual(missing["evidence"]["hold_checks"],1)
        self.assertEqual(stale["evidence"]["recorded_checks"],24)
        self.assertEqual(stale["evidence"]["verified_checks"],0)
        self.assertEqual(stale["evidence"]["hold_checks"],24)
        self.assertEqual(stale["evidence"]["candidate"],dict(dimensions_m=None,volume_m3=None,topology=None))

    def test_receipt_identity_not_caller_status(self):
        original=evidence.EvidenceLedger.expected_receipts
        for field,value in (("baseline_metrics_sha256","0"*64),("status","FAIL"),("receipt_sha256","1"*64),("sequence",True)):
            def mutate(ledger):
                rows=original(ledger)
                return (replace(rows[0],**{field:value}),*rows[1:])
            with self.subTest(field=field):
                with patch.object(evidence.EvidenceLedger,"expected_receipts",mutate):
                    with self.assertRaises(IntegrationError):demo("unchanged",alias_key=KEY)

    def test_current_evidence_identity_not_only_top_level(self):
        original=evidence.EvidenceLedger.inspect
        for field,value in (("receipt_sha256","0"*64),("attempt_id","attempt-other"),("receipt_verified",False)):
            def mutate(ledger,**kw):
                r=original(ledger,**kw)
                return replace(r,checks=(replace(r.checks[0],**{field:value}),*r.checks[1:]))
            with self.subTest(field=field),patch.object(evidence.EvidenceLedger,"inspect",mutate):
                with self.assertRaises(IntegrationError):demo("unchanged",alias_key=KEY)
        def bad_record(ledger,receipt,**kw):return evidence.RecordResult(True,"receipt_recorded",0)
        with patch.object(evidence.EvidenceLedger,"record",bad_record):
            with self.assertRaisesRegex(IntegrationError,"geometry_receipt_record_mismatch"):demo("unchanged",alias_key=KEY)

    def test_projection_matches_private_and_public_aliases_only(self):
        contract,b,c=fixture_contract("unchanged")
        contract=copy.deepcopy(contract)
        contract["baseline"]["revision_id"]="opaque-userlike-ref-should-not-leak0"
        contract["candidate"]["revision_id"]="opaque-userlike-ref-should-not-leak1"
        r=run_gate(contract,b,c,alias_key=KEY)
        t=json.dumps(r)
        for forbidden in (contract["baseline"]["revision_id"],contract["candidate"]["revision_id"],
                          digest(b),digest(c),policy.contract_fingerprint(contract),'"node_index"', '"scope_id"','"receipt_sha256"'):
            self.assertNotIn(forbidden,t)
        self.assertEqual(r["verdict"],"PASS")
        same=run_gate(contract,b,c,alias_key=b"x"*32)
        self.assertNotEqual(r["policy"]["contract_alias"],same["policy"]["contract_alias"])
        original=policy.public_report
        def fake(*args,**kw):
            p=original(*args,**kw);p["candidate"]["volume_m3"]=999.;return p
        with patch.object(policy,"public_report",fake):
            with self.assertRaisesRegex(IntegrationError,"geometry_public_artifact_mismatch"):
                run_gate(contract,b,c,alias_key=KEY)

    def test_exact_current_counters_timestamps_and_public_metric_types(self):
        original=evidence.EvidenceLedger.inspect
        for mode,field,value in (("current","fail_checks",False),("stale","verified_checks",False),
                                  ("missing_receipt","hold_checks",True),("current","evaluated_at_ms",True)):
            def mutate(ledger,**kw):return replace(original(ledger,**kw),**{field:value})
            with self.subTest(mode=mode,field=field),patch.object(evidence.EvidenceLedger,"inspect",mutate):
                with self.assertRaisesRegex(IntegrationError,"geometry_evidence_result_identity"):
                    demo("unchanged",alias_key=KEY,receipt_mode=mode)
        def mutate(ledger,**kw):
            r=original(ledger,**kw)
            return replace(r,checks=(replace(r.checks[0],observed_at_ms=True),*r.checks[1:]))
        with patch.object(evidence.EvidenceLedger,"inspect",mutate):
            with self.assertRaisesRegex(IntegrationError,"geometry_evidence_row_identity"):
                demo("unchanged",alias_key=KEY)
        project=policy.public_report
        def fake(*args,**kw):
            r=project(*args,**kw);r["candidate"]["topology"]["duplicate_faces"]=False;return r
        with patch.object(policy,"public_report",fake):
            with self.assertRaisesRegex(IntegrationError,"geometry_public_artifact_mismatch"):
                demo("unchanged",alias_key=KEY)

    def test_sha_pinned_manual_actual_cli(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"original-benign-fixtures"
            rc,m=cli("fixture","--scenario","decorative-width-change","--output",str(folder))
            self.assertEqual(rc,0)
            args=("verify","--contract",str(folder/"contract.json"),"--contract-sha256",m["files"]["contract.json"]["sha256"],
                  "--baseline",str(folder/"baseline.glb"),"--candidate",str(folder/"candidate.glb"))
            rc,r=cli(*args);self.assertEqual(rc,0);self.assertEqual(r["verdict"],"PASS")
            self.assertEqual(r["policy"]["candidate"]["volume_m3"],.1875)
            for name in ("baseline.glb","candidate.glb","contract.json"):
                f=folder/name;old=f.read_bytes();f.write_bytes(old+b" ")
                rc,bad=cli(*args);self.assertEqual(rc,2);self.assertEqual(bad["verdict"],"HOLD")
                self.assertNotIn(d,json.dumps(bad));f.write_bytes(old)
            rc,held=cli("demo","--scenario","unchanged","--receipt-mode","stale")
            self.assertEqual(rc,0);self.assertEqual(held["verdict"],"HOLD")
            rc,held=cli("demo","--scenario","pivot-loss")
            self.assertEqual(rc,0);self.assertEqual(held["verdict"],"FAIL")
            # A result is the verdict, not the process exit code. rc2 means
            # invalid selection/failed integration, not an observed FAIL.
            rc,held=cli("fixture","--scenario","unchanged","--output",str(folder))
            self.assertEqual(rc,2);self.assertEqual(held["verdict"],"HOLD")

if __name__=="__main__":unittest.main()
