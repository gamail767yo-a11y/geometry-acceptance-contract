"""Actual independently authored parser+metrics + original decorative fixtures.

Fixture authors do not supply verdicts. Explicit analytic dimensional/volume
expectations are distinct from the computed triangle evidence.
"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import struct
import unittest
from unittest.mock import patch

try:
    from geometry_gate.fixtures import fixture_pair,expected_fixture_intent,SCENARIOS,own_glb,_glb,WORLD_ORIGIN
    from geometry_gate.glb import parse_glb
    from geometry_gate.metrics import measure
    AVAILABLE=True
except ImportError:
    AVAILABLE=False

from geometry_gate.policy import evaluate_contract,public_report,mesh_fingerprint,contract_fingerprint,ContractError

KEY=b"k"*32
BR="baseline-fixture"
CR="candidate-fixture"


def contract(name,b,c,*,allow_mesh=False):
    e=expected_fixture_intent(name)
    def side(data,rev,dims,vol):
        return {"revision_id":rev,"sha256":sha256(data).hexdigest(),
                "dimension_bounds_m":[[x,x] for x in dims],"volume_bounds_m3":[vol,vol]}
    changes=[]
    if allow_mesh:
        bp,cp=parse_glb(b),parse_glb(c)
        changes=[{"node_index":1,"baseline_mesh_sha256":mesh_fingerprint(bp.instances[0]),
                  "candidate_mesh_sha256":mesh_fingerprint(cp.instances[0])}]
    return {"schema":"geometry-gate.contract.v1","units":"metres",
            "baseline":side(b,BR,e["baseline_dimensions_m"],e["baseline_volume_m3"]),
            "candidate":side(c,CR,e["candidate_dimensions_m"],e["candidate_volume_m3"]),
            "tolerance":{"length_m":1e-9,"matrix_abs":1e-9,"volume_m3":1e-9},
            "protected_nodes":[0,1],"allowed_mesh_changes":changes}


@unittest.skipUnless(AVAILABLE,"requires frozen parser, metrics and benign fixture modules")
class ActualPolicyTests(unittest.TestCase):
    def check(self,name,*,allow_mesh=False):
        b,c=fixture_pair(name);d=contract(name,b,c,allow_mesh=allow_mesh)
        return d,b,c,evaluate_contract(d,b,c,baseline_revision=BR,candidate_revision=CR)

    def run_policy(self,d,b,c,br=BR,cr=CR):
        return evaluate_contract(d,b,c,baseline_revision=br,candidate_revision=cr)

    @staticmethod
    def row(r,rule,node=None):
        return next(q for q in r["checks"] if q["rule_id"]==rule and q["node_index"]==node)

    def test_unchanged_static_box_pass_analytic_dimensions_and_volume(self):
        d,b,c,r=self.check("unchanged")
        self.assertEqual(r["verdict"],"PASS")
        self.assertEqual(r["contract_sha256"],contract_fingerprint(d))
        for side in ("baseline","candidate"):
            self.assertEqual(r[side]["dimensions_m"],[.25,.5,.75])
            self.assertAlmostEqual(r[side]["volume_m3"],.09375)
            self.assertEqual(r[side]["topology"]["boundary_edges"],0)
            self.assertEqual(r[side]["topology"]["triangle_count"],12)
            self.assertEqual(r[side]["scene_index"],0)
        self.assertEqual(len(r["checks"]),24)
        self.assertEqual(len({(q["rule_id"],q["node_index"]) for q in r["checks"]}),len(r["checks"]))
        for k in ("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified"):
            self.assertIs(r[k],False)

    def test_explicit_exact_mesh_change_can_pass_but_unlisted_change_fails(self):
        d,b,c,r=self.check("decorative-width-change",allow_mesh=True)
        self.assertEqual(r["verdict"],"PASS")
        self.assertEqual(r["candidate"]["dimensions_m"],[.5,.5,.75])
        self.assertEqual(r["candidate"]["volume_m3"],.1875)
        self.assertEqual(r["tolerance"],d["tolerance"])
        self.assertEqual(self.row(r,"mesh_identity",1)["reason"],"declared_mesh_change_matched")
        self.assertEqual(self.row(r,"pivot_origin",1)["status"],"PASS")
        self.assertEqual(self.row(r,"world_bounds",1)["reason"],"world_bounds_edit_scoped")
        no=deepcopy(d);no["allowed_mesh_changes"]=[]
        bad=self.run_policy(no,b,c)
        self.assertEqual(bad["verdict"],"FAIL")
        self.assertEqual(self.row(bad,"mesh_identity",1)["reason"],"mesh_identity_changed")

    def test_allowance_wrong_digest_nonmesh_or_wrong_node_cannot_pass(self):
        d,b,c,_=self.check("decorative-width-change",allow_mesh=True)
        for mutation in ({"candidate_mesh_sha256":"f"*64},{"baseline_mesh_sha256":"f"*64},{"node_index":0},{"node_index":99}):
            bad=deepcopy(d);bad["allowed_mesh_changes"][0].update(mutation)
            r=self.run_policy(bad,b,c)
            self.assertEqual(r["verdict"],"FAIL")

    def test_scale_1000x_world_extents_and_volume_fail(self):
        _,_,_,r=self.check("scale-1000x")
        self.assertEqual(r["verdict"],"FAIL")
        self.assertEqual(r["candidate"]["dimensions_m"],[250,500,750])
        self.assertEqual(r["candidate"]["volume_m3"],93_750_000)
        self.assertEqual(self.row(r,"candidate_dimensions")["status"],"FAIL")
        self.assertEqual(self.row(r,"candidate_volume")["status"],"FAIL")
        self.assertEqual(self.row(r,"local_transform",1)["status"],"FAIL")

    def test_closed_excess_volume_fails_even_when_dimensions_match_and_mesh_change_allowed(self):
        _,_,_,r=self.check("excess-volume",allow_mesh=True)
        self.assertEqual(r["verdict"],"FAIL")
        self.assertEqual(r["baseline"]["dimensions_m"],r["candidate"]["dimensions_m"])
        self.assertEqual(r["baseline"]["volume_m3"],.046875)
        self.assertEqual(r["candidate"]["volume_m3"],.09375)
        self.assertEqual(self.row(r,"candidate_topology")["status"],"PASS")
        self.assertEqual(self.row(r,"mesh_identity",1)["status"],"PASS")
        self.assertEqual(self.row(r,"candidate_volume")["status"],"FAIL")

    def test_equal_world_mesh_geometry_but_parent_pivot_loss_fails(self):
        _,b,c,r=self.check("pivot-loss")
        bp,cp=parse_glb(b),parse_glb(c)
        self.assertEqual(bp.instances[0].world_matrix,cp.instances[0].world_matrix)
        self.assertEqual(mesh_fingerprint(bp.instances[0]),mesh_fingerprint(cp.instances[0]))
        self.assertEqual(r["baseline"]["dimensions_m"],r["candidate"]["dimensions_m"])
        self.assertEqual(r["baseline"]["volume_m3"],r["candidate"]["volume_m3"])
        self.assertEqual(r["verdict"],"FAIL")
        self.assertEqual(self.row(r,"pivot_origin",0)["status"],"FAIL")
        self.assertEqual(self.row(r,"local_transform",1)["status"],"FAIL")
        self.assertEqual(self.row(r,"world_bounds",1)["status"],"PASS")

    def test_open_duplicate_degenerate_are_hold_no_fake_zero_volume(self):
        for name,counter in (("open-mesh","boundary_edges"),("duplicate-face","duplicate_faces"),("degenerate-face","degenerate_faces")):
            with self.subTest(name=name):
                _,_,_,r=self.check(name,allow_mesh=True)
                self.assertEqual(r["verdict"],"HOLD")
                self.assertGreater(r["candidate"]["topology"][counter],0)
                self.assertIsNone(r["candidate"]["volume_m3"])
                self.assertEqual(self.row(r,"candidate_volume")["status"],"HOLD")
                self.assertEqual(self.row(r,"candidate_topology")["status"],"HOLD")

    def test_unsupported_invalid_fixtures_hold_with_no_invented_metrics(self):
        for name in ("nan-position","index-out-of-range","unsupported-extension","animation","skin","sparse","external-uri"):
            with self.subTest(name=name):
                _,_,_,r=self.check(name)
                self.assertEqual(r["verdict"],"HOLD")
                self.assertIsNone(r["candidate"]["dimensions_m"])
                self.assertIsNone(r["candidate"]["volume_m3"])
                self.assertIsNone(r["candidate"]["topology"])
                self.assertIsNone(r["candidate"]["scene_index"])
                self.assertIsNotNone(r["candidate"]["sha256"])   # selected bytes did match
                self.assertEqual(self.row(r,"candidate_geometry")["status"],"HOLD")

    def test_missing_protected_node_wrong_revision_sha_and_bytes_never_pass(self):
        d,b,c,_=self.check("unchanged")
        d["protected_nodes"].append(99)
        r=self.run_policy(d,b,c)
        self.assertEqual(r["verdict"],"HOLD")
        self.assertEqual(self.row(r,"node_inventory")["reason"],"protected_node_missing")
        d["protected_nodes"].pop()
        for wrong_b,wrong_c,br,cr in ((b,c,"old-revision",CR),(b,c,BR,"old-revision"),(b,c+b"x",BR,CR),
                                     (bytearray(b),c,BR,CR),(b,None,BR,CR),(b,own_glb(dims=(.5,.5,.75)),BR,CR)):
            with self.subTest():
                self.assertEqual(self.run_policy(d,wrong_b,wrong_c,br,cr)["verdict"],"HOLD")

    def test_baseline_expectations_are_checked_not_reference_as_truth(self):
        d,b,c,_=self.check("unchanged")
        d["baseline"]["volume_bounds_m3"]=[.01,.01]
        r=self.run_policy(d,b,c)
        self.assertEqual(r["verdict"],"FAIL")
        self.assertEqual(self.row(r,"baseline_volume")["status"],"FAIL")
        self.assertEqual(self.row(r,"candidate_volume")["status"],"PASS")

    def test_actual_public_aliases_and_no_private_metadata(self):
        d,b,c,_=self.check("decorative-width-change",allow_mesh=True)
        d["baseline"]["revision_id"]="123456:secretTokenFixture"
        d["candidate"]["revision_id"]="private-revision-secret"
        def pub(key):
            return public_report(d,b,c,baseline_revision=d["baseline"]["revision_id"],
                                 candidate_revision=d["candidate"]["revision_id"],alias_key=key)
        r=pub(KEY);self.assertEqual(r["verdict"],"PASS")
        self.assertEqual(r["tolerance"],d["tolerance"])
        text=json.dumps(r)
        for private in ("123456:secretTokenFixture","private-revision-secret",d["baseline"]["sha256"],
                        d["candidate"]["sha256"],d["allowed_mesh_changes"][0]["candidate_mesh_sha256"],contract_fingerprint(d),
                        "world_matrix","node_index","mesh_index","revision_id"):
            self.assertNotIn(private,text)
        self.assertEqual(r,pub(KEY))
        self.assertNotEqual(r["contract_alias"],pub(b"x"*32)["contract_alias"])
        self.assertNotEqual(r["baseline"]["artifact_alias"],r["candidate"]["artifact_alias"])
        with patch("geometry_gate.policy.hmac.new") as mock_hmac:
            mock_hmac.return_value.hexdigest.return_value="f"*64
            # Alias collisions across multiple checks must fail. Binding
            # compare_digest is independent of this patched alias primitive.
            with self.assertRaisesRegex(ContractError,"opaque_alias_collision"):pub(KEY)

    def test_missing_parser_nodes_or_forged_metric_sha_holds(self):
        d,b,c,_=self.check("unchanged")
        real=parse_glb(b)
        with patch("geometry_gate.glb.parse_glb",return_value=replace(real,nodes=())):
            r=self.run_policy(d,b,c)
        self.assertEqual(r["verdict"],"HOLD")
        self.assertIsNone(r["candidate"]["dimensions_m"])
        measured=measure(real)
        with patch("geometry_gate.metrics.measure",return_value=replace(measured,asset_sha256="f"*64)):
            r=self.run_policy(d,b,c)
        self.assertEqual(r["verdict"],"HOLD")
        self.assertIsNone(r["candidate"]["volume_m3"])


    def test_extra_transform_only_node_and_reparented_mesh_fail_actual_static_scope(self):
        d,b,c,_=self.check("unchanged")
        json_size=struct.unpack_from("<I",c,12)[0]
        original=json.loads(c[20:20+json_size])
        bin_off=20+json_size
        bin_size=struct.unpack_from("<I",c,bin_off)[0]
        blob=c[bin_off+8:bin_off+8+bin_size]
        added=deepcopy(original)
        added["nodes"][0]["children"].append(2)
        added["nodes"].append({"translation":[0,0,0]})
        reparented=deepcopy(original)
        reparented["nodes"][0].pop("children")
        reparented["nodes"][1]["translation"]=list(WORLD_ORIGIN)
        reparented["scenes"][0]["nodes"]=[0,1]
        for doc in (added,reparented):
            new=_glb(doc,blob)
            self.assertEqual(parse_glb(new).status,"valid")
            changed=deepcopy(d);changed["candidate"]["sha256"]=sha256(new).hexdigest()
            r=self.run_policy(changed,b,new)
            self.assertEqual(r["verdict"],"FAIL")
            self.assertEqual(self.row(r,"node_inventory")["status"],"FAIL")
            self.assertEqual(r["candidate"]["dimensions_m"],r["baseline"]["dimensions_m"])

    def test_wrong_parser_or_metrics_profile_holds_without_status_fallback(self):
        d,b,c,_=self.check("unchanged")
        for name in ("geometry_gate.glb.PARSER_PROFILE","geometry_gate.metrics.METRICS_PROFILE"):
            with patch(name,"untrusted-profile"):
                r=self.run_policy(d,b,c)
                self.assertEqual(r["verdict"],"HOLD")
                self.assertIsNone(r["candidate"]["dimensions_m"])
                self.assertIsNone(r["candidate"]["volume_m3"])


    def test_runtime_measurement_failure_has_no_raw_text_or_pass(self):
        d,b,c,_=self.check("unchanged")
        with patch("geometry_gate.metrics.measure",side_effect=RuntimeError("private path or token")):
            r=public_report(d,b,c,baseline_revision=BR,candidate_revision=CR,alias_key=KEY)
        self.assertEqual(r["verdict"],"HOLD")
        self.assertIsNone(r["candidate"]["dimensions_m"])
        self.assertNotIn("private path or token",json.dumps(r))

if __name__=="__main__":unittest.main()
