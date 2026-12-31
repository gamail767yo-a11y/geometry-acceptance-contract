"""Local user workflow on separately generated benign tetrahedron assets.

These are not old package fixtures, nor a downloaded model. Analytic intent
is known independently: axis-aligned 1m x 2m x 3m tetrahedron volume 1m³.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from geometry_gate import user_pair


def tetra(*, scale=1, shift=0, compensate=False, open_mesh=False, unsupported=False, label="private-node-name"):
    # Winding chosen outward. Compensation can preserve world-space positions
    # while changing the authored group/part origin, a key regression case.
    coords = [(0.,0.,0.), (1.,0.,0.), (0.,2.,0.), (0.,0.,3.)]
    verts = [(x*scale-shift if compensate else x*scale, y*scale, z*scale) for x,y,z in coords]
    faces = [0,2,1, 0,1,3, 0,3,2, 1,2,3]
    if open_mesh: faces = faces[:-3]
    packed_verts = b"".join(struct.pack("<fff", *v) for v in verts)
    binary = packed_verts + struct.pack("<" + "H"*len(faces), *faces)
    doc = {"asset": {"version":"2.0", "generator":"private-generator-name"},
           "scene":0,"scenes":[{"nodes":[0]}],
           "nodes":[{"translation":[shift,0,0],"children":[1]}, {"name":label,"mesh":0}],
           "meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1,"mode":4}]}],
           "buffers":[{"byteLength":len(binary)}],
           "bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":len(packed_verts),"target":34962},
                          {"buffer":0,"byteOffset":len(packed_verts),"byteLength":2*len(faces),"target":34963}],
           "accessors":[{"bufferView":0,"componentType":5126,"count":4,"type":"VEC3",
                         "min":[min(p[j] for p in verts) for j in range(3)],
                         "max":[max(p[j] for p in verts) for j in range(3)]},
                        {"bufferView":1,"componentType":5123,"count":len(faces),"type":"SCALAR"}]}
    if unsupported:doc["buffers"][0]["uri"]="private-no-access.bin"
    j = json.dumps(doc, separators=(",", ":")).encode("ascii")
    j += b" " * ((-len(j)) % 4)
    binary += b"\x00" * ((-len(binary)) % 4)
    return (struct.pack("<4sII", b"glTF", 2, 28+len(j)+len(binary)) +
            struct.pack("<I4s",len(j),b"JSON") + j +
            struct.pack("<I4s",len(binary),b"BIN\x00") + binary)


class UserPairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.old = self.root/"private-baseline.glb"
        self.new = self.root/"private-candidate.glb"
        self.contract = self.root/"private-contract.json"
        self.old.write_bytes(tetra())
        self.new.write_bytes(tetra(label="other-private-label"))

    def cli(self, *args):
        return subprocess.run([sys.executable,"-m","geometry_gate.user_pair",*map(str,args)],
                              capture_output=True,text=True,timeout=20,check=False)

    def plan(self, *extra):
        r=self.cli("plan-preservation","--baseline",self.old,"--candidate",self.new,*extra)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.contract.write_text(r.stdout)
        return json.loads(r.stdout)

    def compare(self, *, expected=None, output_format="json"):
        return self.cli("compare","--baseline",self.old,"--candidate",self.new,
                        "--contract",self.contract,"--contract-sha256",expected or sha256(self.contract.read_bytes()).hexdigest(),
                        "--format",output_format)

    def test_inspect_actual_user_selected_tetra(self):
        run=self.cli("inspect","--glb",self.old)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
        report=json.loads(run.stdout)
        self.assertEqual(report["source_sha256"],sha256(self.old.read_bytes()).hexdigest())
        self.assertEqual(report["outcome"],"OBSERVED")
        self.assertFalse(report["acceptance_evaluated"])
        self.assertEqual(report["dimensions_m"],[1.,2.,3.])
        self.assertAlmostEqual(report["signed_derived_volume_m3"],1.)
        self.assertEqual(report["topology"]["triangle_count"],4)
        self.assertEqual(len(report["nodes"]),2)
        self.assertIsNotNone(report["nodes"][1]["mesh_sha256"])
        self.assertNotIn("private",run.stdout)
        self.assertNotIn("verdict",report)

    def test_preserve_exact_geometry_with_different_metadata(self):
        old_before,new_before=self.old.read_bytes(),self.new.read_bytes()
        self.assertNotEqual(old_before,new_before)
        contract=self.plan()
        self.assertEqual(contract["protected_nodes"],[0,1])
        self.assertEqual(contract["baseline"]["dimension_bounds_m"],[[1.,1.],[2.,2.],[3.,3.]])
        self.assertEqual(contract["candidate"]["dimension_bounds_m"],contract["baseline"]["dimension_bounds_m"])
        self.assertEqual(contract["allowed_mesh_changes"],[])
        self.assertNotIn("verdict",contract)
        r=self.compare()
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        report=json.loads(r.stdout)
        self.assertEqual(report["verdict"],"PASS")
        self.assertEqual(report["mode"],"local_user_selected")
        self.assertFalse(report["independent_witness"])
        self.assertFalse(report["authorized"])
        self.assertNotIn("receipt", r.stdout)
        self.assertNotIn("private",r.stdout)
        self.assertEqual(self.old.read_bytes(),old_before)
        self.assertEqual(self.new.read_bytes(),new_before)

    def test_plan_never_uses_candidate_geometry_to_set_targets(self):
        original=user_pair.glb.parse_glb
        old,new=tetra(),tetra(scale=1000)
        with patch.object(user_pair.glb,"parse_glb",wraps=original) as spy:
            contract=user_pair.plan_preservation(old,new)
        self.assertEqual(spy.call_count,1)
        self.assertEqual(spy.call_args.args[0],old)
        self.assertEqual(contract["candidate"]["sha256"],sha256(new).hexdigest())
        self.assertEqual(contract["candidate"]["dimension_bounds_m"],[[1.,1.],[2.,2.],[3.,3.]])
        self.assertEqual(contract["candidate"]["volume_bounds_m3"],[1.,1.])

    def test_scale_regression_fails_with_ci_exit(self):
        self.new.write_bytes(tetra(scale=1000))
        self.plan()
        r=self.compare()
        self.assertEqual(r.returncode,1,r.stdout+r.stderr)
        report=json.loads(r.stdout)
        self.assertEqual(report["verdict"],"FAIL")
        self.assertEqual(report["candidate"]["dimensions_m"],[1000.,2000.,3000.])
        self.assertAlmostEqual(report["candidate"]["signed_derived_volume_m3"],1e9)
        failed={c["rule_id"] for c in report["checks"] if c["status"]=="FAIL"}
        self.assertTrue({"candidate_dimensions","candidate_volume","mesh_identity"}<=failed)
        text=self.compare(output_format="text")
        self.assertEqual(text.returncode,1)
        self.assertIn("candidate_dimensions",text.stdout)
        self.assertNotIn("private",text.stdout)

    def test_compensated_origin_regression_detected(self):
        self.new.write_bytes(tetra(shift=0.25,compensate=True))
        self.plan()
        r=self.compare()
        self.assertEqual(r.returncode,1,r.stdout+r.stderr)
        report=json.loads(r.stdout)
        self.assertEqual(report["candidate"]["dimensions_m"],report["baseline"]["dimensions_m"])
        self.assertAlmostEqual(report["candidate"]["signed_derived_volume_m3"],1.)
        self.assertTrue(any(c["rule_id"]=="pivot_origin" and c["status"]=="FAIL" for c in report["checks"]))

    def test_allowed_edit_uses_exact_user_declared_candidate_mesh(self):
        self.new.write_bytes(tetra(scale=2))
        contract=self.plan()
        contract["candidate"]["dimension_bounds_m"]=[[2.,2.],[4.,4.],[6.,6.]]
        contract["candidate"]["volume_bounds_m3"]=[8.,8.]
        old=user_pair.inspect_file(str(self.old))["nodes"][1]["mesh_sha256"]
        new=user_pair.inspect_file(str(self.new))["nodes"][1]["mesh_sha256"]
        contract["allowed_mesh_changes"]=[{"node_index":1,"baseline_mesh_sha256":old,"candidate_mesh_sha256":new}]
        self.contract.write_text(json.dumps(contract))
        r=self.compare()
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertEqual(json.loads(r.stdout)["verdict"],"PASS")
        contract["allowed_mesh_changes"][0]["candidate_mesh_sha256"]="f"*64
        self.contract.write_text(json.dumps(contract))
        r=self.compare()
        self.assertEqual(r.returncode,1,r.stdout+r.stderr)
        self.assertIn("declared_mesh_change_mismatch",r.stdout)

    def test_unsupported_candidate_is_hold_not_green(self):
        self.new.write_bytes(tetra(unsupported=True))
        self.plan()
        r=self.compare()
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        report=json.loads(r.stdout)
        self.assertEqual(report["verdict"],"HOLD")
        self.assertIsNone(report["candidate"]["dimensions_m"])
        self.assertNotIn("private-no-access",r.stdout)
        self.assertIn("unsupported_geometry",r.stdout)
        inspected=self.cli("inspect","--glb",self.new)
        self.assertEqual(inspected.returncode,2)
        self.assertEqual(json.loads(inspected.stdout)["parser_status"],"unsupported")

    def test_open_mesh_not_eligible_for_volume(self):
        self.new.write_bytes(tetra(open_mesh=True))
        report=user_pair.inspect_file(str(self.new))
        self.assertEqual(report["outcome"],"OBSERVED")
        self.assertIsNone(report["signed_derived_volume_m3"])
        self.plan()
        r=self.compare()
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        self.assertIn("volume_unknown",r.stdout)
        self.old.write_bytes(tetra(open_mesh=True))
        plan=self.cli("plan-preservation","--baseline",self.old,"--candidate",self.new)
        self.assertEqual(plan.returncode,2)
        self.assertEqual(json.loads(plan.stdout)["reason"],"baseline_volume_ineligible")

    def test_candidate_changed_after_pin_holds(self):
        self.plan()
        self.new.write_bytes(tetra(scale=3))
        r=self.compare()
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        self.assertEqual(json.loads(r.stdout)["reason"],"selected_glb_digest_mismatch")

    def test_contract_changed_after_pin_holds(self):
        self.plan()
        old=sha256(self.contract.read_bytes()).hexdigest()
        self.contract.write_text(self.contract.read_text()+"\n")
        r=self.compare(expected=old)
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        self.assertEqual(json.loads(r.stdout)["reason"],"selected_contract_file_digest_mismatch")

    def test_invalid_contract_duplicate_keys_holds(self):
        self.contract.write_text('{"schema":"a","schema":"b"}')
        r=self.compare()
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        self.assertEqual(json.loads(r.stdout)["verdict"],"HOLD")

    def test_full_scope_limit_errors_and_symlinks(self):
        too_big=self.root/"too-big.glb"
        with too_big.open("wb") as f:f.truncate(32*1024*1024+1)
        r=self.cli("inspect","--glb",too_big)
        self.assertEqual(r.returncode,2)
        self.assertEqual(json.loads(r.stdout)["reason"],"selected_file_size_limit")
        link=self.root/"linked.glb";link.symlink_to(self.old)
        r=self.cli("inspect","--glb",link)
        self.assertEqual(r.returncode,2)
        self.assertEqual(json.loads(r.stdout)["reason"],"linked_selected_file")
        plan=self.cli("plan-preservation","--baseline",self.old,"--candidate",self.new,"--length-tolerance-m","0.1")
        self.assertEqual(plan.returncode,2)
        self.assertEqual(json.loads(plan.stdout)["reason"],"invalid_contract")

    def test_html_report_contains_actual_failure_and_no_paths(self):
        self.new.write_bytes(tetra(scale=1000))
        self.plan()
        report=self.compare(output_format="html")
        self.assertEqual(report.returncode,1,report.stdout+report.stderr)
        self.assertIn("<!doctype html>",report.stdout)
        self.assertIn("candidate_dimensions",report.stdout)
        self.assertIn("1000 × 2000 × 3000 m",report.stdout)
        self.assertNotIn("<script",report.stdout)
        self.assertNotIn("https://",report.stdout)
        self.assertNotIn("private",report.stdout)
        bad=self.compare(expected="a"*64,output_format="html")
        self.assertEqual(bad.returncode,2)
        self.assertIn("selected_contract_file_digest_mismatch",bad.stdout)
        self.assertIn("Selection not established",bad.stdout)

    def test_empty_selected_candidate_holds(self):
        self.new.write_bytes(b"")
        self.plan()
        r=self.compare()
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        self.assertEqual(json.loads(r.stdout)["verdict"],"HOLD")


if __name__ == "__main__":
    unittest.main()
