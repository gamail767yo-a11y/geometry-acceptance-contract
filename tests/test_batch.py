import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from geometry_gate import batch
from geometry_gate.selection import fixture_contract
from geometry_gate.coordinator import run_gate

ROOT=Path(__file__).resolve().parents[1]
def cli(*args):
    p=subprocess.run([sys.executable,"-m","geometry_gate.batch",*map(str,args)],cwd=ROOT,text=True,capture_output=True,timeout=15)
    return p.returncode,json.loads(p.stdout)
def set_manifest(root,m):
    raw=batch._json(m);(root/"batch.json").write_bytes(raw);return batch.file_digest(raw)

def items(r):return {x["declared_label"]:x for x in r["items"]}

class BatchTests(unittest.TestCase):
    def assert_no_authority(self,r):
        for k in ("authorized","certified","engineering_certified","manufacturing_certified","source_authenticated","actual_owner_approval"):
            self.assertIs(r[k],False)

    def source(self,d,setname="mixed"):
        src=Path(d)/"selected"
        meta=batch.export_fixture_batch(src,scenario_set=setname)
        return src,meta["batch_manifest_sha256"]

    def test_mixed_actual_measurements_and_independent_gate(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d);r=batch.inspect_batch(src,pin,alias_key=b"x"*32)
            self.assert_no_authority(r)
            self.assertEqual(r["verdict"],"HOLD");self.assertEqual(r["counts"],{"PASS":2,"FAIL":3,"HOLD":1})
            self.assertEqual(r["item_count"],6);a=items(r)
            width=a["decorative-width-change"];self.assertEqual(width["measurements"]["delta"]["dimensions_m"],[.25,0,0]);self.assertEqual(width["measurements"]["delta"]["volume_m3"],.09375)
            scaled=a["scale-1000x"];self.assertEqual(scaled["measurements"]["candidate"]["dimensions_m"],[250,500,750])
            self.assertEqual(scaled["measurements"]["candidate"]["volume_m3"],93750000)
            vol=a["excess-volume"];self.assertEqual(vol["measurements"]["delta"]["dimensions_m"],[0,0,0]);self.assertEqual(vol["measurements"]["delta"]["volume_m3"],.046875)
            self.assertIn("candidate_volume",[x["rule"] for x in vol["failed_or_held_checks"]])
            pivot=a["pivot-loss"];self.assertEqual(pivot["measurements"]["delta"]["dimensions_m"],[0,0,0])
            self.assertEqual(pivot["measurements"]["delta"]["volume_m3"],0);self.assertEqual(pivot["pivot_status"],"FAIL")
            self.assertIn("pivot_origin",[x["rule"] for x in pivot["failed_or_held_checks"]])
            opened=a["open-mesh"];self.assertIsNone(opened["measurements"]["delta"]["volume_m3"])
            self.assertEqual(opened["measurements"]["candidate"]["topology"]["boundary_edges"],4)
            self.assertEqual(opened["measurements"]["delta"]["topology"]["boundary_edges"],4)
            self.assertEqual(r["verified_input_items"],6)
            real_sum=sum(p.stat().st_size for folder in src.iterdir() if folder.is_dir() for p in folder.iterdir())
            self.assertEqual(r["declared_input_bytes"],real_sum);self.assertEqual(r["verified_input_bytes"],real_sum)
            self.assertIs(type(r["elapsed_us"]),int);self.assertGreaterEqual(r["elapsed_us"],0)
            for x in r["items"]:
                self.assertGreaterEqual(x["elapsed_us"],0);self.assertEqual(x["receipts"]["verified"],x["receipts"]["required"])
                self.assertEqual(sum(x["check_counts"].values()),x["receipts"]["required"])

    def test_overall_pass_fail_hold_precedence(self):
        for setname,expected in (("all-pass","PASS"),("fail-only","FAIL"),("mixed","HOLD")):
            with self.subTest(setname=setname),tempfile.TemporaryDirectory() as d:
                src,pin=self.source(d,setname);r=batch.inspect_batch(src,pin)
                self.assertEqual(r["verdict"],expected);self.assert_no_authority(r)

    def test_selected_digest_mismatch_one_item_holds_other_work(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d,"all-pass")
            p=src/"item-01"/"candidate.glb";raw=p.read_bytes();p.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            r=batch.inspect_batch(src,pin);self.assertEqual(r["verdict"],"HOLD")
            self.assertEqual(r["counts"],{"PASS":1,"FAIL":0,"HOLD":1})
            x=r["items"][0];self.assertEqual(x["reason"],"item_file_digest_mismatch")
            self.assertIsNone(x["measurements"]);self.assertIsNone(x["check_counts"]);self.assertIsNone(x["verified_input_bytes"])
            self.assertEqual(r["items"][1]["verdict"],"PASS")

    def test_manifest_revision_binding_and_canonical_contract(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d,"all-pass");m=json.loads((src/"batch.json").read_bytes())
            m["items"][0]["baseline_revision"]="fixture-other-revision"
            r=batch.inspect_batch(src,set_manifest(src,m))
            self.assertEqual(r["items"][0]["reason"],"item_contract_identity_mismatch")
            self.assertEqual(r["items"][1]["verdict"],"PASS")
            self.assertEqual(r["verdict"],"HOLD")

    def test_manifest_closed_identity_size_and_path_escape(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d,"all-pass");original=json.loads((src/"batch.json").read_bytes())
            cases=[lambda m:m["items"][0].update(item_id="../outside"),
                   lambda m:m["items"][0].update(item_id="/absolute"),
                   lambda m:m["items"][0].update(item_id=m["items"][1]["item_id"]),
                   lambda m:m["items"][0]["baseline"].update(path="../secret"),
                   lambda m:m["items"][0]["baseline"].update(size_bytes=True),
                   lambda m:m["items"][0]["baseline"].update(size_bytes=batch.MAX_GLB_BYTES+1),
                   lambda m:m["items"][0].update(label="untrusted-path-marker"),
                   lambda m:m.update(items=[])]
            for fn in cases:
                m=copy.deepcopy(original);fn(m)
                with self.assertRaises(batch.BatchError):batch.inspect_batch(src,set_manifest(src,m))
            raw=b'{"schema":"geometry-gate.batch-selection.v1","schema":"geometry-gate.batch-selection.v1"}'
            (src/"batch.json").write_bytes(raw)
            with self.assertRaises(batch.BatchError):batch.inspect_batch(src,batch.file_digest(raw))
            m=copy.deepcopy(original)
            for x in m["items"]:
                for k in ("baseline","candidate"):x[k]["size_bytes"]=batch.MAX_GLB_BYTES
            with self.assertRaisesRegex(batch.BatchError,"batch_total_byte_limit"):batch.inspect_batch(src,set_manifest(src,m))

    def test_no_follow_directory_or_file_and_independence(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d,"all-pass");root=Path(d)
            linked=root/"linked-root";linked.symlink_to(src,target_is_directory=True)
            with self.assertRaises(batch.BatchError):batch.inspect_batch(linked,pin)
            first=src/"item-01";outside=root/"outside";first.rename(outside);first.symlink_to(outside,target_is_directory=True)
            r=batch.inspect_batch(src,pin);self.assertEqual(r["items"][0]["verdict"],"HOLD");self.assertEqual(r["items"][1]["verdict"],"PASS")
            first.unlink();outside.rename(first)
            f=first/"candidate.glb";target=root/"outside.glb";f.rename(target);f.symlink_to(target)
            r=batch.inspect_batch(src,pin);self.assertEqual(r["items"][0]["verdict"],"HOLD");self.assertEqual(r["items"][1]["verdict"],"PASS")

    def test_old_reports_not_inputs_and_wrong_report_identity_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d,"all-pass")
            # A stale/existing report or receipt must not be read. Real single-
            # pair gate called with exact selected bytes and fresh per-item key.
            (src/"item-01"/"report.json").write_text("old untrusted report marker")
            (src/"item-01"/"receipt.json").write_text("old untrusted receipt marker")
            r=batch.inspect_batch(src,pin);self.assertEqual(r["verdict"],"PASS")
            c,a,b=fixture_contract("unchanged")
            old=run_gate(c,a,b,alias_key=b"old-known-key".ljust(32,b"_"))
            with patch.object(batch,"run_gate",return_value=old):
                r=batch.inspect_batch(src,pin)
                self.assertEqual(r["verdict"],"HOLD")
                self.assertTrue(all(x["reason"]=="item_report_binding_mismatch" for x in r["items"]))
            self.assertNotIn("untrusted report marker",json.dumps(r))

    def test_exact_fresh_output_and_no_source_write(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d,"all-pass");out=Path(d)/"report"
            before={str(p.relative_to(src)):p.read_bytes() for p in src.rglob("*") if p.is_file()}
            with self.assertRaisesRegex(batch.BatchError,"output_inside_selected_source"):
                batch.verify_batch(src,pin,src/"new")
            self.assertFalse((src/"new").exists())
            with self.assertRaisesRegex(batch.BatchError,"batch_manifest_digest_mismatch"):
                batch.verify_batch(src,"0"*64,out)
            self.assertFalse(out.exists())
            manifest=batch.verify_batch(src,pin,out);self.assertEqual(manifest["verdict"],"PASS")
            for filename,entry in manifest["files"].items():
                raw=(out/filename).read_bytes();self.assertEqual(batch.file_digest(raw),entry["sha256"]);self.assertEqual(len(raw),entry["size_bytes"])
            with self.assertRaisesRegex(batch.BatchError,"output_directory_not_fresh"):batch.verify_batch(src,pin,out)
            self.assertEqual(before,{str(p.relative_to(src)):p.read_bytes() for p in src.rglob("*") if p.is_file()})

    def test_disjoint_alias_namespace_for_known_digest_prefix_collision(self):
        with tempfile.TemporaryDirectory() as d:
            src,pin=self.source(d)
            # Independent deterministic fixture key whose first raw HMAC hex
            # begins "04". With the former item- prefix it could be mistaken
            # for another raw selected identity item-04.
            r=batch.inspect_batch(src,pin,alias_key=(42).to_bytes(32,"big"))
            self.assertEqual(r["items"][0]["item_alias"],"pair-04d995de66bdbe26")
            text=json.dumps(r)
            for i in range(1,7):self.assertNotIn(f"item-{i:02d}",text)

    def test_cli_and_privacy_only_safe_aliases(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/"source";out=Path(d)/"out"
            rc,export=cli("fixture","--scenario-set","mixed","--output",src);self.assertEqual(rc,0)
            rc,receipt=cli("inspect","--source",src,"--batch-sha256",export["batch_manifest_sha256"],"--output",out)
            self.assertEqual(rc,0);self.assertEqual(receipt["verdict"],"HOLD")
            r=json.loads((out/"batch-report.json").read_bytes());page=(out/"batch-preview.html").read_text();body=json.dumps(r)
            self.assert_no_authority(r);self.assertEqual(r["counts"],{"PASS":2,"FAIL":3,"HOLD":1})
            self.assertIn("One batch. Separate decisions.",page);self.assertIn("Not engineering certification",page);self.assertIn("Topology change",page)
            self.assertIn("min-height:44px",page);self.assertIn("default-src 'none'",page);self.assertNotIn("https://",page);self.assertNotIn("<script",page)
            m=json.loads((src/"batch.json").read_bytes())
            for row in m["items"]:
                for k in ("item_id","baseline_revision","candidate_revision"):
                    self.assertNotIn(row[k],body);self.assertNotIn(row[k],page)
                for k in ("baseline","candidate","contract"):
                    self.assertNotIn(row[k]["sha256"],body);self.assertNotIn(row[k]["sha256"],page)
            self.assertNotIn(d,page);self.assertNotIn(d,body)
            rc,held=cli("inspect","--source",src,"--batch-sha256","0"*64,"--output",Path(d)/"bad")
            self.assertEqual(rc,2);self.assertEqual(held["verdict"],"HOLD")

if __name__=="__main__":unittest.main()
