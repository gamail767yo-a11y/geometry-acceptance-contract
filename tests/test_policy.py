"""Contract shape/binding tests; honest integration tested separately."""
import copy
import json
import unittest
from unittest.mock import patch

from geometry_gate.policy import (evaluate_contract,public_report,contract_fingerprint,
                                  ContractError,MAX_NODES,MAX_BYTES)

KEY=b"f"*32


def declaration():
    side={"revision_id":"source-rev","sha256":"a"*64,
          "dimension_bounds_m":[[.25,.25],[.5,.5],[.75,.75]],"volume_bounds_m3":[.09375,.09375]}
    candidate=copy.deepcopy(side);candidate.update(revision_id="target-rev",sha256="b"*64)
    return {"schema":"geometry-gate.contract.v1","units":"metres","baseline":side,"candidate":candidate,
            "tolerance":{"length_m":1e-9,"matrix_abs":1e-9,"volume_m3":1e-9},
            "protected_nodes":[0,1],"allowed_mesh_changes":[]}


def run(contract,b=b"own test baseline",c=b"own test candidate"):
    return evaluate_contract(contract,b,c,baseline_revision="source-rev",candidate_revision="target-rev")


class ShapeTests(unittest.TestCase):
    def test_exact_contract_digest_distinct_semantic_declarations(self):
        x=declaration();y=dict(reversed(list(x.items())))
        self.assertEqual(contract_fingerprint(x),contract_fingerprint(y))
        y=copy.deepcopy(x);y["candidate"]["volume_bounds_m3"][1]=.1
        self.assertNotEqual(contract_fingerprint(x),contract_fingerprint(y))
        y=copy.deepcopy(x);y["protected_nodes"].reverse()
        self.assertNotEqual(contract_fingerprint(x),contract_fingerprint(y))

    def test_malformed_duplicate_rules_nonfinite_wrong_units_and_scope_hold(self):
        bad=[]
        def change(mut):
            x=declaration();mut(x);bad.append(x)
        for v in (True,float("nan"),float("inf"),-1,.02,10**100):
            change(lambda x,v=v:x["tolerance"].update(length_m=v))
        for v in (True,float("nan"),float("inf"),-1,1e10):
            change(lambda x,v=v:x["candidate"]["dimension_bounds_m"][0].__setitem__(0,v))
        change(lambda x:x.update(units="mm"))
        change(lambda x:x.update(protected_nodes=[0,0]))
        change(lambda x:x.update(protected_nodes=[True]))
        change(lambda x:x.update(protected_nodes=[]))
        change(lambda x:x.update(protected_nodes=list(range(MAX_NODES+1))))
        change(lambda x:x["candidate"].update(revision_id="source-rev"))
        change(lambda x:x["candidate"].update(volume_bounds_m3=[2,1]))
        change(lambda x:x["candidate"].update(dimension_bounds_m=[[0,1]]))
        change(lambda x:x.update(unknown_key="private raw text"))
        rule={"node_index":1,"baseline_mesh_sha256":"c"*64,"candidate_mesh_sha256":"d"*64}
        change(lambda x:x.update(allowed_mesh_changes=[rule,rule]))
        change(lambda x:x.update(allowed_mesh_changes=[dict(rule,candidate_mesh_sha256="c"*64)]))
        change(lambda x:x.update(allowed_mesh_changes=[dict(rule,unknown="secret")]))
        change(lambda x:x.update(allowed_mesh_changes=[dict(rule,node_index=True)]))
        for x in bad:
            with self.subTest():
                with self.assertRaisesRegex(ContractError,"invalid_contract"):
                    contract_fingerprint(x)
                report=run(x)
                self.assertEqual(report["verdict"],"HOLD")
                self.assertIsNone(report["contract_sha256"])
                self.assertEqual(len(report["checks"]),1)
                self.assertEqual(report["checks"][0]["reason"],"invalid_contract")

    def test_exact_digest_revision_bindings_reject_before_parser(self):
        x=declaration()
        with patch("geometry_gate.policy._deps",side_effect=AssertionError("must not parse mismatched bytes")):
            r=run(x)
        self.assertEqual(r["verdict"],"HOLD")
        self.assertIsNone(r["baseline"]["sha256"])
        self.assertIsNone(r["candidate"]["sha256"])
        self.assertEqual([q["status"] for q in r["checks"] if q["rule_id"].endswith("_binding")],["HOLD","HOLD"])

    def test_invalid_contract_public_never_echoes_malformed_input(self):
        x=declaration();x["candidate"]["volume_bounds_m3"]=["private/source/token",1]
        r=public_report(x,b"x",b"y",baseline_revision="source-rev",candidate_revision="target-rev",alias_key=KEY)
        self.assertEqual(r["verdict"],"HOLD")
        self.assertIsNone(r["contract_alias"])
        self.assertIsNone(r["tolerance"])
        self.assertIsNone(r["baseline"]["artifact_alias"])
        self.assertNotIn("private/source/token",json.dumps(r))
        for k in ("live_ready","authorized","source_authenticated","engineering_certified","manufacturing_certified"):
            self.assertIs(r[k],False)

    def test_alias_key_requires_exact_bytes_no_default(self):
        x=declaration()
        for key in (None,b"",b"k"*31,"k"*32,bytearray(b"k"*32),True):
            with self.assertRaisesRegex(ContractError,"trusted_alias_key_required"):
                public_report(x,b"x",b"y",baseline_revision="source-rev",candidate_revision="target-rev",alias_key=key)


if __name__=="__main__":unittest.main()
