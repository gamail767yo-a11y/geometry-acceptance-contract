"""Synthetic GLB generator format and analytic constants, independent of parser."""
from hashlib import sha256
import json
import struct
import unittest
from geometry_gate.fixtures import SCENARIOS,fixture_pair,expected_fixture_intent,own_glb,BASE_DIMS,BASE_BOX_VOLUME,PERMITTED_DIMS,PERMITTED_BOX_VOLUME,PRISM_VOLUME

def chunks(data):
    magic,version,total=struct.unpack_from("<4sII",data)
    assert (magic,version,total)==(b"glTF",2,len(data))
    js_len,js_type=struct.unpack_from("<I4s",data,12)
    assert js_type==b"JSON" and js_len%4==0
    j=json.loads(data[20:20+js_len])
    b_len,b_type=struct.unpack_from("<I4s",data,20+js_len)
    assert b_type==b"BIN\0" and b_len%4==0 and 28+js_len+b_len==total
    return j,data[28+js_len:]

class FixtureTests(unittest.TestCase):
    def test_every_fixture_deterministic_exact_container_and_known_intent(self):
        for scenario in SCENARIOS:
            b,c=fixture_pair(scenario);b2,c2=fixture_pair(scenario)
            self.assertEqual((sha256(b).digest(),sha256(c).digest()),(sha256(b2).digest(),sha256(c2).digest()))
            for data in (b,c):
                doc,blob=chunks(data)
                self.assertEqual(doc["asset"]["version"],"2.0")
                self.assertEqual(doc["scene"],0)
                self.assertEqual(doc["scenes"][0]["nodes"],[0])
                self.assertLessEqual(doc["buffers"][0]["byteLength"],len(blob))
            self.assertIn("candidate_volume_m3",expected_fixture_intent(scenario))

    def test_intent_analytic_volume_and_same_bounds_prism_case(self):
        self.assertEqual(BASE_DIMS[0]*BASE_DIMS[1]*BASE_DIMS[2],BASE_BOX_VOLUME)
        self.assertEqual(PERMITTED_DIMS[0]*PERMITTED_DIMS[1]*PERMITTED_DIMS[2],PERMITTED_BOX_VOLUME)
        self.assertEqual(BASE_BOX_VOLUME/2,PRISM_VOLUME)
        b,c=fixture_pair("excess-volume")
        a,_=chunks(b);d,_=chunks(c)
        self.assertEqual(a["accessors"][0]["max"],d["accessors"][0]["max"])
        self.assertNotEqual(a["accessors"][0]["count"],d["accessors"][0]["count"])

    def test_pivot_loss_intent_preserves_world_translation_but_not_group_origin(self):
        b,c=fixture_pair("pivot-loss")
        a,ba=chunks(b);d,bc=chunks(c)
        self.assertEqual(ba,bc)
        def world(doc):return tuple(x+y for x,y in zip(doc["nodes"][0]["translation"],doc["nodes"][1]["translation"]))
        self.assertEqual(world(a),world(d))
        self.assertNotEqual(a["nodes"][0]["translation"],d["nodes"][0]["translation"])

    def test_closed_scope_generator_rejects_arbitrary_shapes_dimensions(self):
        for kwargs in ({"shape":"other"},{"dims":(1,2,3)},{"variant":"download"},{"dims":[0.25,0.5,0.75]}):
            with self.assertRaises(ValueError):own_glb(**kwargs)

if __name__=="__main__":unittest.main()
