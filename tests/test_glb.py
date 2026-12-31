import copy
from dataclasses import FrozenInstanceError
import hashlib
import json
import math
import struct
import unittest

from geometry_gate import glb

# Own decorative simple rectangular cuboid, metres. No external assets.
P = ((0.,0.,0.), (2.,0.,0.), (2.,1.,0.), (0.,1.,0.),
     (0.,0.,3.), (2.,0.,3.), (2.,1.,3.), (0.,1.,3.))
I = (0,2,1, 0,3,2, 4,5,6, 4,6,7,
     0,1,5, 0,5,4, 1,2,6, 1,6,5,
     2,3,7, 2,7,6, 3,0,4, 3,4,7)


def package(d, b, *, raw_json=None, pad=None, bin_padding=None):
    j = json.dumps(d, separators=(",", ":"), allow_nan=False).encode() if raw_json is None else raw_json
    j = j + (b" " * ((-len(j)) % 4) if pad is None else pad)
    bp = b + (b"\x00" * ((-len(b)) % 4) if bin_padding is None else bin_padding)
    return (struct.pack("<4sII", b"glTF", 2, 12+8+len(j)+8+len(bp)) +
            struct.pack("<II", len(j), glb.JSON_CHUNK) + j +
            struct.pack("<II", len(bp), glb.BIN_CHUNK) + bp)


def fixture(*, positions=P, indices=I, component=5123, stride=None, pos_offset=0):
    raw = b"".join(
        b"\x00"*pos_offset + struct.pack("<3f", *p) + b"\x00"*((stride or 12) - 12 - pos_offset)
        for p in positions
    )
    plen = len(raw)
    fmt = {5121: "B", 5123: "H", 5125: "I"}[component]
    raw += struct.pack("<" + fmt*len(indices), *indices)
    d = {
        "asset": {"version":"2.0","generator":"private fixture marker"},
        "scene":0, "scenes":[{"nodes":[0]}],
        "nodes":[{"mesh":0,"name":"private local node marker"}],
        "meshes":[{"name":"private mesh marker","primitives":[{"attributes":{"POSITION":0},"indices":1}]}],
        "buffers":[{"byteLength":len(raw)}],
        "bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":plen,"target":34962},
                       {"buffer":0,"byteOffset":plen,"byteLength":len(raw)-plen,"target":34963}],
        "accessors":[{"bufferView":0,"byteOffset":pos_offset,"componentType":5126,"count":len(positions),"type":"VEC3",
                      "min":[min(p[i] for p in positions) for i in range(3)],
                      "max":[max(p[i] for p in positions) for i in range(3)]},
                     {"bufferView":1,"componentType":component,"count":len(indices),"type":"SCALAR","min":[min(indices)],"max":[max(indices)]}]
    }
    if stride:
        d["bufferViews"][0]["byteStride"] = stride
    return d, raw


class GLBTests(unittest.TestCase):
    def assertHold(self, data, status=None, reason=None):
        p = glb.parse_glb(data)
        self.assertIn(p.status, ("invalid", "unsupported"))
        if status is not None:
            self.assertEqual(status, p.status)
        if reason:
            self.assertEqual(reason, p.reason)
        self.assertIsNone(p.scene_index)
        self.assertEqual(p.nodes, ())
        self.assertEqual(p.instances, ())
        self.assertEqual(p.scene_roots, ())
        if type(data) is bytes and len(data) <= glb.MAX_BYTES:
            self.assertEqual(p.sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(p.byte_length, len(data))
        return p

    def test_valid_actual_bytes(self):
        d, b = fixture()
        raw = package(d,b)
        p = glb.parse_glb(raw)
        self.assertEqual(p.status, "valid", p.reason)
        self.assertEqual(p.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(p.byte_length, len(raw))
        self.assertEqual(p.scene_index, 0)
        self.assertEqual(p.scene_roots, (0,))
        self.assertEqual(p.nodes, (glb.NodeTransform(0,None,(),0,glb.IDENTITY,glb.IDENTITY),))
        inst = p.instances[0]
        self.assertEqual(inst, glb.MeshInstance(0,0,glb.IDENTITY,glb.IDENTITY,(glb.Primitive(0,P,I),)))
        self.assertTrue(all(type(x) is float for a in inst.primitives[0].positions for x in a))
        self.assertTrue(all(type(x) is int for x in inst.primitives[0].indices))
        self.assertNotIn("private", repr(p))
        with self.assertRaises(FrozenInstanceError):
            p.status = "changed"

    def test_all_unsigned_index_types_and_interleaving(self):
        for component in (5121,5123,5125):
            for stride,off in ((None,0),(16,0),(20,4)):
                with self.subTest(component=component,stride=stride,off=off):
                    d,b=fixture(component=component,stride=stride,pos_offset=off)
                    p=glb.parse_glb(package(d,b))
                    self.assertEqual(p.status,"valid",p.reason)
                    self.assertEqual(p.instances[0].primitives[0],glb.Primitive(0,P,I))

    def test_float32_actual_extrema_roundtrip(self):
        positions=tuple((p[0]+.1,p[1],p[2]) for p in P)
        d,b=fixture(positions=positions)
        p=glb.parse_glb(package(d,b))
        self.assertEqual(p.status,"valid",p.reason)
        self.assertEqual(p.instances[0].primitives[0].positions[0][0],struct.unpack("<f",struct.pack("<f",.1))[0])

    def test_group_pivot_and_compensation_are_retained(self):
        d,b=fixture()
        d["nodes"]=[{"children":[1],"translation":[7.,8.,9.]},{"mesh":0,"translation":[-7.,-8.,-9.]}]
        p=glb.parse_glb(package(d,b))
        self.assertEqual(p.status,"valid",p.reason)
        self.assertEqual(p.nodes[0].mesh_index,None)
        self.assertEqual(p.nodes[0].children,(1,))
        self.assertEqual(p.nodes[0].local_matrix[12:15],(7.,8.,9.))
        self.assertEqual(p.nodes[1].parent_index,0)
        self.assertEqual(p.instances[0].node_index,1)
        self.assertEqual(p.instances[0].world_matrix,glb.IDENTITY)
        self.assertEqual(p.instances[0].local_matrix[12:15],(-7.,-8.,-9.))

    def test_parent_trs_matrix_order(self):
        d,b=fixture()
        q=math.sqrt(.5)
        d["nodes"]=[{"children":[1], "rotation":[0.,0.,q,q],"translation":[10.,0.,0.],"scale":[2.,3.,1.]},
                    {"mesh":0,"matrix":[1,0,0,0,0,1,0,0,0,0,1,0,1,2,3,1]}]
        r=glb.parse_glb(package(d,b))
        self.assertEqual(r.status,"valid",r.reason)
        m=r.instances[0].world_matrix
        for got,want in zip(m, (0,2,0,0,-3,0,0,0,0,0,1,0,4,2,3,1)):
            self.assertAlmostEqual(got,want,places=10)

    def test_mesh_instances_reuse_valid_with_distinct_transforms(self):
        d,b=fixture()
        d["nodes"]=[{"mesh":0},{"mesh":0,"translation":[5.,0.,0.]}]
        d["scenes"][0]["nodes"]=[1,0]
        p=glb.parse_glb(package(d,b))
        self.assertEqual(p.status,"valid",p.reason)
        self.assertEqual(p.scene_roots,(1,0))
        self.assertEqual(tuple(n.node_index for n in p.instances),(0,1))
        self.assertEqual(p.instances[1].world_matrix[12],5.)
        self.assertEqual(p.instances[0].primitives,p.instances[1].primitives)

    def test_bad_magic_version_size_and_truncation(self):
        d,b=fixture()
        raw=package(d,b)
        self.assertHold(b"bad!"+raw[4:], "invalid", "bad_magic")
        self.assertHold(raw[:4]+struct.pack("<I",1)+raw[8:], "unsupported", "unsupported_glb_version")
        self.assertHold(raw[:-1],"invalid","declared_glb_length_mismatch")
        self.assertHold(raw[:8]+struct.pack("<I",len(raw)+4)+raw[12:],"invalid","declared_glb_length_mismatch")
        self.assertHold(raw[:16], "invalid", "truncated_glb")

    def test_chunks_wrong_type_order_padding_extension(self):
        d,b=fixture()
        raw=package(d,b)
        self.assertHold(raw[:16]+struct.pack("<I",glb.BIN_CHUNK)+raw[20:],"invalid","invalid_json_chunk")
        jlen=struct.unpack_from("<I",raw,12)[0]
        pos=20+jlen
        self.assertHold(raw[:pos+4]+struct.pack("<I",123)+raw[pos+8:],"unsupported","unsupported_chunk_type")
        extra=raw+struct.pack("<II",4,123)+b"1234"
        extra=extra[:8]+struct.pack("<I",len(extra))+extra[12:]
        self.assertHold(extra,"unsupported","additional_chunks")
        # Mutate JSON alignment.
        self.assertHold(raw[:12]+struct.pack("<I",jlen-1)+raw[16:],"invalid","invalid_json_chunk")
        j=json.dumps(d,separators=(",",":")).encode()
        self.assertHold(package(d,b,raw_json=j,pad=b" "*(((-len(j))%4)+4)),"unsupported","noncanonical_json_padding")

    def test_duplicate_json_key_nonfinite_and_wrong_utf8(self):
        d,b=fixture()
        j=json.dumps(d,separators=(",",":")).encode()
        self.assertHold(package(d,b,raw_json=j[:-1]+b',"scene":0}'),"invalid","duplicate_json_key")
        self.assertHold(package(d,b,raw_json=j.replace(b'"version":"2.0"',b'"version":"2.0","version":"2.0"')),"invalid","duplicate_json_key")
        self.assertHold(package(d,b,raw_json=j.replace(b'"scene":0',b'"scene":1e999')),"invalid","nonfinite_json_number")
        self.assertHold(package(d,b,raw_json=j.replace(b'"scene":0',b'"scene":NaN')),"invalid","nonfinite_json_number")
        self.assertHold(package(d,b,raw_json=j.replace(b"private fixture marker",b"\xff")),"invalid","invalid_json")

    def test_buffer_length_and_padding(self):
        d,b=fixture(indices=(0,1,2),component=5121)
        self.assertEqual(glb.parse_glb(package(d,b)).status,"valid")
        self.assertHold(package(d,b,bin_padding=b"\x01"),"invalid","nonzero_bin_padding")
        d["buffers"][0]["byteLength"]=len(b)+8
        self.assertHold(package(d,b),"invalid","declared_buffer_length_mismatch")
        d["buffers"][0]["byteLength"]=len(b)-5
        self.assertHold(package(d,b),"invalid","declared_buffer_length_mismatch")

    def test_accessors_alignment_stride_bounds_and_targets(self):
        def mutation(fn, expected):
            d,b=fixture()
            fn(d)
            self.assertHold(package(d,b),reason=expected)
        mutation(lambda d:d["bufferViews"][0].update(byteLength=10000),"buffer_view_out_of_bounds")
        mutation(lambda d:d["bufferViews"][0].update(byteOffset=1),"misaligned_accessor")
        mutation(lambda d:d["accessors"][1].update(byteOffset=1),"misaligned_accessor")
        mutation(lambda d:d["bufferViews"][0].update(byteStride=8),"invalid_accessor_stride")
        mutation(lambda d:d["bufferViews"][0].update(byteStride=14),"invalid_byte_stride")
        mutation(lambda d:d["bufferViews"][1].update(byteStride=4),"strided_indices")
        mutation(lambda d:d["bufferViews"][1].update(target=34962),"accessor_target_mismatch")
        mutation(lambda d:d["accessors"][0].update(count=9),"accessor_out_of_bounds")
        mutation(lambda d:d["accessors"][0].update(bufferView=7),"index_reference_out_of_range")
        mutation(lambda d:d["accessors"][0].update(normalized="false"),"invalid_normalized")
        mutation(lambda d:d["accessors"][1].update(normalized=True),"normalized_accessor")

    def test_nonfinite_position_and_false_extrema(self):
        d,b=fixture()
        for value in (float("nan"),float("inf"),float("-inf")):
            raw=struct.pack("<f",value)+b[4:]
            self.assertHold(package(d,raw),"invalid","nonfinite_position")
        for key,val,reason in (("min",[-1.,0.,0.],"accessor_min_mismatch"),
                               ("max",[2.,1.,4.],"accessor_max_mismatch")):
            dd=copy.deepcopy(d);dd["accessors"][0][key]=val
            self.assertHold(package(dd,b),"invalid",reason)
        dd=copy.deepcopy(d);del dd["accessors"][0]["min"]
        self.assertHold(package(dd,b),"invalid","missing_position_extrema")

    def test_index_out_of_range_and_primitive_restart(self):
        d,b=fixture(indices=(0,1,8))
        self.assertHold(package(d,b),"invalid","triangle_index_out_of_range")
        for component,maximum in ((5121,255),(5123,65535),(5125,4294967295)):
            d,b=fixture(indices=(0,1,maximum),component=component)
            self.assertHold(package(d,b),"invalid","primitive_restart_index")
        d,b=fixture(indices=(0,1,2,3))
        self.assertHold(package(d,b),"invalid","incomplete_triangle")

    def test_unknown_geometry_fields_hold(self):
        for target,key,value in (("root","extensionsUsed",["KHR_draco_mesh_compression"]),
                                 ("root","extensionsRequired",["EXT_meshopt_compression"]),
                                 ("root","animations",[{}]),("root","skins",[{}]),
                                 ("root","materials",[{}]),("buffer","uri","https://example.invalid/a.bin"),
                                 ("accessor","sparse",{}),("primitive","targets",[{}]),
                                 ("primitive","extensions",{"KHR_draco_mesh_compression":{}}),
                                 ("primitive","material",0),("node","skin",0),
                                 ("node","extras",{"comment":"never echo raw"})):
            with self.subTest(target=target,key=key):
                d,b=fixture()
                dest={"root":d,"buffer":d["buffers"][0],"accessor":d["accessors"][0],
                      "primitive":d["meshes"][0]["primitives"][0],"node":d["nodes"][0]}[target]
                dest[key]=value
                p=self.assertHold(package(d,b),"unsupported","unsupported_field")
                self.assertNotIn("never echo raw",repr(p))
        d,b=fixture()
        d["meshes"][0]["primitives"][0]["attributes"]["NORMAL"]=0
        self.assertHold(package(d,b),"unsupported","unsupported_field")
        d,b=fixture(); d["meshes"][0]["primitives"][0]["mode"]=5
        self.assertHold(package(d,b),"unsupported","nontriangle_primitive")

    def test_hierarchy_cycles_multiple_parent_and_unused(self):
        for nodes,roots,reason in (
            ([{"mesh":0,"children":[0]}],[0],"node_cycle"),
            ([{"children":[1]},{"mesh":0,"children":[0]}],[0],"node_cycle"),
            ([{"children":[2]},{"children":[2]},{"mesh":0}],[0,1],"multiple_node_parents"),
            ([{"children":[1,1]},{"mesh":0}],[0],"duplicate_child"),
            ([{"children":[1]},{"mesh":0}],[0,1],"scene_root_has_parent"),
            ([{"mesh":0},{}],[0],"unreachable_nodes"),
            ([{"mesh":0}],[0,0],"duplicate_scene_root"),
            ([{"mesh":0},{"children":[1]}],[0],"node_cycle"),
        ):
            with self.subTest(nodes=nodes):
                d,b=fixture();d["nodes"]=nodes;d["scenes"][0]["nodes"]=roots
                self.assertHold(package(d,b),reason=reason)
        d,b=fixture();d["scenes"].append({"nodes":[0]})
        self.assertHold(package(d,b),"unsupported","object_count_limit")
        d,b=fixture();d["meshes"].append(copy.deepcopy(d["meshes"][0]))
        self.assertHold(package(d,b),"unsupported","uninstantiated_mesh")
        d,b=fixture();d["accessors"].append(copy.deepcopy(d["accessors"][0]))
        self.assertHold(package(d,b),"unsupported","unused_geometry_data")

    def test_matrix_trs_and_safe_world_limits(self):
        for node,reason in (
            ({"matrix":list(glb.IDENTITY),"translation":[0,0,0]},"matrix_and_trs"),
            ({"matrix":[1,0,0,1,0,1,0,0,0,0,1,0,0,0,0,1]},"nonaffine_matrix"),
            ({"matrix":[1,0,0,0,1,1,0,0,0,0,1,0,0,0,0,1]},"non_trs_matrix"),
            ({"rotation":[0,0,0,2]},"nonunit_quaternion"),
            ({"translation":[True,0,0]},"invalid_numeric_type"),
            ({"scale":[1e13,1,1]},"numeric_magnitude_limit"),
        ):
            d,b=fixture();d["nodes"][0].update(node)
            self.assertHold(package(d,b),reason=reason)
        d,b=fixture();d["nodes"]=[{"children":[1],"scale":[1e12,1,1]},{"mesh":0,"scale":[1e12,1,1]}]
        self.assertHold(package(d,b),"unsupported","world_transform_limit")
        d,b=fixture();d["nodes"]=[{"children":[1],"scale":[1e12,1,1]},{"mesh":0,"translation":[10000,0,0]}]
        self.assertHold(package(d,b),"unsupported","world_transform_limit")
        # Local matrix permits reflection (metric policy, not parser, interprets volume).
        d,b=fixture();d["nodes"][0]["scale"]=[-1.,2.,3.]
        self.assertEqual(glb.parse_glb(package(d,b)).status,"valid")

    def test_strict_types_and_reference_validation(self):
        for edit in (lambda d:d.update(scene=False),
                     lambda d:d["scenes"][0].update(nodes=[True]),
                     lambda d:d["nodes"][0].update(mesh=True),
                     lambda d:d["accessors"][0].update(count=True),
                     lambda d:d["buffers"][0].update(byteLength=1.0),
                     lambda d:d["bufferViews"][0].update(buffer=False),
                     lambda d:d["meshes"][0]["primitives"][0].update(indices=False)):
            d,b=fixture();edit(d)
            self.assertHold(package(d,b),"invalid")

    def test_limits_no_partial_and_instanced_accounting(self):
        p=self.assertHold(b"0"*(glb.MAX_BYTES+1),"unsupported","glb_size_limit")
        self.assertIsNone(p.sha256)
        self.assertIsNone(self.assertHold(bytearray(b"glTF"),"invalid").sha256)
        d,b=fixture()
        d["nodes"]=[{"mesh":0} for _ in range(glb.MAX_OBJECTS+1)]
        self.assertHold(package(d,b),"unsupported","object_count_limit")
        d,b=fixture(positions=P*1000)
        d["nodes"]=[{"mesh":0} for _ in range(13)];d["scenes"][0]["nodes"]=list(range(13))
        self.assertHold(package(d,b),"unsupported","instantiated_geometry_limit")
        d,b=fixture(indices=I*1000)
        d["nodes"]=[{"mesh":0} for _ in range(9)];d["scenes"][0]["nodes"]=list(range(9))
        self.assertHold(package(d,b),"unsupported","instantiated_geometry_limit")

    def test_degenerate_faces_are_not_claimed_safe(self):
        d,b=fixture(indices=(0,0,0))
        p=glb.parse_glb(package(d,b))
        self.assertEqual(p.status,"valid",p.reason)
        self.assertEqual(p.instances[0].primitives[0].indices,(0,0,0))
        self.assertEqual(p.reason,"bounded_static_subset")

    def test_malformed_json_does_not_throw_and_holds(self):
        d,b=fixture()
        j=json.dumps(d,separators=(",",":")).encode()
        self.assertHold(package(d,b,raw_json=j[:-1]+b',"x":'+b'['*1500+b'0'+b']'*1500+b'}'),"unsupported","json_nesting_limit")
        self.assertHold(package(d,b,raw_json=b'{"x":'+b'9'*200+b'}'),"unsupported","json_integer_limit")
        self.assertHold(package(d,b,raw_json=b'{"x":['+b'0,'*100000+b'0]}'),"unsupported","json_structure_limit")
        # Scanner must ignore quote escapes and delimiters inside ignored metadata strings.
        d["nodes"][0]["name"] = 'not structure: ' + '["{}]\\'*200
        self.assertEqual(glb.parse_glb(package(d,b)).status,"valid")
        self.assertHold(package(d,b,raw_json=b'{'+b' '*glb.MAX_JSON_BYTES+b'}'),"unsupported","json_size_limit")

if __name__ == "__main__":
    unittest.main()
