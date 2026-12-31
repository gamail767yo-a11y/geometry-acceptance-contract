"""Benign original decorative box/prism GLB fixtures, no external assets."""
from dataclasses import asdict, replace
import json
import math
import struct
import time
import unittest
from unittest.mock import patch

from geometry_gate.glb import parse_glb
from geometry_gate.metrics import measure, Limits

FACES=(0,2,1,0,3,2,4,5,6,4,6,7,0,1,5,0,5,4,3,7,6,3,6,2,0,4,7,0,7,3,1,2,6,1,6,5)
IDENTITY=(1.,0.,0.,0.,0.,1.,0.,0.,0.,0.,1.,0.,0.,0.,0.,1.)


def box(dx=2.,dy=3.,dz=4.,origin=(0.,0.,0.)):
    return tuple(tuple(v[i]+origin[i] for i in range(3)) for v in
                 ((0.,0.,0.),(dx,0.,0.),(dx,dy,0.),(0.,dy,0.),(0.,0.,dz),(dx,0.,dz),(dx,dy,dz),(0.,dy,dz)))


def matrix(s=(1.,1.,1.),t=(0.,0.,0.)):
    return (s[0],0.,0.,0.,0.,s[1],0.,0.,0.,0.,s[2],0.,*t,1.)


def glb(pos=box(), inds=FACES, *, nodes=None, roots=None):
    """Tiny generated glTF 2.0 GLB, POSITION float32/indices uint32."""
    positions=b''.join(struct.pack('<fff',*p) for p in pos)
    indices=struct.pack(f'<{len(inds)}I',*inds)
    buf=positions+indices
    doc={"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0] if roots is None else roots}],
         "nodes":[{"mesh":0}] if nodes is None else nodes,
         "meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1,"mode":4}]}],
         "buffers":[{"byteLength":len(buf)}],
         "bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":len(positions),"target":34962},
                        {"buffer":0,"byteOffset":len(positions),"byteLength":len(indices),"target":34963}],
         "accessors":[{"bufferView":0,"componentType":5126,"count":len(pos),"type":"VEC3",
                       "min":[min(p[i] for p in pos) for i in range(3)],"max":[max(p[i] for p in pos) for i in range(3)]},
                      {"bufferView":1,"componentType":5125,"count":len(inds),"type":"SCALAR"}]}
    raw=json.dumps(doc,separators=(',',':')).encode(); raw+=b' '*(-len(raw)%4); buf+=b'\0'*(-len(buf)%4)
    chunks=struct.pack('<I4s',len(raw),b'JSON')+raw+struct.pack('<I4s',len(buf),b'BIN\0')+buf
    return struct.pack('<4sII',b'glTF',2,len(chunks)+12)+chunks


def parsed_fixture(*args, **kwargs):
    data=glb(*args,**kwargs); p=parse_glb(data)
    assert p.status=='valid', (p.status,p.reason)
    return p


def with_primitive(p, **fields):
    ins=p.instances[0]
    return replace(p,instances=(replace(ins,primitives=(replace(ins.primitives[0],**fields),)),))


class MetricsTests(unittest.TestCase):
    def base(self):
        return parsed_fixture()

    def test_box_analytic_bounds_and_signed_volume(self):
        p=self.base(); m=measure(p);s=m.summary
        self.assertEqual((m.status,m.asset_sha256),('measured',p.sha256))
        self.assertEqual((s.aabb_min,s.aabb_max,s.extents),((0.,0.,0.),(2.,3.,4.),(2.,3.,4.)))
        self.assertEqual((s.instance_count,s.primitive_count,s.vertex_count,s.referenced_vertices,s.triangle_count,s.components),(1,1,8,8,12,1))
        self.assertEqual((s.degenerate_faces,s.duplicate_faces,s.boundary_edges,s.non_manifold_edges,s.non_manifold_vertices,s.inconsistent_orientation_edges),(0,0,0,0,0,0))
        self.assertEqual((s.volume_status,s.signed_volume,s.absolute_component_signed_volume_sum),('observed_signed_only',24.,24.))
        self.assertEqual(m.instances[0].world_matrix,IDENTITY)
        self.assertEqual(m.instances[0].primitives[0].summary.signed_volume,24.)
        self.assertEqual(m.extents,s.extents)
        self.assertNotIn('certified',str(asdict(m)).lower())

    def test_prism_analytic_consistent_winding(self):
        p=((0.,0.,0.),(4.,0.,0.),(0.,3.,0.),(0.,0.,2.),(4.,0.,2.),(0.,3.,2.))
        faces=(0,2,1,3,4,5,0,1,4,0,4,3,1,2,5,1,5,4,2,0,3,2,3,5)
        m=measure(parsed_fixture(p,faces));self.assertEqual(m.extents,(4.,3.,2.))
        self.assertEqual((m.triangle_count,m.volume_status,m.signed_volume),(8,'observed_signed_only',12.))

    def test_1000x_world_scale_and_closed_excess_volume(self):
        p=parsed_fixture(nodes=[{'mesh':0,'scale':[1000,1000,1000]}]);m=measure(p)
        self.assertEqual(m.extents,(2000.,3000.,4000.))
        self.assertEqual(m.signed_volume,24e9)
        # Same x/y, double z: actually observed closed volume doubled.
        b=measure(parsed_fixture(box(dz=8.)))
        self.assertEqual((b.volume_status,b.signed_volume),('observed_signed_only',48.))

    def test_translation_stable_and_parent_composition(self):
        # Parent: +90° Z rotation, then translation; child: translate and scale.
        parent=(0.,1.,0.,0.,-1.,0.,0.,0.,0.,0.,1.,0.,10.,20.,30.,1.)
        child=matrix((2.,1.,1.),(5.,6.,7.))
        p=parsed_fixture(nodes=[{'matrix':parent,'children':[1]},{'mesh':0,'matrix':child}])
        m=measure(p);self.assertEqual(m.instances[0].node_index,1)
        self.assertEqual((m.aabb_min,m.aabb_max,m.extents),((1.,25.,37.),(4.,29.,41.),(3.,4.,4.)))
        self.assertEqual(m.signed_volume,48.)
        far=measure(parsed_fixture(nodes=[{'mesh':0,'translation':[1e12,-1e12,1e12]}]))
        self.assertEqual((far.extents,far.signed_volume),((2.,3.,4.),24.))

    def test_reflection_and_multiple_instances_not_union(self):
        p=parsed_fixture(nodes=[{'mesh':0},{'mesh':0,'matrix':matrix((-1.,1.,1.),(10.,0.,0.))}],roots=[0,1])
        m=measure(p);self.assertEqual((m.instance_count,m.primitive_count,m.triangle_count,m.vertex_count),(2,2,24,16))
        self.assertEqual((m.aabb_min,m.aabb_max,m.extents),((0.,0.,0.),(10.,3.,4.),(10.,3.,4.)))
        self.assertEqual((m.instances[0].summary.signed_volume,m.instances[1].summary.signed_volume),(24.,-24.))
        self.assertEqual((m.instances[0].determinant_sign,m.instances[1].determinant_sign,m.reflected_instances),(1,-1,1))
        self.assertEqual((m.volume_status,m.signed_volume,m.absolute_component_signed_volume_sum),('observed_signed_only',0.,48.))
        overlap=measure(parsed_fixture(nodes=[{'mesh':0},{'mesh':0}],roots=[0,1]))
        self.assertEqual((overlap.extents,overlap.absolute_component_signed_volume_sum),((2.,3.,4.),48.))

    def test_open_topology_and_winding_mismatch(self):
        p=self.base()
        open_m=measure(with_primitive(p,indices=FACES[:-3]))
        self.assertEqual((open_m.boundary_edges,open_m.non_manifold_edges,open_m.volume_status),(3,0,'unknown'))
        self.assertIsNone(open_m.signed_volume)
        reversed_face=(*FACES[:1],FACES[2],FACES[1],*FACES[3:])
        bad=measure(with_primitive(p,indices=reversed_face))
        self.assertEqual((bad.boundary_edges,bad.inconsistent_orientation_edges,bad.volume_status),(0,3,'invalid'))
        self.assertIsNone(bad.absolute_component_signed_volume_sum)

    def test_duplicate_and_degenerate_face(self):
        p=self.base()
        dup=measure(with_primitive(p,indices=(*FACES,*FACES[:3])))
        self.assertEqual((dup.triangle_count,dup.duplicate_faces,dup.non_manifold_edges,dup.volume_status),(13,1,3,'invalid'))
        deg=measure(with_primitive(p,indices=(*FACES,0,0,1)))
        self.assertEqual((deg.degenerate_faces,deg.volume_status),(1,'invalid'))
        # Distinct indices but exact coincident geometry: extra face detected.
        pa=(*box(),box()[0],box()[2],box()[1])
        xyz=measure(with_primitive(p,positions=pa,indices=(*FACES,8,9,10)))
        self.assertEqual((xyz.duplicate_faces,xyz.volume_status),(1,'invalid'))

    def test_vertex_pinched_closed_edge_manifold_is_not_manifold(self):
        # Two original unit cubes share only vertex index0, opposite octants.
        p=self.base();v0=box(1.,1.,1.);v1=tuple(tuple(-q for q in v) for v in v0)
        remap=(0,8,9,10,11,12,13,14)
        indices=(*FACES,*(remap[i] for i in FACES))
        pinched=measure(with_primitive(p,positions=(*v0,*v1[1:]),indices=indices))
        self.assertEqual((pinched.boundary_edges,pinched.non_manifold_edges,pinched.non_manifold_vertices,pinched.components),(0,0,1,2))
        self.assertEqual(pinched.volume_status,'invalid');self.assertIsNone(pinched.signed_volume)

    def test_disjoint_components_absolute_not_abs_aggregate(self):
        p=self.base();v=(*box(),*box(origin=(20.,0.,0.)))
        reversed_triangles=tuple(x+8 for i in range(0,len(FACES),3) for x in (FACES[i],FACES[i+2],FACES[i+1]))
        m=measure(with_primitive(p,positions=v,indices=(*FACES,*reversed_triangles)))
        self.assertEqual((m.components,m.signed_volume,m.absolute_component_signed_volume_sum),(2,0.,48.))
        self.assertEqual(m.volume_status,'observed_signed_only')

    def test_singular_transform_and_unused_position(self):
        unused=measure(parsed_fixture((*box(),(1e5,1e5,1e5)),FACES))
        self.assertEqual((unused.vertex_count,unused.referenced_vertices,unused.extents),(9,8,(2.,3.,4.)))
        p=self.base();ins=p.instances[0]
        singular=measure(replace(p,instances=(replace(ins,world_matrix=matrix((1.,1.,0.))),)))
        self.assertEqual(singular.instances[0].determinant_sign,None)
        self.assertGreater(singular.degenerate_faces,0)
        self.assertIsNone(singular.signed_volume)

    def test_malformed_typed_parser_geometry_fail_closed(self):
        p=self.base();ins=p.instances[0]
        cases=(with_primitive(p,indices=(0,1,99)),with_primitive(p,indices=(True,1,2)),
               with_primitive(p,indices=(0,1)),with_primitive(p,positions=((float('nan'),0.,0.),*box()[1:])),
               with_primitive(p,positions=((0,0.,0.),*box()[1:])),
               replace(p,instances=(replace(ins,world_matrix=(*IDENTITY[:-1],0.)),)),
               replace(p,instances=(replace(ins,world_matrix=(*IDENTITY[:-1],True)),)),
               replace(p,instances=(ins,ins)),replace(p,sha256='x'*64),replace(p,byte_length=True),
               replace(p,instances=()),replace(p,scene_index=128),
               replace(p,instances=(replace(ins,node_index=128),)), {'status':'valid'})
        for case in cases:
            with self.subTest(case=type(case).__name__):
                m=measure(case);self.assertEqual((m.status,m.summary,m.instances),('invalid',None,()))
        unsupported=measure(replace(p,status='unsupported'))
        self.assertEqual((unsupported.status,unsupported.summary),('unknown',None))

    def test_budget_caps_and_bounded_clock(self):
        p=self.base();ins=p.instances[0]
        two=replace(p,instances=(ins,replace(ins,node_index=2)))
        for data,l,reason in ((p,Limits(max_vertices=7),'vertex_budget'),(p,Limits(max_triangles=11),'triangle_budget'),
                              (two,Limits(max_instances=1),'instance_budget'),(two,Limits(max_primitives=1),'primitive_budget'),
                              (two,Limits(max_vertices=12),'vertex_budget')):
            m=measure(data,limits=l);self.assertEqual((m.status,m.reason,m.summary),('unknown',reason,None))
        self.assertEqual(measure(p,limits=Limits(max_triangles=100001)).status,'invalid')
        self.assertEqual(measure(p,limits=Limits(max_seconds=math.inf)).status,'invalid')
        with patch('geometry_gate.metrics.time.monotonic',side_effect=(1.,7.)):
            m=measure(p);self.assertEqual((m.status,m.reason,m.summary),('unknown','time_budget',None))
        # A huge but typed position after world transformation exceeds range.
        bounded=measure(replace(p,instances=(replace(ins,world_matrix=matrix((1e15,1.,1.))),)))
        self.assertEqual((bounded.status,bounded.reason,bounded.summary),('unknown','world_coordinate_bound',None))

    def test_stress_many_benign_boxes(self):
        p=self.base();vertices=[];inds=[]
        n=1000
        for i in range(n):
            vertices.extend(box(origin=(i*5.,0.,0.)))
            inds.extend(j+8*i for j in FACES)
        m=measure(with_primitive(p,positions=tuple(vertices),indices=tuple(inds)))
        self.assertEqual((m.status,m.components,m.triangle_count,m.signed_volume),('measured',n,12*n,24.*n))


if __name__=='__main__':
    unittest.main()
