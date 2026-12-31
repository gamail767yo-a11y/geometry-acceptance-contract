"""Original benign decorative box/prism GLB fixtures.

No downloads, external read, Blender, generator trust flag or repaired mesh.
All data is invented and deterministic. Intentionally invalid/unsupported
fixtures test fail-closed parsing; they are not claimed standard-valid GLBs.
Analytic expected dimensions/volume constants are independent fixture intent;
runtime acceptance must measure actual selected world triangles.
"""
from __future__ import annotations

from hashlib import sha256
import json
import struct

SCENARIOS=("unchanged","decorative-width-change","scale-1000x","excess-volume",
           "pivot-loss","open-mesh","duplicate-face","degenerate-face","nan-position",
           "index-out-of-range","unsupported-extension","animation","skin","sparse","external-uri")
BASE_DIMS=(0.25,0.5,0.75)
PERMITTED_DIMS=(0.5,0.5,0.75)
BASE_BOX_VOLUME=0.09375
PERMITTED_BOX_VOLUME=0.1875
PRISM_VOLUME=0.046875
PARENT_TRANSLATION=(0.5,0.25,0.125)
CHILD_TRANSLATION=(0.125,0.25,0.25)
WORLD_ORIGIN=tuple(a+b for a,b in zip(PARENT_TRANSLATION,CHILD_TRANSLATION))
FACES=((0,2,1),(0,3,2),(4,5,6),(4,6,7),(0,1,5),(0,5,4),
       (1,2,6),(1,6,5),(2,3,7),(2,7,6),(3,0,4),(3,4,7))
PRISM_FACES=((0,2,1),(3,4,5),(0,1,4),(0,4,3),(1,2,5),(1,5,4),(2,0,3),(2,3,5))

def _box(dims):
    x,y,z=dims
    return [(0,0,0),(x,0,0),(x,y,0),(0,y,0),(0,0,z),(x,0,z),(x,y,z),(0,y,z)]

def _prism(dims):
    x,y,z=dims
    return [(0,0,0),(x,0,0),(0,y,0),(0,0,z),(x,0,z),(0,y,z)]

def canonical_json(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def _glb(doc,blob):
    """Pack fixed own JSON/BIN chunks; no file I/O."""
    json_bytes=canonical_json(doc);json_bytes+=b" "*((-len(json_bytes))%4)
    bin_bytes=bytes(blob)+b"\0"*((-len(blob))%4)
    total=12+8+len(json_bytes)+8+len(bin_bytes)
    return (struct.pack("<4sII",b"glTF",2,total)+struct.pack("<I4s",len(json_bytes),b"JSON")+json_bytes+
            struct.pack("<I4s",len(bin_bytes),b"BIN\0")+bin_bytes)

def own_glb(*,shape="box",dims=BASE_DIMS,variant="valid"):
    """Build one benign decorative static fixture or deliberate negative case.

    No arbitrary geometry inputs: shape, dimensions and variant are closed
    fixture selections. All positive data is original simple box/prism.
    """
    if type(shape) is not str or shape not in ("box","prism") or type(dims) is not tuple or len(dims)!=3 or any(type(x) is not float for x in dims) or dims not in (BASE_DIMS,PERMITTED_DIMS):
        raise ValueError("unknown_decorative_fixture_shape")
    if type(variant) is not str or variant not in ("valid","scale-1000x","pivot-loss","open-mesh","duplicate-face","degenerate-face","nan-position","index-out-of-range","unsupported-extension","animation","skin","sparse","external-uri"):
        raise ValueError("unknown_decorative_fixture_variant")
    verts=_box(dims) if shape=="box" else _prism(dims)
    faces=list(FACES if shape=="box" else PRISM_FACES)
    if variant=="open-mesh":faces=faces[:-2]
    elif variant=="duplicate-face":faces.append(faces[0])
    elif variant=="degenerate-face":faces.append((0,0,1))
    indices=[i for tri in faces for i in tri]
    if variant=="index-out-of-range":indices[0]=len(verts)
    data_verts=list(verts)
    if variant=="nan-position":data_verts[0]=(float("nan"),0,0)
    blob=bytearray()
    views=[];accessors=[]
    def add_view(data,target=None):
        while len(blob)%4:blob.append(0)
        off=len(blob);blob.extend(data)
        view={"buffer":0,"byteOffset":off,"byteLength":len(data)}
        if target is not None:view["target"]=target
        views.append(view);return len(views)-1
    def add_accessor(data,count,component_type,kind,*,target=None,minmax=None):
        view=add_view(data,target)
        a={"bufferView":view,"byteOffset":0,"componentType":component_type,"count":count,"type":kind}
        if minmax is not None:a.update({"min":list(minmax[0]),"max":list(minmax[1])})
        accessors.append(a);return len(accessors)-1
    pos=add_accessor(b"".join(struct.pack("<fff",*v) for v in data_verts),len(verts),5126,"VEC3",
                     target=34962,minmax=((0,0,0),dims))
    idx=add_accessor(struct.pack("<"+"H"*len(indices),*indices),len(indices),5123,"SCALAR",target=34963)
    parent={"children":[1],"translation":list(PARENT_TRANSLATION)}
    child={"mesh":0,"translation":list(CHILD_TRANSLATION)}
    if variant=="scale-1000x":child["scale"]=[1000,1000,1000]
    elif variant=="pivot-loss":
        # Preserve the mesh's world transform exactly, but destroy authored
        # group local origin and move child local translation to compensate.
        parent["translation"]=[0,0,0];child["translation"]=list(WORLD_ORIGIN)
    doc={"asset":{"version":"2.0","generator":"Geometry Acceptance Contract fixture"},
        "scene":0,"scenes":[{"nodes":[0]}],"nodes":[parent,child],
        "meshes":[{"primitives":[{"attributes":{"POSITION":pos},"indices":idx,"mode":4}]}],
        "bufferViews":views,"accessors":accessors,"buffers":[{"byteLength":0}]}
    if variant=="unsupported-extension":
        doc["extensionsUsed"]=["EXT_fixture_unsupported"];doc["extensionsRequired"]=["EXT_fixture_unsupported"]
    elif variant=="animation":
        times=add_accessor(struct.pack("<ff",0,1),2,5126,"SCALAR",minmax=((0,),(1,)))
        output=add_accessor(struct.pack("<ffffff",*CHILD_TRANSLATION,CHILD_TRANSLATION[0]+0.125,*CHILD_TRANSLATION[1:]),2,5126,"VEC3")
        doc["animations"]=[{"channels":[{"sampler":0,"target":{"node":1,"path":"translation"}}],
                            "samplers":[{"input":times,"output":output,"interpolation":"LINEAR"}]}]
    elif variant=="skin":
        # Deliberate unsupported skin declaration, not a working rig.
        doc["skins"]=[{"joints":[0]}];child["skin"]=0
    elif variant=="sparse":
        iv=add_view(b"\x00")
        vv=add_view(struct.pack("<fff",*verts[0]))
        accessors[pos]["sparse"]={"count":1,"indices":{"bufferView":iv,"componentType":5121},
                                   "values":{"bufferView":vv}}
    elif variant=="external-uri":
        # Explicit unsupported URI. Nothing opens or requests this path.
        doc["buffers"][0]["uri"]="decorative-fixture-not-present.bin"
    doc["buffers"][0]["byteLength"]=len(blob)
    return _glb(doc,blob)

def fixture_pair(scenario):
    if type(scenario) is not str or scenario not in SCENARIOS:raise ValueError("unknown_fixture_scenario")
    bshape="prism" if scenario=="excess-volume" else "box"
    baseline=own_glb(shape=bshape)
    if scenario=="decorative-width-change":candidate=own_glb(dims=PERMITTED_DIMS)
    elif scenario in ("unchanged","excess-volume"):candidate=own_glb()
    else:candidate=own_glb(variant=scenario)
    return baseline,candidate

def expected_fixture_intent(scenario):
    """Predeclared analytic fixture intent; not measured geometry."""
    if type(scenario) is not str or scenario not in SCENARIOS:raise ValueError("unknown_fixture_scenario")
    bv=PRISM_VOLUME if scenario=="excess-volume" else BASE_BOX_VOLUME
    return {"baseline_dimensions_m":BASE_DIMS,"baseline_volume_m3":bv,
            "candidate_dimensions_m":PERMITTED_DIMS if scenario=="decorative-width-change" else BASE_DIMS,
            "candidate_volume_m3":PERMITTED_BOX_VOLUME if scenario=="decorative-width-change" else bv,
            "dimension_change_allowed":scenario=="decorative-width-change",
            "mesh_change_allowed":scenario in ("decorative-width-change","excess-volume")}
