"""Original tiny decorative box fixtures; real local parser/metrics/policy."""
from dataclasses import asdict,replace
from hashlib import sha256
import json
import math
import struct
import threading
import unittest
from unittest.mock import patch

from geometry_gate.evidence import (
    EvidenceInputError,EvidenceLedger,MAX_GLTF_BYTES,canonical_bytes,canonical_sha256,load_contract_json,
)
from geometry_gate.glb import parse_glb
from geometry_gate.policy import evaluate_contract,mesh_fingerprint

DIMS=(.25,.5,.75)
FACES=((0,2,1),(0,3,2),(4,5,6),(4,6,7),(0,1,5),(0,5,4),(1,2,6),(1,6,5),(2,3,7),(2,7,6),(3,0,4),(3,4,7))
ALIAS=b'q'*32
BASE_REV='revision-secret-shaped-baseline'
CAND_REV='revision-secret-shaped-candidate'
SCOPE='private-scope-token-shaped'


def box(*,dims=DIMS,variant='valid'):
    """Original decorative closed box, group pivot, deliberate negative variants."""
    x,y,z=dims
    positions=[(0,0,0),(x,0,0),(x,y,0),(0,y,0),(0,0,z),(x,0,z),(x,y,z),(0,y,z)]
    faces=list(FACES)
    if variant=='open':faces=faces[:-2]
    elif variant=='duplicate':faces.append(faces[0])
    elif variant=='nan':positions[0]=(float('nan'),0,0)
    indexes=[i for face in faces for i in face]
    p=b''.join(struct.pack('<fff',*v) for v in positions)
    i=struct.pack('<'+'H'*len(indexes),*indexes)
    blob=p+i
    group={'children':[1],'translation':[.5,.25,.125]}
    child={'mesh':0,'translation':[.125,.25,.25]}
    if variant=='pivot':
        group['translation']=[0,0,0]
        child['translation']=[.625,.5,.375]
    doc={'asset':{'version':'2.0','generator':'decorative evidence fixture'},
         'scene':0,'scenes':[{'nodes':[0]}],'nodes':[group,child],
         'meshes':[{'primitives':[{'attributes':{'POSITION':0},'indices':1,'mode':4}]}],
         'bufferViews':[{'buffer':0,'byteOffset':0,'byteLength':len(p),'target':34962},
                        {'buffer':0,'byteOffset':len(p),'byteLength':len(i),'target':34963}],
         'accessors':[{'bufferView':0,'componentType':5126,'count':len(positions),'type':'VEC3',
                        'min':[0,0,0],'max':list(dims)},
                       {'bufferView':1,'componentType':5123,'count':len(indexes),'type':'SCALAR'}],
         'buffers':[{'byteLength':len(blob)}]}
    if variant=='unsupported':
        doc['extensionsUsed']=['EXT_fixture_unknown'];doc['extensionsRequired']=['EXT_fixture_unknown']
    b=json.dumps(doc,separators=(',',':'),sort_keys=True).encode();b+=b' '*(-len(b)%4)
    blob+=b'\0'*(-len(blob)%4)
    return struct.pack('<4sII',b'glTF',2,12+8+len(b)+8+len(blob))+struct.pack('<I4s',len(b),b'JSON')+b+struct.pack('<I4s',len(blob),b'BIN\0')+blob


def make_contract(a,b,*,bd=DIMS,cd=DIMS,permit_edit=False,base_rev=BASE_REV,cand_rev=CAND_REV):
    def side(blob,dims,rev):
        v=math.prod(dims)
        return {'revision_id':rev,'sha256':sha256(blob).hexdigest(),
                'dimension_bounds_m':[[x,x] for x in dims],'volume_bounds_m3':[v,v]}
    changes=[]
    if permit_edit:
        changes.append({'node_index':1,'baseline_mesh_sha256':mesh_fingerprint(parse_glb(a).instances[0]),
                        'candidate_mesh_sha256':mesh_fingerprint(parse_glb(b).instances[0])})
    return {'schema':'geometry-gate.contract.v1','units':'metres','baseline':side(a,bd,base_rev),
            'candidate':side(b,cd,cand_rev),'tolerance':{'length_m':1e-8,'matrix_abs':1e-9,'volume_m3':1e-9},
            'protected_nodes':[0,1],'allowed_mesh_changes':changes}


def selected(a=None,b=None,c=None,*,time=1000,age=100,scope=SCOPE,**opts):
    a=box() if a is None else a;b=box() if b is None else b
    c=make_contract(a,b) if c is None else c
    arguments={'scope_id':scope,'baseline_revision':c['baseline']['revision_id'],'candidate_revision':c['candidate']['revision_id'],
               'expected_contract_sha256':canonical_sha256(c),'expected_baseline_sha256':sha256(a).hexdigest(),
               'expected_candidate_sha256':sha256(b).hexdigest(),'evaluated_at_ms':time,'max_age_ms':age}
    arguments.update(opts)
    return EvidenceLedger.from_selected(c,a,b,**arguments)


def fill(ledger,now=1001):
    for receipt in ledger.expected_receipts():
        assert ledger.record(receipt,now_ms=now,expected_binding=ledger.private_binding).accepted
    return ledger.inspect(now_ms=now,expected_binding=ledger.private_binding)


def rehash(receipt,**updates):
    row=asdict(receipt);row.update(updates);row.pop('receipt_sha256')
    return type(receipt)(**row,receipt_sha256=canonical_sha256({'schema':'geometry-gate.receipt.v1',**row}))


class EvidenceTests(unittest.TestCase):
    def test_real_decorative_unchanged_exact_receipts(self):
        a=box();b=box();c=make_contract(a,b)
        l=selected(a,b,c)
        self.assertEqual(l.inspect(now_ms=1000).verdict,'HOLD')
        expected=l.expected_receipts()
        self.assertGreater(len(expected),15)
        self.assertEqual(len({r.check_id for r in expected}),len(expected))
        result=fill(l)
        self.assertEqual((result.verdict,result.policy_verdict),('PASS','PASS'))
        self.assertEqual(result.verified_checks,result.required_checks)
        self.assertEqual(result.pass_checks,result.required_checks)
        self.assertFalse(result.source_authenticated);self.assertFalse(result.owner_authenticated)
        self.assertFalse(result.action_authorized);self.assertFalse(result.engineering_certified)
        self.assertEqual(l.private_binding.baseline_glb_sha256,sha256(a).hexdigest())
        self.assertEqual(l.private_binding.contract_sha256,canonical_sha256(c))
        direct=evaluate_contract(c,a,b,baseline_revision=BASE_REV,candidate_revision=CAND_REV)
        self.assertEqual(canonical_sha256(direct),l.private_binding.policy_report_sha256)
        self.assertEqual(l.private_policy_report(),direct)
        self.assertEqual(l.private_binding.baseline_scene_index,0)
        self.assertEqual(l.private_binding.baseline_scene_sha256,l.private_binding.candidate_scene_sha256)
        self.assertEqual(l.private_binding.baseline_metrics_sha256,l.private_binding.candidate_metrics_sha256)
        checks=l.fixture_results(now_ms=1001)
        self.assertEqual(len(checks),len(direct['checks']))
        for x,q in zip(checks,direct['checks']):
            self.assertEqual((x.requirement.rule_id,x.requirement.node_index,x.status),(q['rule_id'],q['node_index'],q['status']))
            self.assertEqual(x.requirement.policy_check_sha256,canonical_sha256(q))
            self.assertTrue(x.receipt_verified)
        self.assertTrue(l.matches_selected(c,a,b,baseline_revision=BASE_REV,candidate_revision=CAND_REV))

    def test_real_explicit_mesh_change_bound_different_scene_and_metrics(self):
        a=box();b=box(dims=(.5,.5,.75));c=make_contract(a,b,cd=(.5,.5,.75),permit_edit=True)
        l=selected(a,b,c)
        self.assertEqual(fill(l).verdict,'PASS')
        self.assertNotEqual(l.private_binding.baseline_metrics_sha256,l.private_binding.candidate_metrics_sha256)
        self.assertNotEqual(l.private_binding.baseline_scene_sha256,l.private_binding.candidate_scene_sha256)
        p=l.public_report(now_ms=1002,alias_key=ALIAS)
        self.assertEqual(p['baseline']['dimensions_m'],list(DIMS))
        self.assertEqual(p['candidate']['dimensions_m'],[.5,.5,.75])
        self.assertAlmostEqual(p['baseline']['volume_m3'],.09375)
        self.assertAlmostEqual(p['candidate']['volume_m3'],.1875)

    def test_real_undeclared_mesh_change_and_pivot_loss_not_pass(self):
        a=box();b=box(dims=(.5,.5,.75));c=make_contract(a,b,cd=(.5,.5,.75))
        r=fill(selected(a,b,c))
        self.assertNotEqual(r.verdict,'PASS')
        self.assertTrue(any(x.requirement.rule_id=='mesh_identity' and x.status=='FAIL' for x in r.checks))
        r=fill(selected(a,box(variant='pivot')))
        self.assertNotEqual(r.verdict,'PASS')
        self.assertTrue(any(x.requirement.rule_id=='pivot_origin' and x.status=='FAIL' for x in r.checks))

    def test_invalid_unsupported_geometry_has_null_not_zero(self):
        a=box()
        for b in (box(variant='unsupported'),box(variant='nan'),b'not a glb',b''):
            with self.subTest(b=b[:8]):
                l=selected(a,b);r=fill(l)
                self.assertEqual(r.verdict,'HOLD')
                p=l.public_report(now_ms=1001,alias_key=ALIAS)
                self.assertIsNone(p['candidate']['dimensions_m'])
                self.assertIsNone(p['candidate']['volume_m3'])
                self.assertIsNone(p['candidate']['topology'])
                self.assertIsNone(l.private_binding.candidate_scene_index)

    def test_real_open_duplicate_volume_not_claimed(self):
        for variant in ('open','duplicate'):
            l=selected(box(),box(variant=variant));r=fill(l)
            self.assertNotEqual(r.verdict,'PASS')
            p=l.public_report(now_ms=1001,alias_key=ALIAS)
            self.assertIsNone(p['candidate']['volume_m3'])
            self.assertEqual(p['candidate']['dimensions_m'],list(DIMS))

    def test_pinned_contract_and_bytes_or_revision_mismatch_rejected(self):
        a=box();b=box();c=make_contract(a,b)
        for opt in ({'expected_contract_sha256':'0'*64},{'expected_baseline_sha256':'0'*64},
                    {'expected_candidate_sha256':'0'*64},{'baseline_revision':'different'},
                    {'candidate_revision':BASE_REV},{'scope_id':'/private/path'},{'evaluated_at_ms':True}):
            with self.subTest(opt=opt):
                with self.assertRaises(EvidenceInputError):selected(a,b,c,**opt)
        with self.assertRaises(EvidenceInputError):selected(a,box(variant='pivot'),c)
        l=selected(a,b,c)
        self.assertFalse(l.matches_selected(c,a,box(variant='pivot'),baseline_revision=BASE_REV,candidate_revision=CAND_REV))

    def test_missing_and_duplicate_receipt_holds_even_prior_pass(self):
        l=selected();expected=l.expected_receipts()
        for r in expected[:-1]:self.assertTrue(l.record(r,now_ms=1001).accepted)
        p=l.inspect(now_ms=1001)
        self.assertEqual(p.verdict,'HOLD');self.assertEqual(p.reason,'missing_receipts')
        self.assertEqual(p.verified_checks,len(expected)-1);self.assertEqual(p.hold_checks,1)
        self.assertTrue(l.record(expected[-1],now_ms=1002).accepted)
        self.assertEqual(l.inspect(now_ms=1002).verdict,'PASS')
        self.assertFalse(l.record(expected[0],now_ms=1002).accepted)
        held=l.inspect(now_ms=1002)
        self.assertEqual(held.verdict,'HOLD');self.assertEqual(held.reason,'receipt_conflict')
        self.assertEqual(held.verified_checks,0);self.assertIsNone(held.receipt_inventory_sha256)

    def test_replay_wrong_attempt_or_changed_receipt_rehashed(self):
        old=selected();previous=old.expected_receipts()[0]
        l=selected();self.assertNotEqual(old.attempt_id,l.attempt_id)
        self.assertFalse(l.record(previous,now_ms=1001).accepted)
        self.assertEqual(l.inspect(now_ms=1001).verdict,'HOLD')
        for attr in ({'status':'FAIL'},{'observed_at_ms':1001},{'rule_sha256':'0'*64},
                     {'baseline_scene_sha256':'0'*64},{'candidate_metrics_sha256':'0'*64},
                     {'binding_sha256':'0'*64},{'node_index':True},{'sequence':True}):
            l=selected();r=l.expected_receipts()[0]
            self.assertFalse(l.record(rehash(r,**attr),now_ms=1001).accepted)
            self.assertEqual(l.inspect(now_ms=1001).reason,'invalid_receipt')

    def test_out_of_order_blocks(self):
        l=selected();self.assertFalse(l.record(l.expected_receipts()[1],now_ms=1001).accepted)
        self.assertEqual(l.inspect(now_ms=1001).reason,'out_of_order')
        self.assertFalse(l.record(l.expected_receipts()[0],now_ms=1002).accepted)

    def test_freshness_exact_boundary_clock_regression_binding(self):
        l=selected(age=10);fill(l)
        self.assertEqual(l.inspect(now_ms=1010).verdict,'PASS')
        self.assertEqual(l.inspect(now_ms=1009).reason,'clock_regression')
        stale=l.inspect(now_ms=1011)
        self.assertEqual(stale.verdict,'HOLD');self.assertEqual(stale.reason,'evidence_stale')
        self.assertEqual(stale.verified_checks,0)
        self.assertIsNone(l.public_report(now_ms=1011,alias_key=ALIAS)['baseline']['dimensions_m'])
        l=selected();fill(l)
        b=replace(l.private_binding,candidate_revision='other')
        self.assertEqual(l.inspect(now_ms=1001,expected_binding=b).reason,'binding_mismatch')
        self.assertEqual(l.inspect(now_ms=1001,expected_binding=l.private_binding).verdict,'PASS')

    def test_concurrent_repeated_receipt_one_accept_then_hold(self):
        l=selected();r=l.expected_receipts()[0];barrier=threading.Barrier(16);results=[]
        def run():
            barrier.wait();results.append(l.record(r,now_ms=1001).accepted)
        th=[threading.Thread(target=run) for _ in range(16)]
        for t in th:t.start()
        for t in th:t.join()
        self.assertEqual(sum(results),1)
        held=l.inspect(now_ms=1001)
        self.assertEqual(held.verdict,'HOLD');self.assertEqual(held.recorded_checks,1)

    def test_privacy_exact_no_paths_ids_hashes_or_raw_geometry(self):
        l=selected();r=fill(l);p=l.public_report(now_ms=1001,alias_key=ALIAS)
        wire=canonical_bytes(p).decode()
        for raw in (SCOPE,BASE_REV,CAND_REV,l.attempt_id,r.binding.binding_sha256,
                    r.binding.baseline_glb_sha256,r.binding.contract_sha256,r.binding.policy_report_sha256,
                    'local_matrix','world_matrix','positions','scene_index','node_index','rule_id'):
            self.assertNotIn(raw,wire)
        self.assertEqual(p['verdict'],'PASS')
        self.assertEqual(p['pass_checks']+p['fail_checks']+p['hold_checks'],p['required_checks'])
        self.assertEqual(len({x['check_alias'] for x in p['checks']}),p['required_checks'])
        other=l.public_report(now_ms=1001,alias_key=b'v'*32)
        self.assertNotEqual(other['scope_alias'],p['scope_alias'])
        l2=selected();fill(l2)
        self.assertNotEqual(l2.public_report(now_ms=1001,alias_key=ALIAS)['attempt_alias'],p['attempt_alias'])
        with self.assertRaises(EvidenceInputError):l.public_report(now_ms=1001,alias_key=b'bad')

    def test_policy_report_copy_tamper_not_mutable(self):
        l=selected()
        raw=l.private_policy_report()
        raw['verdict']='FAIL';raw['checks'].clear();raw['candidate']['dimensions_m']=[9,9,9]
        p=l.public_report(now_ms=1000,alias_key=ALIAS)
        self.assertEqual(p['policy_verdict'],'PASS')
        self.assertGreater(p['required_checks'],0)
        self.assertEqual(p['candidate']['dimensions_m'],list(DIMS))
        self.assertEqual(fill(l).verdict,'PASS')

    def test_independent_inventory_reject_omitted_duplicate_and_fabricated_metric(self):
        a=box();b=box();c=make_contract(a,b)
        base=evaluate_contract(c,a,b,baseline_revision=BASE_REV,candidate_revision=CAND_REV)
        self.assertEqual(base['verdict'],'PASS')
        for kind in ('missing','duplicate','metric','rule','falsepass','tolerance','bounds'):
            raw=json.loads(json.dumps(base))
            if kind=='missing':raw['checks'].pop()
            elif kind=='duplicate':raw['checks'].append(raw['checks'][0])
            elif kind=='metric':raw['candidate']['dimensions_m']=[1,2,3]
            elif kind=='rule':raw['checks'][-1]['rule_id']='invented'
            elif kind=='falsepass':raw['checks'][-1]['status']='HOLD'
            elif kind=='tolerance':raw['tolerance']['length_m']=0.0001
            elif kind=='bounds':raw['candidate']['dimension_bounds_m'][0]=[0,10]
            with patch('geometry_gate.policy.evaluate_contract',return_value=raw):
                with self.assertRaises(EvidenceInputError,msg=kind):selected(a,b,c)

    def test_parser_and_metric_engine_profile_mismatch_rejected(self):
        for name in ('geometry_gate.glb.PARSER_PROFILE','geometry_gate.metrics.METRICS_PROFILE'):
            with patch(name,'other-fixture-engine'):
                with self.assertRaises(EvidenceInputError):selected()
        l=selected()
        self.assertEqual(l.private_binding.metric_engine_profile_id,'indexed-world-measure-v1')
        self.assertEqual(l.private_binding.metric_profile_id,'static-glb-2.0-single-component-signed-v1')

    def test_independent_numeric_rule_cannot_false_pass(self):
        a=box();b=box(dims=(.5,.5,.75));c=make_contract(a,b,permit_edit=True)
        report=evaluate_contract(c,a,b,baseline_revision=BASE_REV,candidate_revision=CAND_REV)
        self.assertNotEqual(report['verdict'],'PASS')
        raw=json.loads(json.dumps(report));raw['verdict']='PASS'
        for row in raw['checks']:row['status']='PASS'
        with patch('geometry_gate.policy.evaluate_contract',return_value=raw):
            with self.assertRaises(EvidenceInputError):selected(a,b,c)

    def test_canonical_strict_raw_json_types_and_limits(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1e999}',b'\xff',b'[]',b'['*3000):
            with self.assertRaises(EvidenceInputError):load_contract_json(raw)
        self.assertEqual(canonical_sha256(load_contract_json(b'{"b":2,"a":1}')),canonical_sha256({'a':1,'b':2}))
        self.assertNotEqual(canonical_sha256({'x':True}),canonical_sha256({'x':1}))
        self.assertNotEqual(canonical_sha256({'x':-0.0}),canonical_sha256({'x':0.0}))
        cycle=[];cycle.append(cycle)
        for v in ({1:'bad'}, {'x':float('inf')}, {'x':10**1000}, {'x':object()}, ('tuple',), cycle,
                  {'x':'a'*4097}, {'x':['z'*4096]*1000}):
            with self.assertRaises(EvidenceInputError):canonical_bytes(v)
        with self.assertRaises(EvidenceInputError):selected(b=bytearray(box()))
        a=box();b=box();c=make_contract(a,b)
        with self.assertRaises(EvidenceInputError):
            EvidenceLedger.from_selected(c,a,b' '* (MAX_GLTF_BYTES+1),scope_id=SCOPE,baseline_revision=BASE_REV,
                candidate_revision=CAND_REV,expected_contract_sha256=canonical_sha256(c),
                expected_baseline_sha256=sha256(a).hexdigest(),expected_candidate_sha256=sha256(b).hexdigest(),
                evaluated_at_ms=1000)


if __name__=='__main__':unittest.main()
