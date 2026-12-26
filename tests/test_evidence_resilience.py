import copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error,sha
from trustgraph.evidence import verify
from conftest import AT

def put(app,value):return app.ingest(raw=json.dumps(value).encode(),filename='declared-evidence-test.json')['id']

def test_actual_bundle_closure_and_offline_source_verification(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);plan=app.quarantine_plan(s,['worker'],at=AT);child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256']);report=app.analysis(child['id'],at=AT)
        bundle=app.evidence_bundle([report['id']]);r=app.bundle_check(bundle['id'])
        assert r['valid'] and r['records_verified']==4 and r['sources_verified']==1 and not r['independently_anchored']
        assert verify(bundle,bundle['payload']['audit_head'])['independently_anchored']
        raw,_=app.export(bundle['id'],'json');assert verify(json.loads(raw))['records_verified']==4
        assert {record['id'] for record in bundle['payload']['records']}=={s,plan['id'],child['id'],report['id']}
        (tmp_path/'actual-bundle.json').write_bytes(raw)
    finally:app.close()

@pytest.mark.parametrize('which',['body','audit','source','dependency','root','head','receipt'])
def test_actual_bundle_tampering_is_rejected(topology_value,tmp_path,which):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);report=app.analysis(s,at=AT);v=copy.deepcopy(app.evidence_bundle([report['id']])['payload'])
        if which=='body':v['records'][0]['payload']['changed']=True
        elif which=='audit':v['audit'][0]['body']['data']['changed']=True
        elif which=='source':v['source_bytes'][s]='e30='
        elif which=='dependency':v['records']=[r for r in v['records'] if r['id']!=s]
        elif which=='root':v['roots']=['0'*32]
        elif which=='head':v['audit_head']='0'*64
        else:v['records'][0]['receipt']['seq']=99999
        with pytest.raises(Error):verify(v)
    finally:app.close()

def test_bundle_anchor_is_optional_but_never_inferred(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);bundle=app.evidence_bundle([s])
        with pytest.raises(Error,match='supplied audit head'):app.bundle_check(bundle['id'],'0'*64)
        with pytest.raises(Error,match='Nested'):app.evidence_bundle([bundle['id']])
    finally:app.close()

def test_resilience_counts_original_edges_in_parallel_routes(topology_value,tmp_path):
    topology_value['edges'].append(dict(id='parallel',source='entry',target='worker',kind='DELEGATES_TO'))
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);routes=[dict(source='entry',target='worker',mode='delegation')]
        r=app.resilience_audit(s,routes,minimum_paths=2,at=AT)['payload'];assert r['passed'] and r['routes'][0]['minimum_independent_edge_routes']==2
        r=app.resilience_audit(s,[dict(source='entry',target='admin')],minimum_paths=2,at=AT)['payload']
        assert not r['passed'] and r['routes'][0]['minimum_independent_edge_routes']==1 and r['routes'][0]['mandatory_interior_nodes']==['worker']
    finally:app.close()
