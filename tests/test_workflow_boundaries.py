import base64,copy,json,threading
from datetime import timedelta
import pytest
from trustgraph.app import App
from trustgraph.common import Error,timestamp
from conftest import AT

def put(app,value):return app.ingest(raw=json.dumps(value).encode(),filename='declared-boundary-test.json')['id']

def test_sweep_refuses_unmarked_interval_truncation(topology_value,tmp_path):
    t=topology_value;t['edges']=[]
    for i in range(66):t['edges'].append(dict(id='future'+str(i),source='entry',target='worker',kind='DELEGATES_TO',not_before=(timestamp(AT)+timedelta(seconds=i+1)).isoformat()))
    app=App(tmp_path/'state')
    try:
        s=put(app,t)
        with pytest.raises(Error,match='64 exact'):app.temporal_sweep(s,AT,(timestamp(AT)+timedelta(seconds=100)).isoformat())
        assert app.store.count('temporal_sweep')==0
    finally:app.close()

def test_temporal_and_scenario_reports_never_fake_required_ai_review(tmp_path):
    t=dict(version=1,name='Declared internal condition test',zones=[dict(id='internal',tier=2)],nodes=[dict(id='agent',kind='agent',zone='internal')],edges=[])
    app=App(tmp_path/'state')
    try:
        s=put(app,t);app.set_policy(dict(version=1,require_gpu=True),0)
        report=app.scenario_matrix(s,[dict(id='actual-context')],at=AT)['payload'];row=report['cases'][0]
        assert row['deterministic_decision']=='PASS' and row['decision']=='BLOCK' and row['review_status']=='NOT_PERFORMED' and report['decision']=='BLOCK' and app._gpu is None
    finally:app.close()

def test_incomplete_or_irrevocable_containment_cannot_publish(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        topology_value['edges'][0]['revocable']=False;topology_value['edges'][1]['revocable']=False;s=put(app,topology_value)
        p=app.containment_plan(s,[dict(source='entry',target='admin',scope='admin')],at=AT)
        assert not p['payload']['solution']['feasible'] and not p['payload']['applicable']
        with pytest.raises(Error):app.workflow_apply(p['id'],p['payload']['plan_sha256'])
    finally:app.close()

def test_all_plan_sources_are_rechecked_before_publication(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        a=put(app,topology_value);b=put(app,topology_value);plan=app.composition_plan([a,b],'Actual union',at=AT)
        row=app.store.db.execute('SELECT body FROM records WHERE id=?',(b,)).fetchone()[0]
        with app.store.db:app.store.db.execute('UPDATE records SET body=? WHERE id=?',('{}',b))
        with pytest.raises(Error):app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        with app.store.db:app.store.db.execute('UPDATE records SET body=? WHERE id=?',(row,b))
        assert app.store.count('snapshot')==2
    finally:app.close()

def test_causal_forward_references_and_actual_depth_limit(topology_value,tmp_path):
    topology_value['nodes'][1]['scopes']=['read'];topology_value['edges'].append(dict(id='return',source='worker',target='entry',kind='DELEGATES_TO',scopes=['read']))
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);rows=[]
        for i in range(7):
            even=i%2==0;rows.append(dict(id='event'+str(i),session='session',time=AT,edge='delegate' if even else 'return',source='entry' if even else 'worker',target='worker' if even else 'entry',scope='read',caused_by='event'+str(i-1) if i else None))
        raw=('\n'.join(json.dumps(r) for r in reversed(rows))+'\n').encode();r=app.causal_trace(s,base64.b64encode(raw).decode(),'actual-forward-reference-test.jsonl')['payload']
        assert next(row for row in r['events'] if row['id']=='event0')['decision']=='ALLOW'
        assert any('HANDOFF_DEPTH' in row['reasons'] for row in r['events']) and r['decision']=='BLOCK'
        ordered=sorted(r['events'],key=lambda x:x['id'])
        assert [x['handoff_hops'] for x in ordered]==list(range(1,8))
        assert all(x['decision']=='ALLOW' for x in ordered[:4]) and 'HANDOFF_DEPTH' in ordered[4]['reasons']
    finally:app.close()

def test_cancelled_workflow_never_publishes_or_partially_commits(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id'];plan=app.quarantine_plan(s,['worker'],at=AT);event=threading.Event();event.set()
        with pytest.raises(Error):app.workflow_apply(plan['id'],plan['payload']['plan_sha256'],cancel_event=event)
        assert app.store.count('snapshot')==1
    finally:app.close()

@pytest.mark.parametrize('which',['attenuation','quarantine','contract'])
def test_invalid_core_requests_never_persist_fake_results(source_file,tmp_path,which):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id']
        with pytest.raises(Error):
            if which=='attenuation':app.attenuation_plan(s,[dict(edge='unknown',scopes=[])],at=AT)
            elif which=='quarantine':app.quarantine_plan(s,['unknown'],at=AT)
            else:app.contract_create(s,dict(version=1,assertions=[]),'Invalid contract')
        assert app.store.count('snapshot')==1 and not app.store.count('graph_contract')
    finally:app.close()

@pytest.mark.parametrize('bad',[False,0,'',{}])
@pytest.mark.parametrize('operation',['containment','attenuation','quarantine','composition'])
def test_falsey_malformed_preservation_and_conflict_inputs_fail_closed(source_file,tmp_path,bad,operation):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id'];other=app.ingest(source_file)['id']
        with pytest.raises(Error):
            if operation=='containment':app.containment_plan(s,[dict(source='entry',target='admin')],required=bad,at=AT)
            elif operation=='attenuation':app.attenuation_plan(s,[dict(edge='delegate',scopes=['read'])],required=bad,at=AT)
            elif operation=='quarantine':app.quarantine_plan(s,['worker'],required=bad,at=AT)
            else:app.composition_plan([s,other],'Declared invalid-conflict test',resolutions=bad,at=AT)
        assert all(app.store.count(kind)==0 for kind in ['containment_plan','attenuation_plan','quarantine_plan','composition_plan'])
        assert app.store.integrity()['valid']
    finally:app.close()
