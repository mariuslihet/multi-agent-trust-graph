import base64,copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from conftest import AT

def put(app,value):return app.ingest(raw=json.dumps(value).encode(),filename='declared-causal-test.json')['id']
def encode(rows):return base64.b64encode(('\n'.join(json.dumps(r) for r in rows)+'\n').encode()).decode()
def event(i,edge,source,target,scope='read',parent=None,session='actual-test-session',time=AT):return dict(id=i,session=session,time=time,edge=edge,source=source,target=target,scope=scope,caused_by=parent,outcome='allowed')

def test_batch_access_has_one_actual_graph_gate_and_distinct_scope_decisions(tmp_path):
    t=dict(version=1,name='Explicit internal access test',zones=[dict(id='internal',tier=2)],nodes=[dict(id='caller',kind='agent',zone='internal',scopes=['read']),dict(id='tool',kind='tool',zone='internal',scopes=['read'])],edges=[dict(id='invoke',source='caller',target='tool',kind='INVOKES',scopes=['read'])])
    app=App(tmp_path/'state')
    try:
        s=put(app,t);r=app.access_batch(s,[dict(id='actual-read',source='caller',target='tool',scope='read'),dict(id='actual-denial',source='caller',target='tool',scope='delete')],at=AT)
        assert [x['decision'] for x in r['payload']['requests']]==['ALLOW','DENY'] and app.store.count('analysis')==1
        assert r['payload']['metrics']==dict(requests=2,allowed=1,denied=1) and app.report(r['id'])==r and app._gpu is None
        with pytest.raises(Error):app.access_batch(s,[dict(id='wild',source='caller',target='tool',scope='*')],at=AT)
    finally:app.close()

def test_causal_handoff_scope_and_parent_denial_propagate(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);rows=[event('first','delegate','entry','worker'),event('second','invoke','worker','admin','admin','first')]
        r=app.causal_trace(s,encode(rows),'declared-actual-events.jsonl');p=r['payload']
        assert p['events'][0]['decision']=='ALLOW' and 'HANDOFF_SCOPE_ESCALATION' in p['events'][1]['reasons'] and p['events'][1]['depth']==1
        assert p['decision']=='BLOCK' and app.report(r['id'])==r
        rows[0]['outcome']='denied';rows[1]['scope']='read';r=app.causal_trace(s,encode(rows),'declared-denied-events.jsonl')
        assert 'PARENT_DENIED' in r['payload']['events'][1]['reasons']
    finally:app.close()

@pytest.mark.parametrize('change,reason',[(lambda r:r[1].update(caused_by='absent'),'MISSING_PARENT'),(lambda r:r[1].update(session='different'),'CROSS_SESSION_PARENT'),(lambda r:r[1].update(source='entry'),'CAUSAL_DISCONTINUITY'),(lambda r:r[1].update(time='2026-12-24T12:00:00Z'),'CAUSAL_TIME_REVERSED'),(lambda r:r[0].update(caused_by='second'),'CAUSAL_CYCLE')])
def test_actual_causal_inconsistencies_are_not_invented_as_valid(topology_value,tmp_path,change,reason):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);rows=[event('first','delegate','entry','worker'),event('second','read','worker','records',parent='first')];change(rows)
        r=app.causal_trace(s,encode(rows),'declared-security-events.jsonl')['payload']
        assert any(reason in row['reasons'] for row in r['events']) and r['decision']=='BLOCK'
    finally:app.close()

def test_usage_deduplicates_actual_event_ids_and_preserves_fractional_time(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);rows=[dict(id='fraction',time='2026-12-25T12:00:00.100000Z',edge='read',source='worker',target='records',scope='read'),dict(id='exact',time=AT,edge='read',source='worker',target='records',scope='read')]
        raw=('\n'.join(json.dumps(r) for r in rows)+'\n').encode();first=app.trace(s,raw,'actual-test-events.jsonl');second=app.trace(s,raw,'same-actual-test-events.jsonl')
        r=app.usage_inventory(s,[first['id'],second['id']]);p=r['payload'];edge=next(x for x in p['edges'] if x['edge']=='read')
        assert p['unique_events']==2 and edge['events']==2 and p['coverage_start']==AT and p['coverage_end'].endswith('.100000Z') and edge['observed_allowed_scopes']==['read']
        assert 'invoke' in p['unobserved_edges'] and app.report(r['id'])==r
        rows[0]['scope']='admin';conflict=app.trace(s,('\n'.join(json.dumps(r) for r in rows)+'\n').encode(),'conflicting-test-events.jsonl')
        with pytest.raises(Error,match='Conflicting'):app.usage_inventory(s,[first['id'],conflict['id']])
    finally:app.close()

def test_usage_reconciles_supplied_outcomes_without_claiming_runtime_execution(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value)
        rows=[
            dict(id='matches-allow',time=AT,edge='read',source='worker',target='records',scope='read',outcome='allowed'),
            dict(id='claimed-block',time=AT,edge='read',source='worker',target='records',scope='read',outcome='denied'),
            dict(id='claimed-bypass',time=AT,edge='read',source='worker',target='records',scope='delete',outcome='allowed'),
            dict(id='only-attempt',time=AT,edge='read',source='worker',target='records',scope='read'),
            dict(id='unknown-edge',time=AT,edge='unmodeled',source='worker',target='records',scope='read',outcome='allowed')]
        raw=('\n'.join(json.dumps(r) for r in rows)+'\n').encode()
        first=app.trace(s,raw,'declared-outcome-test.jsonl');second=app.trace(s,raw,'same-declared-outcome-test.jsonl')
        p=app.usage_inventory(s,[first['id'],second['id']])['payload']
        edge=next(r for r in p['edges'] if r['edge']=='read')
        assert p['unique_events']==5 and edge['events']==4
        assert edge['allowed']==3 and edge['denied']==1
        assert edge['reported_outcomes']==dict(attempted=1,allowed=2,denied=1)
        assert {r['event'] for r in p['outcome_disagreements']}=={'claimed-block','claimed-bypass','unknown-edge'}
        assert p['unmodeled_events']==[dict(event='unknown-edge',edge='unmodeled')]
        assert app._gpu is None and app.store.integrity()['valid']
    finally:app.close()
