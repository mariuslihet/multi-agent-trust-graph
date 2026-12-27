import base64,copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology, put
from conftest import AT


def raw(rows):return ('\n'.join(json.dumps(row) for row in rows)+'\n').encode()


@pytest.mark.parametrize('causal',[False,True])
def test_actual_observations_replay_without_executing_external_actions(tmp_path,causal):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();s=put(app,t)
        rows=[dict(id='read-event',time=AT,edge='read-call',source='alice',target='reader',scope='read',outcome='allowed')]
        if causal:rows[0].update(session='actual-session',caused_by=None)
        original=app.causal_trace(s,base64.b64encode(raw(rows)).decode(),'actual-test.jsonl') if causal else app.trace(s,raw(rows),'actual-test.jsonl')
        t['edges'][0]['expires_at']=AT;candidate=put(app,t)
        p=app.trace_replay(original['id'],candidate)['payload']
        assert p['decision']=='BLOCK' and p['changed'][0]['before']=='ALLOW' and p['changed'][0]['after']=='DENY'
        replayed=app.report(p['replayed_report']);event=replayed['payload']['events'][0]
        assert p['materialized_source_sha256']==replayed['payload']['source_sha256'] and not p['policy_changed']
        assert event['evaluation']==original['payload']['events'][0]['evaluation'] and event['declared_outcome']=='allowed'
        assert 'INACTIVE_EDGE' in event['reasons'] and original['payload']['events'][0]['decision']=='ALLOW'
        compared=app.trace_diff(original['id'],replayed['id'])['payload']
        assert compared['changed'][0]['event']=='read-event' and 'decision' in compared['changed'][0]['fields']
        assert app.bundle_check(app.evidence_bundle([app.trace_replay(original['id'],candidate)['id']])['id'])['valid']
    finally:app.close()


def test_trace_diff_ignores_line_order_but_reports_actual_claim_changes(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());rows=[dict(id=str(i),time=AT,edge='read-call',source='alice',target='reader',scope='read') for i in range(2)]
        a=app.trace(s,raw(rows),'a.jsonl');b=app.trace(s,raw(list(reversed(rows))),'b.jsonl')
        p=app.trace_diff(a['id'],b['id'])['payload'];assert not p['changed'] and not p['added'] and not p['removed']
        rows[0]['outcome']='denied';c=app.trace(s,raw(rows[:1]),'c.jsonl')
        p=app.trace_diff(a['id'],c['id'])['payload'];assert p['removed']==['1'] and p['changed'][0]['fields']==['declared_outcome']
    finally:app.close()


def test_session_audit_retains_real_sessions_and_deduplicates_observations(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'] += [dict(id='alice-read',source='alice',target='vault',kind='READS',scopes=['read']),dict(id='bob-read',source='bob',target='vault',kind='READS',scopes=['read'])];s=put(app,t)
        rows=[dict(id='one',session='first',time=AT,edge='alice-read',source='alice',target='vault',scope='read'),dict(id='two',session='second',time=AT,edge='alice-read',source='alice',target='vault',scope='read'),dict(id='three',session='second',time=AT,edge='bob-read',source='bob',target='vault',scope='read')]
        a=app.causal_trace(s,base64.b64encode(raw(rows)).decode(),'sessions-a.jsonl');b=app.causal_trace(s,base64.b64encode(raw(rows)).decode(),'sessions-b.jsonl')
        p=app.session_audit(s,[a['id'],b['id']],at=AT)['payload']
        assert p['unique_events']==3 and len(p['sessions'])==2
        assert p['reused_actors'][0]['node']=='alice' and p['shared_resources'][0]['node']=='vault'
        assert p['shared_resources'][0]['sessions']==['first','second']
        assert len(p['source_checks'])==2 and all(len(row['reports'])==2 for row in p['event_sources'])
        rows[0]['scope']='send';conflict=app.causal_trace(s,base64.b64encode(raw(rows)).decode(),'conflicting.jsonl')
        with pytest.raises(Error,match='Conflicting'):app.session_audit(s,[a['id'],conflict['id']],at=AT)
        plain=app.trace(s,raw([{k:v for k,v in row.items() if k!='session'} for row in rows]),'unscoped.jsonl')
        with pytest.raises(Error,match='explicit session'):app.session_audit(s,[plain['id']],at=AT)
    finally:app.close()
