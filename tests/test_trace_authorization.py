import base64,json
from datetime import timedelta
import pytest
from trustgraph.app import App
from trustgraph.common import Error,timestamp
from advanced_inputs import internal_topology, put
from conftest import AT


def raw(rows):return ('\n'.join(json.dumps(row) for row in rows)+'\n').encode()


def test_full_trace_gate_checks_global_policy_not_just_local_edge(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='extra-read',source='alice',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        app.set_policy(dict(version=1,capability_boundaries=[dict(id='reader-only',actors=['alice'],targets=['reader'],scopes=['read'])]),0)
        rows=[dict(id=str(i),time=AT,edge='read-call',source='alice',target='reader',scope='read') for i in range(3)]
        source=app.trace(s,raw(rows),'actual-test.jsonl');assert source['payload']['decision']=='PASS'
        p=app.trace_gate(source['id'])['payload']
        assert p['decision']=='BLOCK' and len(p['contexts'])==1 and p['newly_blocked']==['0','1','2']
        assert all('GRAPH_GATE' in row['reasons'] and row['local_decision']=='ALLOW' for row in p['events'])
        assert app.store.count('analysis')==1 and app._gpu is None
        assert app.bundle_check(app.evidence_bundle([app.trace_gate(source['id'])['id']])['id'])['valid']
    finally:app.close()


def test_causal_parent_full_policy_denial_propagates_into_later_allowed_context(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges']=[edge for edge in t['edges'] if edge['id']!='send-call']
        t['edges'] += [dict(id='delegate',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='bob-read',source='bob',target='reader',kind='INVOKES',scopes=['read']),dict(id='future-required',source='alice',target='sender',kind='INVOKES',scopes=['send'],not_before='2026-12-25T12:01:00Z')];s=put(app,t)
        app.set_policy(dict(version=1,required_paths=[['alice','sender']]),0)
        rows=[dict(id='parent',session='actual-session',time=AT,edge='delegate',source='alice',target='bob',scope='read'),dict(id='child',session='actual-session',time='2026-12-25T12:02:00Z',edge='bob-read',source='bob',target='reader',scope='read',caused_by='parent')]
        source=app.causal_trace(s,base64.b64encode(raw(rows)).decode(),'causal-claims.jsonl');assert source['payload']['decision']=='PASS'
        p=app.trace_gate(source['id'])['payload'];events={row['id']:row for row in p['events']}
        assert len(p['contexts'])==2 and [row['graph_gate'] for row in p['contexts']]==['BLOCK','PASS']
        assert events['parent']['decision']==events['child']['decision']=='DENY'
        assert 'CAUSAL_PARENT_GATE' in events['child']['reasons'] and events['child']['local_decision']=='ALLOW'
    finally:app.close()


def test_full_trace_gate_refuses_excess_contexts_before_partial_work(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());rows=[dict(id=str(i),time=(timestamp(AT)+timedelta(seconds=i)).isoformat(),edge='read-call',source='alice',target='reader',scope='read') for i in range(17)]
        source=app.trace(s,raw(rows),'many-contexts.jsonl')
        with pytest.raises(Error,match='16 distinct'):app.trace_gate(source['id'])
        assert app.store.count('trace_replay')==app.store.count('analysis')==app.store.count('trace_authorization')==0
    finally:app.close()


def test_full_trace_gate_missing_required_model_is_explicitly_unavailable(tmp_path):
    app=App(tmp_path/'state',manifest=tmp_path/'not-configured.json')
    try:
        s=put(app,internal_topology());source=app.trace(s,raw([dict(id='actual',time=AT,edge='read-call',source='alice',target='reader',scope='read')]),'actual-test.jsonl')
        app.set_policy(dict(version=1,require_gpu=True),0)
        p=app.trace_gate(source['id'])['payload']
        assert p['decision']=='BLOCK' and p['events'][0]['decision']=='DENY'
        analysis=app.report(p['contexts'][0]['analysis'])
        assert analysis['payload']['review']['status']=='UNAVAILABLE' and app.gpu.process is None
    finally:app.close()


def test_full_trace_gate_requires_actor_identity_for_tool_initiated_observation(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='tool-read',source='reader',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        source=app.trace(s,raw([dict(id='tool-event',time=AT,edge='tool-read',source='reader',target='vault',scope='read')]),'tool-claims.jsonl')
        assert source['payload']['decision']=='PASS'
        p=app.trace_gate(source['id'])['payload']
        assert p['decision']=='BLOCK' and 'SOURCE_KIND' in p['events'][0]['reasons']
    finally:app.close()


def test_full_trace_gate_never_authorizes_recorded_wildcard_requests(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology())
        source=app.trace(s,raw([dict(id='wildcard',time=AT,edge='read-call',source='alice',target='reader',scope='*')]),'wildcard-claim.jsonl')
        p=app.trace_gate(source['id'])['payload']
        assert p['decision']=='BLOCK' and {'CONCRETE_SCOPE','LOCAL_TRACE_DENIAL'}<=set(p['events'][0]['reasons'])
        assert p['events'][0]['witness'] is None
    finally:app.close()
