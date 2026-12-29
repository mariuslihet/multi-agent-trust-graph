import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put


def event(identifier,second,**extra):return dict(id=identifier,time=f'2026-12-25T12:00:{second:02d}Z',edge='read-call',source='alice',target='reader',scope='read',outcome='allowed',**extra)
def trace(app,snapshot,rows,causal=False):
    raw=('\n'.join(json.dumps(row) for row in rows)+'\n').encode()
    return app.causal_trace(snapshot,__import__('base64').b64encode(raw).decode(),'actual-declared-test.jsonl') if causal else app.trace(snapshot,raw,'actual-declared-test.jsonl')
def definition(rules):return dict(version=1,rules=rules)


def test_actual_event_rules_count_assertions_precedence_and_zero_allowance(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());rows=[event('prior',0,session='s1',approvals=['reviewed'],context=dict(environment='prod')),event('later',5,session='s1',approvals=['reviewed'],context=dict(environment='prod'))]
        t=trace(app,s,rows,True);select=dict(basis='reported_allowed',edge='read-call')
        rules=[dict(id='count',kind='count',selector=select,minimum=2,maximum=2,group_by='session'),dict(id='approval',kind='require_approval',selector=select,approval='reviewed'),dict(id='context',kind='require_context',selector=select,context=dict(environment='prod')),
            dict(id='before',kind='preceded_by',selector=dict(select,session='s1'),prior=select,same_session=True,max_age_seconds=10,min_matches=2)]
        contract=app.event_contract_create(definition(rules),'Actual supplied evidence requirements');result=app.event_contract_run(s,contract['id'],[t['id']])
        assert result['payload']['decision']=='BLOCK' and result['payload']['rules'][-1]['violation_examples']==[dict(reason='NO_STRICTLY_PRIOR_EVENT',event='prior')]
        clean=app.event_contract_create(definition(rules[:3]),'Passing supplied assertions');assert app.event_contract_run(s,clean['id'],[t['id']])['payload']['decision']=='PASS'
        zero=app.event_contract_create(definition([dict(id='none',kind='count',selector=dict(basis='modeled_allowed',edge='send-call'),maximum=0)]),'Explicit zero matching grants')
        assert app.event_contract_run(s,zero['id'],[t['id']])['payload']['decision']=='PASS'
        suite=app.event_contract_suite(clean['id'],[dict(id='selected',snapshot=s,reports=[t['id']])]);assert suite['payload']['decision']=='PASS'
        assert app.bundle_check(app.evidence_bundle([suite['id']])['id'])['valid']
    finally:app.close()


def test_event_windows_preserve_claims_and_detect_conflicts_without_selecting_truth(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());t=trace(app,s,[event('start',0),event('inside',5),event('end',10)])
        window=app.trace_window(s,[t['id']],'2026-12-25T12:00:00Z','2026-12-25T12:00:10Z');assert [r['id'] for r in window['payload']['events']]==['start','inside']
        timeline=app.event_timeline(s,[t['id'],window['id']]);assert timeline['payload']['events']==3 and timeline['payload']['groups'][0]['session_unknown']
        assert app.evidence_conflicts(s,[t['id'],window['id']])['payload']['decision']=='PASS'
        altered=trace(app,s,[event('inside',6)]);conflict=app.evidence_conflicts(s,[t['id'],altered['id']])
        assert conflict['payload']['decision']=='BLOCK' and conflict['payload']['conflicts'][0]['event']=='inside'
        with pytest.raises(Error,match='Conflicting'):app.event_timeline(s,[t['id'],altered['id']])
        assert app.bundle_check(app.evidence_bundle([window['id'],conflict['id']])['id'])['valid']
    finally:app.close()


def test_same_time_is_not_precedence_and_unknown_sessions_do_not_pass_session_quotas(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());t=trace(app,s,[event('one',0),event('two',0)])
        contract=app.event_contract_create(definition([dict(id='quota',kind='count',selector=dict(basis='all'),maximum=10,group_by='session'),dict(id='ordered',kind='preceded_by',selector=dict(basis='all'),prior=dict(basis='all'),same_session=False)]),'Unknown session and tied time')
        result=app.event_contract_run(s,contract['id'],[t['id']])['payload'];assert all(not row['passed'] for row in result['rules'])
        assert result['rules'][0]['violation_examples'][0]['reason']=='SESSION_UNKNOWN'
        assert result['rules'][1]['violation_count']==2
        timeline=app.event_timeline(s,[t['id']],'source');assert timeline['payload']['groups'][0]['events'][1]['tied_with_previous']
    finally:app.close()


def test_event_assertions_distinguish_reported_and_original_modeled_allowance(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0]['approval']='required';s=put(app,t);observations=trace(app,s,[event('reported',0)])
        rule=dict(id='must-assert',kind='require_approval',selector=dict(basis='reported_allowed'),approval='required')
        contract=app.event_contract_create(definition([rule]),'Actual conflicting reported claim');result=app.event_contract_run(s,contract['id'],[observations['id']])
        assert result['payload']['rules'][0]['violation_examples'][0]['reason']=='APPROVAL_ASSERTION_MISSING'
        unknown=app.event_contract_create(definition([dict(rule,selector=dict(basis='all',edge='absent'))]),'Invalid actual topology reference')
        with pytest.raises(Error,match='unknown'):app.event_contract_run(s,unknown['id'],[observations['id']])
    finally:app.close()
