import copy,itertools,json,threading
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology, put, request
from conftest import AT


def test_control_plan_can_only_narrow_and_never_grants_assertions(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology())
        changes=[dict(edge='read-call',approval='operator-review',context=dict(environment='production'))]
        blocked=app.control_plan(s,changes,required=[dict(source='alice',target='reader')],at=AT)
        assert not blocked['payload']['applicable']
        valid=app.control_plan(s,changes,required=[dict(source='alice',target='reader')],at=AT,approvals=['operator-review'],context=dict(environment='production'))
        child=app.workflow_apply(valid['id'],valid['payload']['plan_sha256'])
        assert app.query(child['id'],'alice','reader',at=AT)['path'] is None
        assert app.query(child['id'],'alice','reader',at=AT,approvals=['operator-review'],context=dict(environment='production'))['path']['edges']==['read-call']
        for change in [dict(edge='read-call',approval=None),dict(edge='read-call',approval='different'),dict(edge='read-call',context=dict(environment='development'))]:
            with pytest.raises(Error):app.control_plan(child['id'],[change],at=AT)
        unchanged=app.control_plan(child['id'],changes,at=AT)
        assert unchanged['payload']['applicable']
    finally:app.close()


def test_assertion_withdrawal_uses_actual_context_and_changes_no_policy(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0].update(approval='reviewed',context=dict(environment='prod'));s=put(app,t)
        app.set_policy(dict(version=1,required_paths=[['alice','reader']]),0);before=app.policy_control()
        p=app.control_impact(s,[dict(kind='approval',id='reviewed'),dict(kind='context',id='environment')],at=AT,approvals=['reviewed'],context=dict(environment='prod'))['payload']
        assert all(row['deactivated_edges']==['read-call'] and row['decision']=='BLOCK' for row in p['withdrawals'])
        assert p['withdrawals'][0]['evaluation']['context']==dict(environment='prod')
        assert p['withdrawals'][1]['evaluation']['approvals']==['reviewed']
        assert app.policy_control()==before and app.snapshot(s)['payload']['topology']['edges'][0]['approval']=='reviewed'
        with pytest.raises(Error):app.control_impact(s,[dict(kind='approval',id='not-asserted')],at=AT)
    finally:app.close()


def test_correlated_failures_find_minimal_breaking_sets_beyond_single_edges(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='parallel-read',source='alice',target='reader',kind='INVOKES',scopes=['read']));s=put(app,t)
        routes=[dict(source='alice',target='reader',scope='read')]
        failures=[dict(kind='edge',id='read-call'),dict(kind='edge',id='parallel-read'),dict(kind='node',id='alice')]
        p=app.failure_sweep(s,routes,failures,max_failures=2,at=AT)['payload']
        assert len(p['cases'])==6 and not p['passed']
        assert {tuple(row['failure_indexes']) for row in p['minimal_breaking_sets']}=={(2,),(0,1)}
        singles=app.failure_sweep(s,routes,failures[:2],max_failures=1,at=AT)['payload']
        assert singles['passed'] and singles['decision']=='PASS'
        assert all(not row['broken_route_indexes'] for row in singles['cases'])
        assert app.store.integrity()['valid']
    finally:app.close()


def test_analysis_verification_reexecutes_actual_stored_policy_after_baseline_changes(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());analysis=app.analysis(s,at=AT)
        app.set_policy(dict(version=1,denied_scopes=['read']),0)
        check=app.analysis_verify(analysis['id'])['payload']
        assert check['passed'] and not check['differences'] and 'findings' in check['compared_fields']
        assert check['policy']==analysis['payload']['policy'] and app.policy_control()['policy']['denied_scopes']==['read']
        assert app._gpu is None
        # A newly stored inconsistent report has an intact receipt but fails semantic re-execution.
        changed=copy.deepcopy(analysis['payload']);changed['metrics']['nodes']+=1
        inconsistent=app.store.put('analysis',changed)
        result=app.analysis_verify(inconsistent['id'])['payload']
        assert not result['passed'] and result['decision']=='BLOCK' and result['differences'][0]['field']=='metrics'
    finally:app.close()

@pytest.mark.parametrize('which',['snapshot_sha256','policy_sha256','removed'])
def test_analysis_verification_checks_bindings_and_refuses_internal_filters(tmp_path,which):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());p=copy.deepcopy(app.analysis(s,at=AT)['payload'])
        if which=='removed':
            p['evaluation']['removed']=['send-call'];record=app.store.put('analysis',p)
            with pytest.raises(Error,match='public evaluation'):app.analysis_verify(record['id'])
        else:
            p[which]='0'*64;record=app.store.put('analysis',p)
            result=app.analysis_verify(record['id'])['payload']
            assert not result['passed'] and which in {row['field'] for row in result['differences']}
    finally:app.close()


@pytest.mark.parametrize('which',['control','impact','failure','verify'])
def test_cancelled_advanced_work_never_creates_a_result(tmp_path,which):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());a=app.analysis(s,at=AT);event=threading.Event();event.set()
        with pytest.raises(Error,match='cancelled'):
            if which=='control':app.control_plan(s,[dict(edge='read-call',approval='reviewed')],at=AT,cancel_event=event)
            elif which=='impact':app.control_impact(s,[dict(kind='approval',id='reviewed')],at=AT,cancel_event=event)
            elif which=='failure':app.failure_sweep(s,[dict(source='alice',target='reader')],[dict(kind='node',id='alice')],at=AT,cancel_event=event)
            else:app.analysis_verify(a['id'],cancel_event=event)
        assert all(app.store.count(kind)==0 for kind in ['control_plan','control_impact','failure_sweep','analysis_verification'])
    finally:app.close()
