import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put,request
from conftest import AT


def test_actual_unpublished_access_and_contracts_do_not_create_snapshots(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());plan=app.attenuation_plan(s,[dict(edge='read-call',scopes=[])],at=AT)
        contract=app.contract_create(s,dict(version=1,assertions=[dict(id='read-required',source='alice',target='reader',scope='read',reachable=True)]),'Actual route requirement')
        access=app.plan_access(plan['id'],[request()]);checked=app.plan_contract(plan['id'],contract['id'])
        assert access['payload']['decision']==checked['payload']['decision']=='BLOCK' and access['payload']['requests'][0]['decision']=='DENY'
        assert not checked['payload']['passed'] and app.store.count('snapshot')==1
        subset=app.subgraph_plan(s,['alice'],at=AT);removed=app.plan_access(subset['id'],[request()])
        assert removed['payload']['requests'][0]['reasons']==['UNKNOWN_ENDPOINT']
        assert app.bundle_check(app.evidence_bundle([access['id'],checked['id'],removed['id']])['id'])['valid']
    finally:app.close()


def test_plan_scenarios_detect_a_reopened_containment_intention_before_publication(tmp_path):
    app=App(tmp_path/'state')
    try:
        value=internal_topology();value['edges']=[dict(id='first',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='second',source='bob',target='reader',kind='INVOKES',scopes=['read']),dict(id='conditional-direct',source='alice',target='reader',kind='INVOKES',scopes=['read'],approval='later')]
        s=put(app,value);plan=app.node_containment_plan(s,[dict(source='alice',target='reader',scope='read')],[dict(node='bob',cost=1)],at=AT);assert plan['payload']['applicable']
        result=app.plan_scenarios(plan['id'],[dict(id='captured'),dict(id='changed-assertion',approvals=['later'])])['payload']
        assert [row['decision'] for row in result['cases']]==['PASS','BLOCK']
        assert result['cases'][1]['reopened_threats'][0]['witness']['edges']==['conditional-direct'] and app.store.count('snapshot')==1
    finally:app.close()


def test_unpublished_plan_comparison_uses_exact_shared_context_and_actual_topology_changes(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());left=app.attenuation_plan(s,[dict(edge='read-call',scopes=['read'])],at=AT);right=app.attenuation_plan(s,[dict(edge='read-call',scopes=[])],at=AT)
        compared=app.plan_compare(left['id'],right['id'])['payload'];assert compared['changes']['edges']['changed']==['read-call']
        assert compared['decision']=='PASS' and app.store.count('snapshot')==1
        another=app.attenuation_plan(s,[dict(edge='read-call',scopes=[])],at='2026-12-26T12:00:00Z')
        with pytest.raises(Error,match='same actual source'):app.plan_compare(left['id'],another['id'])
    finally:app.close()


def test_stale_source_plans_and_required_unperformed_gpu_reviews_never_pass_prospective_gates(tmp_path):
    app=App(tmp_path/'state',manifest=tmp_path/'not-configured.json')
    try:
        s=put(app,internal_topology());plan=app.attenuation_plan(s,[dict(edge='read-call',scopes=['read'])],at=AT)
        app.set_policy(dict(version=1,require_gpu=True),0)
        actual=app.plan_access(plan['id'],[request()])['payload']
        assert actual['decision']=='BLOCK' and not actual['source_plan_control_current'] and actual['assessment']['review_status']=='NOT_PERFORMED' and app._gpu is None
        assert app.plan_scenarios(plan['id'],[dict(id='selected')])['payload']['decision']=='BLOCK'
        with pytest.raises(Error,match='not null'):app.plan_scenarios(plan['id'],[dict(id='bad',approvals=None)])
    finally:app.close()
