import copy
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from trustgraph.model import policy,DEFAULT_POLICY
from advanced_inputs import internal_topology,put
from conftest import AT


def test_grant_control_requirements_enforce_configured_future_edges_without_fake_witnesses(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0]['not_before']='2027-01-01T00:00:00Z';s=put(app,t)
        rule=dict(id='controlled-invokes',edge_kinds=['INVOKES'],require_approval=True,require_expiry=True,required_context=dict(environment='production'))
        app.set_policy(dict(version=1,edge_requirements=[rule]),0)
        result=app.analysis(s,at=AT)['payload'];findings=[f for f in result['findings'] if f['kind']=='EDGE_REQUIREMENT_MISSING']
        assert len(findings)==2 and all(f['witness'] is None for f in findings) and result['gate_decision']=='BLOCK'
        assert any(f['subject']['edge']=='read-call' for f in findings)
        same=app.edge_requirements_audit(s,[rule],at=AT)['payload'];assert not same['passed']
        with pytest.raises(Error,match='alter'):app.edge_requirements_audit(s,[dict(rule,require_approval=False)],at=AT)
    finally:app.close()


def test_exact_lifetime_and_context_controls_and_specific_target_separation_of_duties(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='alice-send',source='alice',target='sender',kind='INVOKES',scopes=['send']));s=put(app,t)
        rule=dict(id='separate-tools',actors=['alice'],requires=[dict(target='reader',scope='read'),dict(target='sender',scope='send')])
        p=app.capability_audit(s,[rule],at=AT)['payload']
        assert not p['passed'] and p['findings'][0]['kind']=='PROHIBITED_CAPABILITY_SET'
        assert {(r['target'],r['scope']) for r in p['findings'][0]['capability_witnesses']}=={('reader','read'),('sender','send')}
        app.set_policy(dict(version=1,capability_combinations=[rule]),0)
        assert app.authorize(s,'alice','reader','read',at=AT)['payload']['decision']=='DENY'
        plan=app.attenuation_plan(s,[dict(edge='alice-send',scopes=[])],at=AT);child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert app.authorize(child['id'],'alice','reader','read',at=AT)['payload']['decision']=='ALLOW'
        lint=app.policy_lint(s,dict(version=1,edge_requirements=[dict(id='unknown-zone',edge_kinds=['INVOKES'],source_zones=['absent'],require_approval=True)]),at=AT)['payload']
        assert not lint['structurally_valid'] and any(row['code']=='UNKNOWN_ZONE' for row in lint['issues'])
    finally:app.close()


@pytest.mark.parametrize('bad',[dict(edge_requirements=[dict(id='none',edge_kinds=['INVOKES'])]),dict(edge_requirements=[dict(id='bad',edge_kinds=['FAKE'],require_approval=True)]),dict(capability_combinations=[dict(id='bad',requires=[dict(target='reader',scope='*'),dict(target='sender',scope='send')])])])
def test_new_policy_contracts_reject_vacuous_or_malformed_constraints(bad):
    with pytest.raises(Error):policy(dict(version=1,**bad))
    assert policy()==DEFAULT_POLICY
