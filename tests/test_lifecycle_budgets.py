import pytest
from trustgraph.app import App
from trustgraph.common import Error
from trustgraph.model import policy,DEFAULT_POLICY
from advanced_inputs import internal_topology,put
from conftest import AT


def test_actual_trust_budget_enforces_distinct_target_counts_and_restrictive_baseline(tmp_path):
    app=App(tmp_path/'state')
    try:
        value=internal_topology();value['nodes'].append(dict(id='other-reader',kind='tool',zone='internal',scopes=['read']));value['edges'].append(dict(id='other-call',source='alice',target='other-reader',kind='INVOKES',scopes=['read']));s=put(app,value)
        rule=dict(id='one-reader',actors=['alice'],scopes=['read'],maximum_targets=1)
        report=app.trust_budget_audit(s,[rule],at=AT);assert not report['payload']['passed'] and report['payload']['budgets'][0]['count']==2
        app.set_policy(dict(version=1,trust_budgets=[rule]),0)
        assert app.authorize(s,'alice','reader','read',at=AT)['payload']['decision']=='DENY'
        with pytest.raises(Error,match='cannot alter'):app.analysis(s,dict(version=1,trust_budgets=[dict(rule,maximum_targets=2)]),at=AT)
        ablation=app.policy_ablation(s,[dict(collection='trust_budgets',id=rule['id'])],at=AT);assert ablation['payload']['controls'][0]['removed_finding_keys']
        assert app.authorize(s,'alice','reader','read',at=AT)['payload']['decision']=='DENY'
        plan=app.attenuation_plan(s,[dict(edge='other-call',scopes=[])],at=AT);child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert app.authorize(child['id'],'alice','reader','read',at=AT)['payload']['decision']=='ALLOW'
        assert policy()==DEFAULT_POLICY
    finally:app.close()


@pytest.mark.parametrize('bad',[dict(id='invalid',actors=[],scopes=['read'],maximum_targets=1),dict(id='invalid',actors=['alice'],scopes=['*'],maximum_targets=1),dict(id='invalid',actors=['alice'],scopes=['read'],maximum_targets=True)])
def test_trust_budget_contract_rejects_vacuous_wildcard_or_boolean_limits(bad):
    with pytest.raises(Error):policy(dict(version=1,trust_budgets=[bad]))
