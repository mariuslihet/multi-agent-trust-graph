import copy
import pytest
from trustgraph.app import App
from trustgraph.common import Error, sha
from trustgraph.model import policy, DEFAULT_POLICY
from advanced_inputs import internal_topology, put, request
from conftest import AT


def boundary(severity='HIGH'):
    return dict(id='reader-only',actors=['alice'],targets=['reader'],scopes=['read'],severity=severity)


def test_boundary_is_an_actual_enforced_gate_with_scoped_witness(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='extra-read',source='alice',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        assert app.authorize(s,'alice','reader','read',at=AT)['payload']['decision']=='ALLOW'
        app.set_policy(dict(version=1,capability_boundaries=[boundary()]),0)
        analysis=app.analysis(s,at=AT)['payload']
        f=next(f for f in analysis['findings'] if f['kind']=='CAPABILITY_BOUNDARY_ESCAPE')
        assert f['subject']==dict(rule='reader-only',actor='alice',target='vault',scope='read') and f['witness']['edges']==['extra-read']
        assert app.authorize(s,'alice','reader','read',at=AT)['payload']['decision']=='DENY'
        plan=app.attenuation_plan(s,[dict(edge='extra-read',scopes=[])],required=[dict(source='alice',target='reader',scope='read')],at=AT)
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert app.authorize(child['id'],'alice','reader','read',at=AT)['payload']['decision']=='ALLOW'
        with pytest.raises(Error,match='cannot alter'):app.analysis(s,dict(version=1,capability_boundaries=[dict(boundary(),targets=['reader','vault'])]),at=AT)
        assert app._gpu is None
    finally:app.close()


def test_default_policy_shape_stays_compatible_and_optional_rules_compare(tmp_path):
    assert policy()==DEFAULT_POLICY and 'capability_boundaries' not in policy()
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());rule=boundary()
        for before,after in [(dict(version=1),dict(version=1,capability_boundaries=[rule])),(dict(version=1,capability_boundaries=[rule]),dict(version=1))]:
            assert app.policy_compare(s,before,after,at=AT)['payload']['changed_fields']==['capability_boundaries']
        app.set_policy(dict(version=1,capability_boundaries=[rule]),0)
        planned=app.operator_plan(s,dict(version=1),at=AT)['payload']
        assert planned['rule_changes']['capability_boundaries']['removed']==['reader-only']
        assert 'removed_capability_boundaries' in planned['weakening_indicators']
    finally:app.close()


@pytest.mark.parametrize('bad',[dict(actors=[]),dict(targets=[]),dict(scopes=['*']),dict(actors=['alice','alice']),dict(targets=['reader','reader']),dict(scopes=[]),dict(severity='IGNORE')])
def test_malformed_boundaries_are_rejected(bad):
    with pytest.raises(Error):policy(dict(version=1,capability_boundaries=[dict(boundary(),**bad)]))


@pytest.mark.parametrize('bad',[dict(actors=['absent']),dict(actors=['reader']),dict(targets=['absent']),dict(targets=['alice'])])
def test_lint_reports_actual_reference_failures_without_fake_analysis(tmp_path,bad):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());p=dict(version=1,capability_boundaries=[dict(boundary(),**bad)])
        lint=app.policy_lint(s,p,at=AT)['payload']
        assert not lint['structurally_valid'] and lint['issues'] and lint['decision']=='BLOCK'
        with pytest.raises(Error):app.analysis(s,p,at=AT)
        assert app.store.count('analysis')==0
    finally:app.close()


def test_lint_vacuity_is_diagnostic_and_does_not_remove_future_protection(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());p=dict(version=1,route_rules=[dict(id='future',source='alice',target='sender',mode='authority',effect='deny')])
        lint=app.policy_lint(s,p,at=AT)['payload']
        assert lint['structurally_valid'] and lint['issues'][0]['code']=='VACUOUS_CURRENT_ROUTE'
        assert lint['policy']['route_rules'] and app.policy_control()['revision']==0
    finally:app.close()


def test_boundary_audit_assertion_failure_stays_negative_even_at_low_severity(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='extra-read',source='alice',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        p=app.boundary_audit(s,[boundary('LOW')],at=AT)['payload']
        assert p['deterministic_decision']=='PASS' and not p['passed'] and p['decision']=='BLOCK'
        assert app.policy_control()['revision']==0
    finally:app.close()


def test_boundary_audit_coalesces_identical_active_rules_without_allowing_override(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='extra-read',source='alice',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        app.set_policy(dict(version=1,capability_boundaries=[boundary()]),0);before=app.policy_control()
        supplied={key:value for key,value in boundary().items() if key!='severity'}
        result=app.boundary_audit(s,[supplied],at=AT)['payload']
        assert len(result['policy']['capability_boundaries'])==1 and not result['passed']
        with pytest.raises(Error,match='cannot alter'):app.boundary_audit(s,[dict(boundary(),targets=['reader','vault'])],at=AT)
        assert app.policy_control()==before
    finally:app.close()


def test_boundary_audit_retains_other_effective_request_constraints(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='extra-read',source='alice',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        first=boundary();second=dict(id='bob-only',actors=['bob'],targets=['sender'],scopes=['send'])
        p=app.boundary_audit(s,[second],policy=dict(version=1,capability_boundaries=[first]),at=AT)['payload']
        assert {rule['id'] for rule in p['policy']['capability_boundaries']}=={'reader-only','bob-only'}
        assert not p['passed'] and p['findings'][0]['subject']['rule']=='reader-only'
    finally:app.close()


def test_policy_ablation_never_activates_removed_enforced_rules(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'].append(dict(id='extra-read',source='alice',target='vault',kind='READS',scopes=['read']));s=put(app,t)
        app.set_policy(dict(version=1,capability_boundaries=[boundary()],denied_scopes=['read']),0)
        before=app.policy_control()
        p=app.policy_ablation(s,[dict(collection='capability_boundaries',id='reader-only'),dict(collection='denied_scopes',id='read')],at=AT)['payload']
        assert len(p['controls'])==2 and all(r['removed_finding_keys'] for r in p['controls'])
        assert app.policy_control()==before and app.authorize(s,'alice','reader','read',at=AT)['payload']['decision']=='DENY'
        with pytest.raises(Error):app.policy_ablation(s,[dict(collection='capability_boundaries',id='missing')],at=AT)
    finally:app.close()
