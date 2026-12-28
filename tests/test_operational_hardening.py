import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put,request
from conftest import AT


def test_actual_hardening_intersection_retains_recorded_required_scopes_and_control_constraints(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());ev=dict(at=AT,approvals=['reviewed'],context=dict(environment='prod'))
        required=[dict(source='alice',target='reader',scope='read')]
        a=app.lifetime_plan(s,[dict(edge='read-call',expires_at='2027-01-01T00:00:00Z')],required=required,**ev)
        b=app.control_plan(s,[dict(edge='read-call',approval='reviewed',context=dict(environment='prod'))],required=required,**ev)
        plan=app.hardening_compose([a['id'],b['id']]);assert plan['payload']['applicable'] and plan['payload']['required_routes']
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256']);edge=next(e for e in child['payload']['topology']['edges'] if e['id']=='read-call')
        assert edge['approval']=='reviewed' and edge['expires_at']=='2027-01-01T00:00:00Z' and edge['context']==dict(environment='prod')
        assert app.query(child['id'],'alice','reader',at=AT)['path'] is None
        assert app.query(child['id'],'alice','reader',scope='read',**ev)['path'] is not None
        assert app.bundle_check(app.evidence_bundle([child['id']])['id'])['valid']
    finally:app.close()


def test_incompatible_controls_produce_inapplicable_composed_plan_not_silent_drops(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology())
        a=app.control_plan(s,[dict(edge='read-call',approval='first')],at=AT)
        b=app.control_plan(s,[dict(edge='read-call',approval='second')],at=AT)
        p=app.hardening_compose([a['id'],b['id']]);assert not p['payload']['applicable'] and p['payload']['conflicts'][0]['reasons']==['APPROVAL_CONFLICT']
        with pytest.raises(Error):app.workflow_apply(p['id'],p['payload']['plan_sha256'])
        app.set_policy(dict(version=1,denied_scopes=['purge']),0)
        with pytest.raises(Error):app.hardening_compose([a['id'],b['id']])
    finally:app.close()


def test_induced_subgraph_and_real_context_delta_and_finding_impact(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0]['approval']='reviewed';s=put(app,t)
        p=app.subgraph_plan(s,['alice'],hops=1,approvals=['reviewed'],at=AT)
        assert p['payload']['selected_nodes']==['alice','reader']
        child=app.workflow_apply(p['id'],p['payload']['plan_sha256']);assert len(child['payload']['topology']['nodes'])==2
        delta=app.context_diff(s,dict(at=AT),dict(at=AT,approvals=['reviewed']),requests=[request()])['payload']
        assert delta['activated_edges']==['read-call'] and delta['access_changes'][0]['before']['decision']=='DENY' and delta['access_changes'][0]['after']['decision']=='ALLOW'
        app.set_policy(dict(version=1,denied_scopes=['read']),0);a=app.analysis(s,at=AT,approvals=['reviewed'])
        effect=app.finding_impact(a['id'],[dict(kind='edge',id='read-call')])['payload']
        assert effect['cases'][0]['resolved_finding_keys'] and app._gpu is None
    finally:app.close()
