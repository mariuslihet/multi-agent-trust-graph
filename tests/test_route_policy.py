import copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error,sha
from trustgraph.graph import Graph,analyze
from trustgraph.model import policy,topology,DEFAULT_POLICY
from conftest import AT

def test_default_policy_hash_and_shape_stay_compatible():assert policy()==DEFAULT_POLICY and 'route_rules' not in policy()

@pytest.mark.parametrize('collection,rule',[
    ('route_rules',dict(id='forbid',source='entry',target='admin',mode='authority',effect='deny')),
    ('scope_combinations',dict(id='combination',scopes=['read','admin'])),
])
def test_policy_comparison_reports_optional_rule_addition_and_removal(topology_value,tmp_path,collection,rule):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(raw=json.dumps(topology_value).encode(),filename='declared-policy-comparison-test.json')['id']
        plain=dict(version=1);constrained=dict(version=1,**{collection:[rule]})
        added=app.policy_compare(s,plain,constrained,at=AT)['payload']
        removed=app.policy_compare(s,constrained,plain,at=AT)['payload']
        assert added['changed_fields']==removed['changed_fields']==[collection]
        assert added['introduced_findings'] and removed['resolved_finding_keys']
        assert app.policy_control()['revision']==0 and app._gpu is None
    finally:app.close()

def test_mandatory_mediation_checks_all_paths_not_only_the_shortest(topology_value):
    t=topology_value;g=Graph(topology(t),AT);rule=dict(id='must-review',source='entry',target='admin',mode='authority',effect='require_via',via=['worker'])
    assert not any(f['kind']=='MEDIATION_BYPASS' for f in analyze(g,policy(dict(version=1,route_rules=[rule])))['findings'])
    t['edges'].append(dict(id='bypass',source='entry',target='admin',kind='INVOKES'))
    r=analyze(Graph(topology(t),AT),policy(dict(version=1,route_rules=[rule])))
    f=next(f for f in r['findings'] if f['kind']=='MEDIATION_BYPASS');assert f['witness']['edges']==['bypass']

def test_data_projection_and_scope_attenuation_apply_to_route_rules(topology_value):
    p=policy(dict(version=1,route_rules=[dict(id='forbid-data',source='records',target='output',mode='data',effect='deny',severity='CRITICAL')]))
    r=analyze(Graph(topology(topology_value),AT),p);f=next(f for f in r['findings'] if f['kind']=='PROHIBITED_ROUTE');assert f['witness']['arcs'][0]['reverse']
    topology_value['edges'][0]['scopes']=['read'];p=policy(dict(version=1,route_rules=[dict(id='forbid-admin',source='entry',target='admin',mode='authority',scope='admin',effect='deny')]))
    assert not any(f['kind']=='PROHIBITED_ROUTE' for f in analyze(Graph(topology(topology_value),AT),p)['findings'])

def test_toxic_scope_combination_has_each_actual_capability_witness(topology_value):
    p=policy(dict(version=1,scope_combinations=[dict(id='read-plus-admin',scopes=['read','admin'],severity='CRITICAL')]))
    r=analyze(Graph(topology(topology_value),AT),p);f=next(f for f in r['findings'] if f['kind']=='PROHIBITED_SCOPE_COMBINATION' and f['subject']['actor']=='entry')
    assert {x['scope'] for x in f['capability_witnesses']}=={'read','admin'} and all(x['witness']['hops']>=2 for x in f['capability_witnesses'])
    topology_value['edges'][0]['scopes']=['read'];r=analyze(Graph(topology(topology_value),AT),p)
    assert not any(f['kind']=='PROHIBITED_SCOPE_COMBINATION' and f['subject']['actor']=='entry' for f in r['findings'])

def test_request_cannot_relax_an_enforced_mediation_rule(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        rule=dict(id='enforced',source='entry',target='admin',mode='authority',effect='require_via',via=['worker'])
        app.set_policy(dict(version=1,route_rules=[rule]),0)
        assert app.resolve_policy(dict(version=1))['route_rules'][0]['via']==['worker']
        altered=dict(rule,via=['memory'])
        with pytest.raises(Error,match='cannot alter'):app.resolve_policy(dict(version=1,route_rules=[altered]))
        s=app.ingest(raw=json.dumps(topology_value).encode(),filename='declared-test.json')['id'];assert app.analysis(s,at=AT)['payload']['policy']['route_rules']
    finally:app.close()

def test_policy_unknown_mediator_and_invalid_combinations_refused(graph_value):
    with pytest.raises(Error):policy(dict(version=1,scope_combinations=[dict(id='bad',scopes=['*','read'])]))
    with pytest.raises(Error):policy(dict(version=1,route_rules=[dict(id='bad',source='entry',target='admin',mode='authority',effect='require_via',via=['entry'])]))
    p=policy(dict(version=1,route_rules=[dict(id='missing',source='entry',target='admin',mode='authority',effect='require_via',via=['missing'])]))
    with pytest.raises(Error,match='unknown node'):analyze(Graph(graph_value,AT),p)

def test_scope_combination_actor_selection_is_exact(graph_value):
    p=policy(dict(version=1,scope_combinations=[dict(id='entry-only',scopes=['read','admin'],actors=['entry'])]))
    rows=[f for f in analyze(Graph(graph_value,AT),p)['findings'] if f['kind']=='PROHIBITED_SCOPE_COMBINATION']
    assert len(rows)==1 and rows[0]['subject']['actor']=='entry'
    bad=policy(dict(version=1,scope_combinations=[dict(id='wrong-actor',scopes=['read','admin'],actors=['admin'])]))
    with pytest.raises(Error,match='non-actor'):analyze(Graph(graph_value,AT),bad)

def test_policy_named_scopes_expand_real_wildcard_exposure(topology_value):
    topology_value['nodes'][2]['scopes']=['*'];p=policy(dict(version=1,scope_combinations=[dict(id='new-vocabulary',scopes=['rotate','purge'],actors=['entry'])]))
    r=analyze(Graph(topology(topology_value),AT),p);row=next(row for row in r['effective_permissions'] if row['agent']=='entry')
    assert {'rotate','purge'}<=set(row['potential_scopes'])
    assert any(f['kind']=='PROHIBITED_SCOPE_COMBINATION' for f in r['findings'])

def test_mediation_policy_actually_gates_access_and_scope_narrowing_can_restore_it(tmp_path):
    t=dict(version=1,name='Declared internal mediation gate test',zones=[dict(id='internal',tier=2)],nodes=[dict(id='caller',kind='agent',zone='internal',scopes=['read']),dict(id='reviewer',kind='agent',zone='internal',scopes=['read']),dict(id='tool',kind='tool',zone='internal',scopes=['read'])],edges=[dict(id='delegate',source='caller',target='reviewer',kind='DELEGATES_TO',scopes=['read']),dict(id='reviewed-call',source='reviewer',target='tool',kind='INVOKES',scopes=['read']),dict(id='direct-call',source='caller',target='tool',kind='INVOKES',scopes=['read'])])
    app=App(tmp_path/'state')
    try:
        s=app.ingest(raw=json.dumps(t).encode(),filename='declared-mediation-test.json')['id']
        assert app.authorize(s,'caller','tool','read',at=AT)['payload']['decision']=='ALLOW'
        app.set_policy(dict(version=1,route_rules=[dict(id='review-required',source='caller',target='tool',mode='authority',scope='read',effect='require_via',via=['reviewer'],severity='CRITICAL')]),0)
        assert app.authorize(s,'caller','tool','read',at=AT)['payload']['decision']=='DENY'
        plan=app.attenuation_plan(s,[dict(edge='direct-call',scopes=[])],required=[dict(source='caller',target='tool',scope='read')],at=AT)
        pruned=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        result=app.authorize(pruned['id'],'caller','tool','read',at=AT)['payload'];assert result['decision']=='ALLOW' and result['witness']['nodes']==['caller','reviewer','tool']
    finally:app.close()

def test_capability_combination_blocks_an_otherwise_allowed_batch(tmp_path):
    t=dict(version=1,name='Declared separation-of-duty gate test',zones=[dict(id='internal',tier=2)],nodes=[dict(id='caller',kind='agent',zone='internal',scopes=['read','send']),dict(id='reader',kind='tool',zone='internal',scopes=['read']),dict(id='sender',kind='tool',zone='internal',scopes=['send'])],edges=[dict(id='read-call',source='caller',target='reader',kind='INVOKES',scopes=['read']),dict(id='send-call',source='caller',target='sender',kind='INVOKES',scopes=['send'])])
    app=App(tmp_path/'state')
    try:
        s=app.ingest(raw=json.dumps(t).encode(),filename='declared-combination-test.json')['id'];requests=[dict(id='read',source='caller',target='reader',scope='read'),dict(id='send',source='caller',target='sender',scope='send')]
        assert app.access_batch(s,requests,at=AT)['payload']['metrics']['allowed']==2
        app.set_policy(dict(version=1,scope_combinations=[dict(id='separate-duties',actors=['caller'],scopes=['read','send'],severity='CRITICAL')]),0)
        result=app.access_batch(s,requests,at=AT)['payload'];assert result['metrics']['denied']==2 and all('GRAPH_GATE' in r['reasons'] for r in result['requests']) and app._gpu is None
    finally:app.close()
