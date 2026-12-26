import copy,itertools,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from trustgraph.graph import Graph
from trustgraph.containment import solve
from conftest import AT

def put(app,value):return app.ingest(raw=json.dumps(value).encode(),filename='declared-remediation-test.json')['id']

def test_multi_route_cut_matches_exhaustive_removals(graph_value):
    g=Graph(graph_value,AT);routes=[dict(source='entry',target='admin',mode='authority'),dict(source='records',target='output',mode='data')]
    required=[dict(source='entry',target='worker'),dict(source='worker',target='records',scope='read')]
    result=solve(g,routes,required,[]);assert result['complete'] and result['optimal'] and result['verified'] and result['edges']==['invoke','send']
    ids=list(g.edges);costs=[]
    for flags in itertools.product([False,True],repeat=len(ids)):
        removed=[e for e,yes in zip(ids,flags) if yes];candidate=Graph(graph_value,AT,removed=removed)
        if all(candidate.shortest(r['source'],r['target'],r['mode']) is None for r in routes) and all(candidate.shortest(r['source'],r['target'],scope=r.get('scope')) is not None for r in required):costs.append(sum(g.edges[e]['cost'] for e in removed))
    assert result['cost']==min(costs)
    assert not solve(g,routes,required,[],budget=0)['complete']

def test_scoped_containment_lower_bound_ignores_out_of_scope_protected_edges(topology_value):
    from trustgraph.model import topology
    topology_value['edges'][0]['scopes']=['read']
    topology_value['edges'].append(dict(id='admin-entry',source='entry',target='worker',kind='DELEGATES_TO',scopes=['admin'],cost=3))
    g=Graph(topology(topology_value),AT)
    routes=[dict(source='entry',target='admin',mode='authority',scope='admin')]
    result=solve(g,routes,[],['delegate'])
    assert result['complete'] and result['verified'] and result['cost']==result['lower_bound']==1
    assert result['edges']==['invoke']
    impossible=solve(g,routes,[],['delegate','invoke','admin-entry'])
    assert impossible['complete'] and not impossible['feasible']

def test_parallel_scoped_routes_use_exact_bound_with_small_state_budget():
    from trustgraph.model import topology
    nodes=[dict(id='source',kind='agent',zone='trusted'),dict(id='target',kind='tool',zone='trusted')]
    edges=[]
    for i in range(16):
        nodes.append(dict(id=f'via{i}',kind='agent',zone='trusted'))
        edges.extend([dict(id=f'first{i}',source='source',target=f'via{i}',kind='DELEGATES_TO',scopes=['read']),dict(id=f'last{i}',source=f'via{i}',target='target',kind='INVOKES',scopes=['read'])])
    g=Graph(topology(dict(version=1,name='Declared parallel-scoped-cut test',zones=[dict(id='trusted',tier=2)],nodes=nodes,edges=edges)),AT)
    result=solve(g,[dict(source='source',target='target',mode='authority',scope='read')],[],[],budget=20)
    assert result['complete'] and result['optimal'] and result['verified']
    assert result['cost']==result['lower_bound']==16 and result['states']==17

@pytest.mark.parametrize('mode,source,target,scope',[
    ('authority','entry','admin','admin'),
    ('data','records','output','read'),
    ('delegation','entry','worker','read'),
])
@pytest.mark.parametrize('protected',[[],['memory-a']])
def test_scoped_joint_cut_matches_exhaustive_original_edge_removal(graph_value,mode,source,target,scope,protected):
    g=Graph(graph_value,AT)
    routes=[dict(source=source,target=target,mode=mode,scope=scope),dict(source='worker',target='admin',mode='authority',scope='admin')]
    result=solve(g,routes,[],protected)
    available=[eid for eid in g.edges if eid not in protected and g.edges[eid]['revocable']]
    costs=[]
    for flags in itertools.product([False,True],repeat=len(available)):
        removed=[eid for eid,yes in zip(available,flags) if yes]
        candidate=Graph(graph_value,AT,removed=removed)
        if all(candidate.shortest(r['source'],r['target'],r['mode'],r['scope']) is None for r in routes):
            costs.append(sum(g.edges[eid]['cost'] for eid in removed))
    assert result['complete'] and result['verified'] and result['cost']==min(costs)
    assert result['lower_bound']<=result['cost']

def test_containment_publication_requires_a_complete_verified_plan(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);routes=[dict(source='entry',target='admin'),dict(source='records',target='output',mode='data')]
        plan=app.containment_plan(s,routes,at=AT);assert plan['payload']['applicable']
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256']);assert child['payload']['parent']==s
        assert app.query(child['id'],'entry','admin',at=AT)['path'] is None and app.query(child['id'],'records','output',mode='data',at=AT)['path'] is None
        blocked=app.containment_plan(s,routes,protected=['delegate','invoke'],at=AT);assert not blocked['payload']['applicable']
        with pytest.raises(Error):app.workflow_apply(blocked['id'],blocked['payload']['plan_sha256'])
        assert len(app.snapshot(s)['payload']['topology']['edges'])==6
    finally:app.close()

def test_scope_attenuation_checks_concrete_operational_permissions(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);changes=[dict(edge='delegate',scopes=['read'])]
        plan=app.attenuation_plan(s,changes,required=[dict(source='entry',target='records',scope='read')],at=AT)
        assert plan['payload']['applicable'];child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert app.query(child['id'],'entry','admin',scope='admin',at=AT)['path'] is None
        blocked=app.attenuation_plan(s,changes,required=[dict(source='entry',target='admin',scope='admin')],at=AT)
        assert not blocked['payload']['applicable']
        with pytest.raises(Error):app.attenuation_plan(child['id'],[dict(edge='delegate',scopes=['admin'])],at=AT)
    finally:app.close()

def test_quarantine_includes_future_edges_and_respects_irrevocability(topology_value,tmp_path):
    topology_value['edges'][0]['not_before']='2027-01-01T00:00:00Z'
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);plan=app.quarantine_plan(s,['worker'],at=AT)
        assert 'delegate' in plan['payload']['removed_edges'] and plan['payload']['applicable']
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert not any(e['source']=='worker' or e['target']=='worker' for e in child['payload']['topology']['edges'])
        topology_value['edges'][0]['revocable']=False;other=put(app,topology_value);blocked=app.quarantine_plan(other,['worker'],at=AT)
        assert not blocked['payload']['applicable'] and blocked['payload']['irrevocable_incident_edges']==['delegate']
    finally:app.close()

def test_failure_impact_and_policy_staleness(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);r=app.failure_impact(s,['worker'],at=AT)
        assert any(x['source']=='entry' and x['target']=='admin' for x in r['payload']['lost_routes'])
        p=app.attenuation_plan(s,[dict(edge='delegate',scopes=[])],at=AT);app.set_policy(dict(version=1,denied_scopes=['delete']),0)
        with pytest.raises(Error,match='policy changed'):app.workflow_apply(p['id'],p['payload']['plan_sha256'])
    finally:app.close()

def test_composition_requires_explicit_id_conflicts_and_binds_all_sources(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        first=put(app,topology_value);other=copy.deepcopy(topology_value);other['nodes'][1]['scopes']=['read'];second=put(app,other)
        with pytest.raises(Error,match='Resolve differing'):app.composition_plan([first,second],'Actual combined configuration',at=AT)
        plan=app.composition_plan([first,second],'Actual combined configuration',resolutions=[dict(kind='nodes',id='worker',snapshot=second)],at=AT)
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert next(n for n in child['payload']['topology']['nodes'] if n['id']=='worker')['scopes']==['read']
        assert app.report(plan['id'])==plan and app.snapshot(child['id'])==child
    finally:app.close()
