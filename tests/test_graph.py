import copy,itertools,json
import pytest
from trustgraph.common import Error
from trustgraph.model import topology,policy
from trustgraph.graph import Graph,analyze,components,minimum_cut,chokepoints
from conftest import AT

def test_real_directions_and_exact_witnesses(graph_value):
    g=Graph(graph_value,AT)
    assert g.shortest('entry','admin')['edges']==['delegate','invoke']
    assert g.shortest('records','output','authority') is None
    w=g.shortest('records','output','data');assert w['edges']==['read','send'] and w['arcs'][0]['reverse']
    assert g.shortest('entry','worker','data')['hops']==1
    assert g.shortest('memory','worker','data')['arcs'][0]['reverse']
    assert g.shortest('worker','records','authority')['edges']==['read']
    assert g.shortest('admin','worker','data')['arcs'][0]['reverse']

def test_actual_analysis_risks_and_determinism(graph_value):
    a=analyze(Graph(graph_value,AT),policy());b=analyze(Graph(copy.deepcopy(graph_value),AT),policy())
    assert a==b and a['decision']=='BLOCK'
    kinds={f['kind'] for f in a['findings']}
    assert {'TRANSITIVE_PRIVILEGE','DATA_LEAKAGE','SCOPE_AMPLIFICATION','SHARED_MEMORY_BOUNDARY','TOXIC_COMBINATION'}<=kinds
    leak=next(f for f in a['findings'] if f['kind']=='DATA_LEAKAGE' and f['witness']['nodes']==['records','worker','output'])
    assert leak['severity']=='CRITICAL'
    assert next(x for x in a['blast_radius'] if x['agent']=='entry')['sensitive_reachable']==2
    assert next(x for x in a['effective_permissions'] if x['agent']=='entry')['excess_scopes']==['admin','send']

@pytest.mark.parametrize('changes,kwargs,reason',[({'not_before':'2026-12-26T00:00:00Z'},{},'not started'),({'expires_at':AT},{},'expired'),({'approval':'approved'},{},'approval missing'),({'context':{'purpose':'billing'}},{},'context mismatch'),({},dict(removed=['delegate']),'removed')])
def test_temporal_conditional_edges(topology_value,changes,kwargs,reason):
    topology_value['edges'][0].update(changes);g=Graph(topology(topology_value),AT,**kwargs)
    assert any(x['edge']=='delegate' and x['reason']==reason for x in g.inactive)
    assert not g.shortest('entry','admin')

def test_approval_and_context_activate_only_exact_values(topology_value):
    topology_value['edges'][0].update(approval='grant',context={'purpose':'billing'},not_before=AT,expires_at='2026-12-26T00:00:00Z')
    g=Graph(topology(topology_value),AT,['grant'],{'purpose':'billing'})
    assert g.shortest('entry','admin')
    assert not Graph(topology(topology_value),AT,['other'],{'purpose':'billing'}).shortest('entry','admin')

def test_scope_carrying_routes_and_attenuation(topology_value):
    topology_value['edges'][0]['scopes']=['read'];g=Graph(topology(topology_value),AT)
    assert g.shortest('entry','admin')
    assert g.shortest('entry','admin',scope='admin') is None
    assert g.shortest('entry','records',scope='read')
    assert not next(x for x in analyze(g,policy())['effective_permissions'] if x['agent']=='entry')['excess_scopes']

def test_cycles_include_closed_real_path_and_self_loop(topology_value):
    topology_value['edges'].append(dict(id='back',source='worker',target='entry',kind='DELEGATES_TO'))
    g=Graph(topology(topology_value),AT);assert components(g)==[['entry','worker']]
    cycle=next(f for f in analyze(g,policy())['findings'] if f['kind']=='DELEGATION_CYCLE')['witness'];assert cycle['nodes'][0]==cycle['nodes'][-1] and len(cycle['edges'])==2
    topology_value['edges'].append(dict(id='self',source='worker',target='worker',kind='DELEGATES_TO'))
    assert components(Graph(topology(topology_value),AT))==[['entry','worker']]

def test_bounded_paths_report_actual_truncation(graph_value):
    g=Graph(graph_value,AT);r=g.paths('entry','worker','data',limit=1)
    assert len(r['paths'])==1 and not r['complete_within_hop_limit']
    r=g.paths('entry','output','data');assert r['complete_within_hop_limit'] and len(r['paths'])>=2
    assert g.paths('entry','admin',hops=1)['paths']==[]
    with pytest.raises(Error):g.paths('entry','admin',hops=100)
    with pytest.raises(Error):g.shortest('missing','admin')

def test_cut_bridges_and_protected_edges(graph_value):
    g=Graph(graph_value,AT);r=minimum_cut(g,'entry','admin')
    assert r['feasible'] and r['verified'] and r['cost']==1
    assert chokepoints(g,'entry','admin')['nodes']==['worker']
    r=minimum_cut(g,'entry','admin',protected=['delegate']);assert r['edges']==['invoke']
    assert not minimum_cut(g,'entry','admin',protected=['delegate','invoke'])['feasible']
    assert minimum_cut(g,'output','entry')['edges']==[]

@pytest.mark.parametrize('mode',['authority','data','delegation'])
def test_exact_min_cut_matches_exhaustive_actual_edge_removals(topology_value,mode):
    topology_value['edges']=[dict(id='ab',source='entry',target='worker',kind='DELEGATES_TO',cost=4),dict(id='ba',source='worker',target='entry',kind='DELEGATES_TO',cost=3),dict(id='aa',source='entry',target='admin',kind='INVOKES',cost=2),dict(id='wa',source='worker',target='admin',kind='INVOKES',cost=7),dict(id='am',source='entry',target='memory',kind='SHARES_MEMORY',cost=2),dict(id='wm',source='worker',target='memory',kind='SHARES_MEMORY',cost=1)]
    t=topology(topology_value);g=Graph(t,AT);edges=list(g.edges)
    for source,target in [('entry','admin'),('entry','worker'),('memory','admin')]:
        exact=minimum_cut(g,source,target,mode);costs=[]
        for flags in itertools.product([False,True],repeat=len(edges)):
            removed=[e for e,flag in zip(edges,flags) if flag]
            if Graph(t,AT,removed=removed).shortest(source,target,mode) is None:costs.append(sum(g.edges[e]['cost'] for e in removed))
        assert exact['cost']==min(costs)

def test_required_routes_and_policy_bounds(graph_value):
    p=policy(dict(version=1,required_paths=[['output','entry']]))
    assert any(f['kind']=='REQUIRED_PATH_MISSING' for f in analyze(Graph(graph_value,AT),p)['findings'])
    with pytest.raises(Error):policy(dict(version=1,unknown=True))

def test_wildcard_target_respects_edge_attenuation_and_denied_scopes(topology_value):
    topology_value['nodes'][2]['scopes']=['*'];topology_value['edges'][0]['scopes']=['read']
    g=Graph(topology(topology_value),AT);r=analyze(g,policy(dict(version=1,denied_scopes=['delete'])))
    entry=next(x for x in r['effective_permissions'] if x['agent']=='entry')
    assert 'read' in entry['potential_scopes'] and 'delete' not in entry['potential_scopes'] and '*' not in entry['potential_scopes']
    assert any(f['kind']=='FORBIDDEN_SCOPE_REACHABILITY' and f['subject']==['worker','delete'] for f in r['findings'])
