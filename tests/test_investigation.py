import copy,json
from trustgraph.app import App
from conftest import AT

def put(app,value):return app.ingest(raw=json.dumps(value).encode(),filename='declared-investigation-test.json')['id']

def test_route_frontier_distinguishes_conditions_scopes_and_structure(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        topology_value['edges'][0]['approval']='reviewed';s=put(app,topology_value)
        p=app.route_diagnose(s,'entry','admin',scope='admin',at=AT)['payload']
        assert p['diagnosis']=='CONDITIONS_BLOCK' and any(r['arc']['edge']=='delegate' and 'approval missing' in r['reasons'] for r in p['blocked_frontier'])
        assert p['authorization_preconditions'] and p['declared_scoped_path'] and p['active_path'] is None
        active=app.route_diagnose(s,'entry','admin',scope='admin',approvals=['reviewed'],at=AT)['payload'];assert active['diagnosis']=='REACHABLE'
        topology_value['edges'][0]['scopes']=['read'];attenuated=put(app,topology_value)
        assert app.route_diagnose(attenuated,'entry','admin',scope='admin',approvals=['reviewed'],at=AT)['payload']['diagnosis']=='SCOPE_ATTENUATED'
        assert app.route_diagnose(s,'admin','entry',at=AT)['payload']['diagnosis']=='STRUCTURAL_GAP'
    finally:app.close()

def test_edge_impact_reports_exact_active_route_losses(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);r=app.edge_impact(s,[dict(source='entry',target='admin'),dict(source='records',target='output',mode='data')],at=AT)['payload']
        assert next(row for row in r['edges'] if row['edge']=='invoke')['broken_route_indexes']==[0]
        assert next(row for row in r['edges'] if row['edge']=='send')['broken_route_indexes']==[1]
        assert len(r['edges'])==6
    finally:app.close()

def test_scope_diff_catches_target_scope_growth_without_new_edges(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        before=put(app,topology_value);topology_value['nodes'][2]['scopes'].append('delete');after=put(app,topology_value)
        r=app.scope_diff(before,after,scopes=['delete'],at=AT);p=r['payload']
        assert p['decision']=='BLOCK' and any(x['actor']=='entry' and x['target']=='admin' and x['scope']=='delete' for x in p['added'])
        assert all(x['witness'] for x in p['added']) and app.report(r['id'])==r
        same=app.scope_diff(after,after,scopes=['delete'],at=AT)['payload'];assert not same['added'] and not same['removed'] and same['decision']=='PASS'
        reverse=app.scope_diff(after,before,scopes=['delete'],at=AT)['payload'];assert reverse['removed'] and not reverse['added']
    finally:app.close()

def test_scope_diff_keeps_symbolic_wildcards_distinct(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        before=put(app,topology_value);topology_value['nodes'][2]['scopes']=['*'];after=put(app,topology_value)
        p=app.scope_diff(before,after,at=AT)['payload'];assert any(x['symbolic_wildcard'] and x['scope']=='*' for x in p['added'])
    finally:app.close()
