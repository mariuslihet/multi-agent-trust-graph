"""Actual bounded-search, calculation-consistency and evidence-volume checks."""
import base64,copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error,sha
from advanced_inputs import internal_topology,put
from conftest import AT


def test_weighted_containment_chooses_cheaper_later_candidate_and_reports_cardinality_boundary(tmp_path):
    app=App(tmp_path/'state')
    try:
        value=internal_topology();value['nodes'].append(dict(id='middle',kind='agent',zone='internal',scopes=['read']))
        value['edges']=[dict(id='first',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='second',source='bob',target='middle',kind='DELEGATES_TO',scopes=['read']),dict(id='last',source='middle',target='reader',kind='INVOKES',scopes=['read'])]
        s=put(app,value);routes=[dict(source='alice',target='reader',scope='read')];candidates=[dict(node='bob',cost=9),dict(node='middle',cost=2)]
        result=app.node_containment_plan(s,routes,candidates,max_nodes=1,at=AT)['payload'];assert result['selected_nodes']==['middle'] and result['cost']==2 and result['subsets_checked']==3
        value['edges']=[dict(id='branch-a',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='branch-b',source='bob',target='reader',kind='INVOKES',scopes=['read']),dict(id='branch-c',source='alice',target='middle',kind='DELEGATES_TO',scopes=['read']),dict(id='branch-d',source='middle',target='reader',kind='INVOKES',scopes=['read'])]
        s=put(app,value);limited=app.node_containment_plan(s,routes,candidates,max_nodes=1,at=AT)['payload'];assert limited['search_complete'] and not limited['feasible'] and not limited['applicable']
        larger=app.node_containment_plan(s,routes,candidates,max_nodes=2,at=AT)['payload'];assert larger['selected_nodes']==['bob','middle'] and larger['cost']==11
    finally:app.close()


def test_plan_verification_detects_an_actual_stored_inconsistent_calculation(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());actual=app.attenuation_plan(s,[dict(edge='read-call',scopes=['read'])],at=AT)
        value=copy.deepcopy(actual['payload']);value['before']['metrics']['nodes']+=1;value['plan_sha256']=sha({key:item for key,item in value.items() if key!='plan_sha256'})
        inconsistent=app.store.put('attenuation_plan',value)
        result=app.plan_verify(inconsistent['id'])['payload'];assert not result['passed'] and result['differences']==['before']
        assert app.store.integrity()['valid']
    finally:app.close()


def test_actual_session_volume_limits_refuse_incomplete_contract_or_timeline_results(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());reports=[]
        for batch in range(2):
            rows=[dict(id=f'event-{batch}-{i}',session=f'session-{batch}-{i}',time=AT,edge='read-call',source='alice',target='reader',scope='read') for i in range(257)]
            raw=('\n'.join(json.dumps(row) for row in rows)+'\n').encode();reports.append(app.causal_trace(s,base64.b64encode(raw).decode(),'actual-volume-declaration.jsonl')['id'])
        contract=app.event_contract_create(dict(version=1,rules=[dict(id='quota',kind='count',selector=dict(basis='all'),maximum=10,group_by='session')]),'Explicit session-volume boundary')
        with pytest.raises(Error,match='512'):app.event_contract_run(s,contract['id'],reports)
        with pytest.raises(Error,match='256'):app.event_timeline(s,reports)
        assert app.store.count('event_contract_run')==app.store.count('event_timeline')==0
    finally:app.close()


def test_parallel_and_inactive_grants_do_not_inflate_distinct_target_budgets(tmp_path):
    app=App(tmp_path/'state')
    try:
        value=internal_topology();value['edges'].append(dict(id='parallel-read',source='alice',target='reader',kind='INVOKES',scopes=['read']));value['edges'].append(dict(id='inactive-send',source='alice',target='sender',kind='INVOKES',scopes=['send'],approval='not-supplied'))
        s=put(app,value);rules=[dict(id='one-read',actors=['alice'],scopes=['read'],maximum_targets=1),dict(id='zero-send',actors=['alice'],scopes=['send'],maximum_targets=0)]
        result=app.trust_budget_audit(s,rules,at=AT)['payload'];assert result['passed'] and [r['count'] for r in result['budgets']]==[1,0]
        result=app.trust_budget_audit(s,rules,at=AT,approvals=['not-supplied'])['payload'];assert not result['passed'] and [r['count'] for r in result['budgets']]==[1,1]
    finally:app.close()


def test_sixteen_actual_containment_routes_fit_exported_contract_and_preserve_required_policy_route_once(tmp_path):
    import subprocess,sys
    from pathlib import Path
    app=App(tmp_path/'state')
    try:
        value=internal_topology();targets=['reader']+['extra-tool-'+str(i) for i in range(15)]
        value['nodes'] += [dict(id=node,kind='tool',zone='internal',scopes=['read']) for node in targets[1:]]
        value['edges']=[dict(id='bridge',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='required-vault',source='alice',target='vault',kind='READS',scopes=['read'])]+[dict(id='call-'+str(i),source='bob',target=node,kind='INVOKES',scopes=['read']) for i,node in enumerate(targets)]
        s=put(app,value);app.set_policy(dict(version=1,required_paths=[['alice','vault']]),0)
        routes=[dict(source='alice',target=node,scope='read') for node in targets]
        result=app.node_containment_plan(s,routes,[dict(node='bob',cost=1)],at=AT)
        exported=subprocess.check_output([sys.executable,'launch.py','schema','node-containment'],cwd=Path(__file__).resolve().parents[1],text=True)
        assert len(routes)<=json.loads(exported)['properties']['routes']['maxItems']
        assert result['payload']['applicable'] and result['payload']['required_routes']==[dict(source='alice',target='vault')]
        child=app.workflow_apply(result['id'],result['payload']['plan_sha256'])
        assert app.query(child['id'],'alice','vault',scope='read',at=AT)['path'] is not None
        assert all(app.query(child['id'],'alice',node,scope='read',at=AT)['path'] is None for node in targets)
    finally:app.close()
