"""Actual declared graph inputs and persistent engine records, without model substitutes."""
import copy,json,threading
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from conftest import AT

def put(app,value):return app.ingest(raw=json.dumps(value).encode(),filename='declared-test-topology.json')['id']

def test_exact_temporal_activation_intervals_and_boundary_semantics(topology_value,tmp_path):
    topology_value['edges'][0].update(not_before=AT,expires_at='2026-12-25T13:00:00Z')
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);r=app.temporal_sweep(s,'2026-12-25T11:00:00Z','2026-12-25T14:00:00Z')['payload']
        assert len(r['intervals'])==3 and ['delegate' in x['active_edge_ids'] for x in r['intervals']]==[False,True,False]
        assert all(x['duration_microseconds']==3600000000 for x in r['intervals'])
        after=app.temporal_sweep(s,'2026-12-25T13:00:00Z','2026-12-25T14:00:00Z')['payload'];assert all('delegate' not in x['active_edge_ids'] for x in after['intervals'])
        assert app.store.integrity()['records_verified']==3 and app._gpu is None
        with pytest.raises(Error):app.temporal_sweep(s,AT,AT)
    finally:app.close()

def test_real_scenario_matrix_and_duplicate_rejection(topology_value,tmp_path):
    topology_value['edges'][0].update(approval='grant',context={'purpose':'operator'})
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);cases=[dict(id='missing'),dict(id='wrong-purpose',approvals=['grant'],context={'purpose':'other'}),dict(id='active',approvals=['grant'],context={'purpose':'operator'})]
        report=app.scenario_matrix(s,cases,at=AT);rows=report['payload']['cases']
        assert ['delegate' in r['active_edge_ids'] for r in rows]==[False,False,True] and report['payload']['context_dependent_findings']
        assert app.report(report['id'])==report
        with pytest.raises(Error):app.scenario_matrix(s,[dict(id='same'),dict(id='same')],at=AT)
        assert app._gpu is None
    finally:app.close()

def test_stored_graph_contract_assertions_actual_failures_and_reuse(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);spec=dict(version=1,assertions=[dict(id='mediated',source='entry',target='admin',reachable=True,max_hops=2,via=['worker']),dict(id='absent',source='admin',target='entry',reachable=False)])
        contract=app.contract_create(s,spec,'Actual operator requirements');r=app.contract_run(s,contract['id'],at=AT)
        assert r['payload']['passed'] and r['payload']['decision']=='BLOCK' and all(a['passed'] for a in r['payload']['assertions'])
        topology_value['edges']=[e for e in topology_value['edges'] if e['id']!='delegate'];other=put(app,topology_value)
        failed=app.contract_run(other,contract['id'],at=AT);assert not failed['payload']['passed'] and not failed['payload']['assertions'][0]['passed']
        assert app.report(contract['id'])==contract and app.report(r['id'])==r
        with pytest.raises(Error):app.contract_create(s,dict(version=1,assertions=[dict(id='bad',source='entry',target='admin',reachable=False,via=['worker'])]),'Bad requirement')
    finally:app.close()

def test_policy_comparison_cannot_weaken_the_actual_operator_baseline(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,topology_value);app.set_policy(dict(version=1,denied_scopes=['admin']),0)
        r=app.policy_compare(s,dict(version=1),dict(version=1,forbidden_crossings=[['worker','out']]),at=AT)
        p=r['payload'];assert p['baseline_policy']['denied_scopes']==['admin'] and p['candidate_policy']['denied_scopes']==['admin'] and p['introduced_findings']
        assert app.report(r['id'])==r and app.policy_control()['revision']==1
    finally:app.close()

def test_assessment_cancellation_never_creates_a_report(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id'];event=threading.Event();event.set()
        with pytest.raises(Error,match='cancelled'):app.scenario_matrix(s,[dict(id='one')],cancel_event=event)
        assert app.store.count('scenario_matrix')==0
    finally:app.close()
