import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from trustgraph.graph import Graph,analyze,preserving_cut
from trustgraph.model import topology,policy
from conftest import AT

def test_preserving_cut_finds_more_expensive_safe_alternative(topology_value):
    topology_value['edges']=[dict(id='first',source='entry',target='worker',kind='DELEGATES_TO',cost=1),dict(id='last',source='worker',target='admin',kind='INVOKES',cost=7)]
    g=Graph(topology(topology_value),AT)
    result=preserving_cut(g,'entry','admin','authority',[['entry','worker']])
    assert result['optimal'] and result['complete'] and result['cost']==7 and result['edges']==['last']
    assert not preserving_cut(g,'entry','admin','authority',[['entry','admin']])['feasible']
    incomplete=preserving_cut(g,'entry','admin','authority',[['entry','worker']],budget=0)
    assert not incomplete['complete'] and not incomplete['optimal'] and not incomplete['feasible']

def test_constrained_app_plan_preserves_workflows_and_rechecks(source_file,tmp_path,topology_value):
    topology_value['edges']=[dict(id='first',source='entry',target='worker',kind='DELEGATES_TO',cost=1),dict(id='last',source='worker',target='admin',kind='INVOKES',cost=7)]
    app=App(tmp_path/'state')
    try:
        r=app.ingest(raw=json.dumps(topology_value).encode(),filename='declared.json')
        p=dict(version=1,required_paths=[['entry','worker']]);cut=app.cut(r['id'],'entry','admin',policy=p,at=AT)['payload']
        assert cut['applicable'] and cut['required_paths_preserved'] and cut['solution']['edges']==['last']
        plan=app.removal_plan(r['id'],cut['solution']['edges'],p,at=AT);child=app.apply_removal(plan['id'],plan['payload']['plan_sha256'])
        assert app.query(child['id'],'entry','worker',at=AT)['path'] and not app.query(child['id'],'entry','admin',at=AT)['path']
    finally:app.close()

def test_long_delegation_alternative_detected_even_with_direct_shortcut(topology_value):
    topology_value['nodes'].extend([dict(id='middle1',kind='agent',zone='worker'),dict(id='middle2',kind='agent',zone='worker')])
    topology_value['edges'].extend([dict(id='a',source='entry',target='middle1',kind='DELEGATES_TO'),dict(id='b',source='middle1',target='middle2',kind='DELEGATES_TO'),dict(id='c',source='middle2',target='worker',kind='DELEGATES_TO')])
    g=Graph(topology(topology_value),AT);r=analyze(g,policy(dict(version=1,max_delegation_hops=2)))
    assert any(f['kind']=='DELEGATION_DEPTH' and f['witness']['hops']==3 for f in r['findings'])

def test_trace_actual_bytes_and_event_decisions(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        snapshot=app.ingest(source_file)['id']
        rows=[dict(id='good-read',time=AT,edge='read',source='worker',target='records',scope='read',outcome='allowed'),dict(id='escalated',time=AT,edge='delegate',source='entry',target='worker',scope='admin',outcome='allowed'),dict(id='undeclared',time=AT,edge='unknown',source='entry',target='output',scope='send'),dict(id='wrong-endpoint',time=AT,edge='read',source='entry',target='records',scope='read')]
        raw=('\n'.join(json.dumps(r) for r in rows)+'\n').encode();report=app.trace(snapshot,raw,'actual-test-events.jsonl');r=report['payload']
        assert r['metrics']==dict(events=4,denied=3,declared_allowed_but_denied=1) and r['decision']=='BLOCK'
        assert r['events'][0]['decision']=='ALLOW' and r['events'][1]['reasons']==['SOURCE_SCOPE']
        assert app.report(report['id'])==report and app._gpu is None
        for invalid in [b'',b'{}',raw+json.dumps(rows[0]).encode(),b'{}\n'*1001]:
            with pytest.raises(Error):app.trace(snapshot,invalid,'bad.jsonl')
    finally:app.close()

def test_job_results_are_bound_and_restart_is_not_replayed(tmp_path):
    from trustgraph.jobs import Worker
    app=App(tmp_path/'state')
    try:
        job=app.store.job_create('analyze');app.store.job_update(job['id'],'RUNNING')
    finally:app.close()
    app=App(tmp_path/'state');worker=Worker(app)
    try:
        assert app.store.job(job['id'])['status']=='INTERRUPTED'
        with app.store.db:app.store.db.execute('UPDATE jobs SET status=? WHERE id=?',('DONE',job['id']))
        with pytest.raises(Error,match='Job state'):app.store.job(job['id'])
        with app.store.db:app.store.db.execute('UPDATE jobs SET status=? WHERE id=?',('INTERRUPTED',job['id']))
    finally:worker.close();app.close()
