"""Opt-in real CUDA contract-suite/access-regression reviews; no model doubles."""
import json,os,secrets,time
import pytest
from trustgraph.app import App
from trustgraph.jobs import Worker
from advanced_inputs import internal_topology, put, request
from conftest import AT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('TRUST_GPU_TESTS')!='1',reason='Actual pinned CUDA integration is opt-in')]


def test_real_gpu_suite_access_diff_and_immediate_composite_stop(tmp_path):
    app=App(tmp_path/'state');worker=None
    try:
        t=internal_topology();t['name']+=' '+secrets.token_hex(4);a=put(app,t);b=put(app,t)
        contract=app.contract_create(a,dict(version=1,assertions=[dict(id='actual-read',source='alice',target='reader',reachable=True)]),'Actual GPU suite requirements')
        suite=app.contract_suite([a],contract['id'],[dict(id='actual-case')],review=True,at=AT)
        contract_run=app.report(suite['payload']['reports'][0]);analysis=app.report(contract_run['payload']['analysis'])
        assert suite['payload']['passed'] and analysis['payload']['review']['status']=='AVAILABLE',analysis['payload'].get('review')
        delta=app.access_diff(a,b,[request()],review=True,at=AT)
        reviews=[app.report(delta['payload'][key])['payload']['review'] for key in ['baseline_analysis','candidate_analysis']]
        assert all(row['status']=='AVAILABLE' and row['provenance']['gpu_evidence']=='offloaded 29/29 layers to GPU' for row in reviews),reviews
        old_gate,new_gate=[app.report(delta['payload'][key])['payload']['gate_decision'] for key in ['baseline_analysis','candidate_analysis']]
        assert delta['payload']['newly_allowed']==(['actual-read'] if old_gate=='BLOCK' and new_gate=='PASS' else [])
        assert delta['payload']['newly_denied']==(['actual-read'] if old_gate=='PASS' and new_gate=='BLOCK' else [])
        raw=(json.dumps(dict(id='actual-event',time=AT,edge='read-call',source='alice',target='reader',scope='read'))+'\n').encode()
        source=app.trace(a,raw,'actual-gpu-trace.jsonl');trace_gate=app.trace_gate(source['id'],review=True)
        trace_review=app.report(trace_gate['payload']['contexts'][0]['analysis'])['payload']['review']
        assert trace_review['status']=='AVAILABLE' and trace_review['provenance']['gpu_evidence']=='offloaded 29/29 layers to GPU'
        worker=Worker(app)
        running=worker.submit('contract-suite',dict(snapshots=[a,b],contract=contract['id'],cases=[dict(id='actual-case')],review=True,at=AT))
        queued=worker.submit('access-diff',dict(baseline=a,candidate=b,requests=[request()],review=True,at=AT))
        end=time.monotonic()+15
        while app.store.job(running['id'])['status']=='QUEUED' and time.monotonic()<end:time.sleep(.02)
        stopped=worker.stop_gpu();assert {running['id'],queued['id']}<=set(stopped['cancelled_jobs'])
        worker.queue.join()
        assert app.store.job(running['id'])['status']==app.store.job(queued['id'])['status']=='CANCELLED'
        assert app.gpu.process is None and app.store.integrity()['valid']
        (tmp_path/'advanced-gpu-evidence.json').write_text(json.dumps(dict(suite=suite,access_diff=delta,reviews=reviews,trace_gate=trace_gate,trace_review=trace_review),indent=2),encoding='utf-8')
    finally:
        if worker:worker.close()
        app.close()
