"""Actual model-backed core workflow records. No substituted provider or output."""
import json,os,secrets,time
import pytest
from trustgraph.app import App
from conftest import AT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('TRUST_GPU_TESTS')!='1',reason='Actual local CUDA integration is opt-in')]

def test_real_gpu_contract_and_report_interpretation(topology_value,tmp_path):
    topology_value['name']='Declared GPU contract test '+secrets.token_hex(4);app=App(tmp_path/'state');worker=None
    try:
        s=app.ingest(raw=json.dumps(topology_value).encode(),filename='declared-gpu-test.json')['id'];spec=dict(version=1,assertions=[dict(id='actual-path',source='entry',target='admin',reachable=True,via=['worker'],max_hops=2)])
        contract=app.contract_create(s,spec,'Actual graph requirements');run=app.contract_run(s,contract['id'],review=True,at=AT)
        analysis=app.report(run['payload']['analysis']);assert run['payload']['passed'] and run['payload']['decision']=='BLOCK' and analysis['payload']['review']['status']=='AVAILABLE'
        r=app.review_report(run['id'],'Explain the actual contract assertion and why its assertion passing does not override the blocked graph.')
        assert r['payload']['review']['status']=='AVAILABLE',r['payload']['review']
        assert r['payload']['review']['provenance']['gpu_evidence']=='offloaded 29/29 layers to GPU' and r['payload']['decision']=='BLOCK' and r['payload']['source_report_sha256']==run['sha256']
        assert r['payload']['review']['answer']['response'] and app.store.integrity()['valid']
        from trustgraph.jobs import Worker
        worker=Worker(app);before=app.store.count('workflow_review');job=worker.submit('review-report',dict(report=run['id'],question='Explain this actual contract report.'))
        deadline=time.monotonic()+15
        while app.store.job(job['id'])['status']=='QUEUED' and time.monotonic()<deadline:time.sleep(.02)
        stopped=worker.stop_gpu();assert job['id'] in stopped['cancelled_jobs'];worker.queue.join()
        assert app.store.job(job['id'])['status']=='CANCELLED' and app.gpu.process is None and app.store.count('workflow_review')==before
        (tmp_path/'gpu-contract-evidence.json').write_text(json.dumps(dict(contract=contract,run=run,review=r),indent=2),encoding='utf-8')
    finally:
        if worker:worker.close()
        app.close()
