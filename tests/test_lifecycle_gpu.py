"""Actual pinned CUDA reviews for named-snapshot promotion and batch assessment."""
import json,os,secrets,time
import pytest
from trustgraph.app import App
from trustgraph.jobs import Worker
from advanced_inputs import internal_topology,put
from conftest import AT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('TRUST_GPU_TESTS')!='1',reason='Actual local CUDA integration is opt-in')]


def test_actual_gpu_promotion_batch_assessment_and_immediate_composite_stop(tmp_path):
    app=App(tmp_path/'state');worker=None
    try:
        t=internal_topology();t['name']+=' '+secrets.token_hex(4);s=put(app,t);candidate=put(app,dict(t,name=t['name']+' actual candidate'));app.reference_set('reviewed-head',s,0)
        plan=app.promotion_plan('reviewed-head',candidate,1,review=True,at=AT)
        compared=app.report(plan['payload']['source_report']);difference=app.report(compared['payload']['source_report']);analyses=[app.report(difference['payload'][key]) for key in ['baseline_analysis','candidate_analysis']]
        reviews=[row['payload']['review'] for row in analyses];assert all(row['status']=='AVAILABLE' for row in reviews),reviews
        if plan['payload']['applicable']:
            moved=app.promotion_apply(plan['id'],plan['payload']['plan_sha256']);assert moved['payload']['snapshot']==candidate
        else:assert app.reference_show('reviewed-head')['payload']['snapshot']==s
        assessed=app.reference_assess(['reviewed-head'],review=True,at=AT);reviews.append(app.report(assessed['payload']['heads'][0]['analysis'])['payload']['review'])
        assert all(row['status']=='AVAILABLE' and row['provenance']['gpu_evidence']=='offloaded 29/29 layers to GPU' for row in reviews),reviews
        worker=Worker(app);job=worker.submit('reference-assess',dict(names=['reviewed-head'],policy=dict(version=1,require_gpu=True),at=AT));queued=worker.submit('reference-diff',dict(name='reviewed-head',candidate=candidate,review=True,at=AT))
        deadline=time.monotonic()+15
        while app.store.job(job['id'])['status']=='QUEUED' and time.monotonic()<deadline:time.sleep(.02)
        stopped=worker.stop_gpu();assert {job['id'],queued['id']}<=set(stopped['cancelled_jobs']);worker.queue.join()
        assert all(app.store.job(identifier)['status']=='CANCELLED' for identifier in [job['id'],queued['id']]) and app.gpu.process is None
        assert app.store.integrity()['valid']
        evidence=dict(plan=plan,assessment=assessed,reviews=reviews,cancellation=stopped,cancelled_statuses=[app.store.job(identifier)['status'] for identifier in stopped['cancelled_jobs']])
        (tmp_path/'lifecycle-gpu-evidence.json').write_text(json.dumps(evidence,indent=2),encoding='utf-8')
    finally:
        if worker:worker.close()
        app.close()
