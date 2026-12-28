"""Actual pinned CUDA reviews for resumable checks and one-use enforcement."""
import json,os,secrets,time
import pytest
from trustgraph.app import App
from trustgraph.jobs import Worker
from advanced_inputs import internal_topology,put,request
from conftest import AT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('TRUST_GPU_TESTS')!='1',reason='Actual local CUDA integration is opt-in')]


def test_actual_gpu_runbook_permit_gates_and_composite_stop(tmp_path):
    app=App(tmp_path/'state');worker=None
    try:
        t=internal_topology();t['name']+=' '+secrets.token_hex(4);s=put(app,t)
        spec=dict(version=1,stages=[dict(id='actual-model-check',operation='analyze',input=dict(snapshot=s))])
        book=app.runbook_create(spec,'Actual model-backed sequence');result=app.runbook_run(book['id'],review=True,at=AT)
        checkpoint=app.report(result['payload']['checkpoint']);analysis=app.report(checkpoint['payload']['last_attempt']['result'])
        review=analysis['payload']['review'];assert review['status']=='AVAILABLE',review
        issued=app.permit_issue(s,request(),ttl_seconds=300,review=True)
        auth=app.report(issued['payload']['authorization']);issue_review=app.report(auth['payload']['analysis'])['payload']['review']
        assert issue_review['status']=='AVAILABLE',issue_review
        # A separate actual deterministic gate prepares the consumption review; no model verdict is injected.
        permit=app.permit_issue(s,request(),ttl_seconds=300)
        consumed=app.permit_consume(permit['id'],permit['sha256'],request(),review=True)
        authorization=app.report(consumed['payload']['authorization']);consume_review=app.report(authorization['payload']['analysis'])['payload']['review']
        assert consume_review['status']=='AVAILABLE',consume_review
        assert app.permit_status(permit['id'])['state']==('CONSUMED' if consumed['kind']=='permit_consumption' else 'PENDING')
        assert all(row['provenance']['gpu_evidence']=='offloaded 29/29 layers to GPU' for row in [review,issue_review,consume_review])
        required_book=app.runbook_create(spec,'Actual mandatory-model sequence',policy=dict(version=1,require_gpu=True))
        worker=Worker(app);job=worker.submit('runbook-run',dict(book=required_book['id'],at=AT));queued=worker.submit('permit-issue',dict(snapshot=s,request=request(),review=True))
        inherited=None
        if issued['kind']=='authorization_permit':
            inherited=worker.submit('permit-consume',dict(permit=issued['id'],expected_sha256=issued['sha256'],request=request()))
        end=time.monotonic()+15
        while app.store.job(job['id'])['status']=='QUEUED' and time.monotonic()<end:time.sleep(.02)
        stopped=worker.stop_gpu();assert {job['id'],queued['id']}<=set(stopped['cancelled_jobs']);worker.queue.join()
        if inherited:assert inherited['id'] in stopped['cancelled_jobs'] and app.store.job(inherited['id'])['status']=='CANCELLED'
        assert app.store.job(job['id'])['status']==app.store.job(queued['id'])['status']=='CANCELLED' and app.gpu.process is None
        assert app.store.integrity()['valid']
        evidence=dict(runbook=result,issued=issued,consumed=consumed,reviews=[review,issue_review,consume_review],cancellation=dict(stopped=stopped,inherited_review_exercised=inherited is not None,jobs=[app.store.job(identifier) for identifier in stopped['cancelled_jobs']]))
        (tmp_path/'operational-gpu-evidence.json').write_text(json.dumps(evidence,indent=2),encoding='utf-8')
    finally:
        if worker:worker.close()
        app.close()
