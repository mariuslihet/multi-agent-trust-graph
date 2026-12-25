"""Opt-in actual local CUDA tests. No model stubs or replacement responses."""
import json,os,secrets,threading,time
from pathlib import Path
import pytest
from trustgraph.app import App
from trustgraph.gpu import verify_manifest
from trustgraph.model import policy
from conftest import AT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('TRUST_GPU_TESTS')!='1',reason='Actual local CUDA inference is opt-in')]

def test_genuine_gpu_review_rule_precedence_and_real_timeout(topology_value,tmp_path):
    # These are explicit declared test topologies, never purported production observations.
    suffix=secrets.token_hex(4);topology_value['name']='Actual GPU integration '+suffix
    app=App(tmp_path/'state')
    try:
        imported=app.ingest(raw=json.dumps(topology_value).encode(),filename='declared-security-test.json')
        status=app.gpu_start();assert status['gpu_evidence']=='offloaded 29/29 layers to GPU'
        report=app.analysis(imported['id'],review=True,at=AT,question='Explain the concrete sensitive data route starting at records and ending at output. Identify its actual intermediate agent and read/write edges. Do not claim a tool actually executed.')
        r=report['payload'];review=r['review'];assert review['status']=='AVAILABLE',review
        assert r['gate_decision']=='BLOCK' and review['provenance']['gpu_evidence']=='offloaded 29/29 layers to GPU'
        assert 'records' in review['answer']['response'] and 'output' in review['answer']['response'] and 'worker' in review['answer']['response']
        assert set(review['answer']['finding_keys'])<={f['key'] for f in r['findings']}
        app.gpu.timeout=.001
        timed=app.analysis(imported['id'],dict(version=1,require_gpu=True),review=True,at=AT,question='Explain these actual paths in depth.')
        assert timed['payload']['review']['status']=='UNAVAILABLE' and timed['payload']['gate_decision']=='BLOCK'
        assert app.gpu.process is None
        (tmp_path/'gpu-evidence.json').write_text(json.dumps(dict(actual_name=topology_value['name'],review=report,timeout=timed,audit=app.store.verify()),indent=2))
    finally:app.close()

def test_actual_manifest_digest_failure_stops_before_model_start(tmp_path):
    root=Path(__file__).resolve().parents[1];m=json.loads((root/'local-gpu.json').read_text());m['files'][m['model']]='0'*64
    file=tmp_path/'tampered-pin.json';file.write_text(json.dumps(m))
    with pytest.raises(ValueError,match='digest mismatch'):verify_manifest(file)

def test_real_live_gpu_stop_cancels_review_without_reload(topology_value,tmp_path):
    from trustgraph.client import Client
    from trustgraph.web import make_server
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        c.task('gpu-start');snapshot=c.request('/api/ingest',dict(filename='declared-test.json',text=json.dumps(topology_value)))['id']
        job=c.request('/api/task',dict(operation='analyze',input=dict(snapshot=snapshot,review=True,at=AT)))
        end=time.monotonic()+15
        while c.get('job',id=job['id'])['status']=='QUEUED' and time.monotonic()<end:time.sleep(.02)
        stopped=c.task('gpu-stop');assert job['id'] in stopped['cancelled_jobs']
        server.worker.queue.join();actual=c.get('job',id=job['id'])
        assert actual['status']=='CANCELLED' and server.app.gpu.process is None and c.get('status')['gpu']['state']=='not loaded'
        time.sleep(.2);assert server.app.gpu.process is None and not server.app.store.list('analysis')
        assert server.app.store.integrity()['valid']
    finally:server.shutdown();server.server_close();thread.join()
