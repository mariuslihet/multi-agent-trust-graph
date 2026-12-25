import json,subprocess,sys,threading,time,urllib.request,urllib.error
from pathlib import Path
import pytest
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server
from conftest import AT

def test_actual_http_and_live_cli_workflow(source_file,tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        imported=c.request('/api/ingest',dict(filename=source_file.name,text=source_file.read_text()));snapshot=imported['id']
        actual=c.task('analyze',snapshot=snapshot,at=AT)
        assert actual['payload']['gate_decision']=='BLOCK' and actual['payload']['findings']
        path=c.task('path',snapshot=snapshot,source='records',target='output',mode='data',at=AT)
        assert path['path']['edges']==['read','send']
        cut=c.task('cut',snapshot=snapshot,source='records',target='output',mode='data',at=AT)
        plan=c.task('removal-plan',snapshot=snapshot,edges=cut['payload']['solution']['edges'],at=AT)
        child=c.task('apply-removal',plan=plan['id'],expected_sha256=plan['payload']['plan_sha256'])
        assert child['payload']['origin']=='edge_removal'
        root=Path(__file__).resolve().parents[1]
        def cli(*args,code=0):
            p=subprocess.run([sys.executable,'launch.py',*args,'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=20)
            assert p.returncode==code,(p.stdout,p.stderr)
            return json.loads(p.stdout)
        assert len(cli('list')['snapshots'])==2
        assert cli('analyze',snapshot,'--at',AT,code=2)['payload']['decision']=='BLOCK'
        assert cli('path',snapshot,'entry','admin','--at',AT)['path']['hops']==2
        assert cli('show',actual['id'])==actual
        assert cli('gate',snapshot,snapshot,'--at',AT)['payload']['decision']=='PASS'
        assert cli('verify')['valid']
        assert c.get('status')['gpu']['state']=='not loaded'
        assert all(j['status']=='DONE' for j in c.get('jobs')['jobs'])
        conflict=cli('--data',str(tmp_path/'state'),'list',code=2);assert conflict['code']=='CLI_STATE'
    finally:server.shutdown();server.server_close();thread.join()

def test_actual_origin_token_host_limits_and_assets(tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        base=c.base;opener=c.opener
        with opener.open(base+'/') as r:
            html=r.read().decode();assert '<h1>Trust Graph</h1>' in html and 'https://' not in html and b'No topology' in html.encode();assert "default-src 'none'" in r.headers['Content-Security-Policy']
        for route in ['app.js','style.css']:
            with opener.open(base+'/'+route) as r:assert r.status==200
        for headers in [{},{'X-Trust-Token':c.token,'Origin':'https://outside.invalid'},{'X-Trust-Token':c.token,'Host':'outside.invalid'}]:
            req=urllib.request.Request(base+'/api/status',headers=headers)
            with pytest.raises(urllib.error.HTTPError):opener.open(req)
        req=urllib.request.Request(base+'/api/ingest',data=b'{}',headers={'X-Trust-Token':c.token,'Content-Type':'text/plain'})
        with pytest.raises(urllib.error.HTTPError):opener.open(req)
        with pytest.raises(Error):c.request('/api/task',dict(operation='shell',input={}))
        with pytest.raises(Error):c.request('/api/ingest',dict(filename='test.json',text='{}'))
        assert not c.get('snapshots')['snapshots']
        with pytest.raises(Error):c.request('/api/policy',dict(filename='rules.yaml',text='version: 1\nunknown: true'))
        policy=c.request('/api/policy',dict(filename='rules.yaml',text='version: 1\nrequire_gpu: true'));assert policy['payload']['policy']['require_gpu']
    finally:server.shutdown();server.server_close();thread.join()

def test_actual_offline_cli_gate_exit_and_exclusive_export(source_file,tmp_path):
    root=Path(__file__).resolve().parents[1];state=tmp_path/'state'
    def cli(*args,code=0):
        p=subprocess.run([sys.executable,'launch.py','--data',str(state),*args],cwd=root,capture_output=True,text=True,timeout=20)
        assert p.returncode==code,(p.stdout,p.stderr)
        return json.loads(p.stdout)
    first=cli('ingest',str(source_file));report=cli('analyze',first['id'],'--at',AT,code=2)
    export=tmp_path/'actual.csv';cli('export',report['id'],'--format','csv','--output',str(export));assert 'DATA_LEAKAGE' in export.read_text()
    cli('export',report['id'],'--format','csv','--output',str(export),code=2)
    assert cli('verify')['valid']
