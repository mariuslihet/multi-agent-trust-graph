"""Actual CLI subprocesses, loopback requests and durable jobs for core workflows."""
import json,subprocess,sys,threading
from pathlib import Path
import pytest
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server
from conftest import AT

def test_real_live_cli_and_sdk_core_workflows(source_file,tmp_path):
    root=Path(__file__).resolve().parents[1];server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        capabilities=c.capabilities();names={r['operation'] for r in capabilities['operations']}
        assert {'contract-run','containment-plan','scope-diff','operator-apply','review-report'}<=names and capabilities['operation_count']==len(names)
        assert not any(p['name']=='cancel_event' for row in capabilities['operations'] for p in row['parameters'])
        s=c.request('/api/ingest',dict(filename=source_file.name,text=source_file.read_text(encoding='utf-8')))['id']
        def file(name,value):
            p=tmp_path/name;p.write_text(json.dumps(value),encoding='utf-8');return p
        def cli(*args,code=0):
            p=subprocess.run([sys.executable,'launch.py',*map(str,args),'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=30)
            assert p.returncode==code,(args,p.stdout,p.stderr)
            return json.loads(p.stdout)
        spec=file('actual-contract.json',dict(version=1,assertions=[dict(id='actual-path',source='entry',target='admin',reachable=True,via=['worker'])]))
        contract=cli('contract-create',s,spec,'--title','Actual CLI requirements');run=cli('contract-run',s,contract['id'],'--at',AT,code=2);assert run['payload']['passed']
        cases=file('actual-contexts.json',[dict(id='current')]);assert cli('scenario-matrix',s,cases,'--at',AT,code=2)['payload']['cases']
        assert cli('temporal-sweep',s,AT,'2026-12-25T13:00:00Z',code=2)['payload']['intervals']
        routes=file('actual-threats.json',dict(routes=[dict(source='entry',target='admin')],required=[]));plan=cli('containment-plan',s,routes,'--at',AT)
        pruned=cli('workflow-apply',plan['id'],'--expected-sha256',plan['payload']['plan_sha256']);assert pruned['payload']['parent']==s
        scopes=file('actual-attenuation.json',dict(changes=[dict(edge='delegate',scopes=['read'])]));assert cli('attenuation-plan',s,scopes,'--at',AT)['payload']['applicable']
        assert cli('quarantine-plan',s,'--node','worker','--at',AT)['payload']['removed_edges']
        assert cli('failure-impact',s,'--node','worker','--at',AT)['payload']['lost_routes']
        assert cli('composition-plan',s,pruned['id'],'--name','Actual CLI union','--at',AT)['payload']['applicable']
        assert cli('route-diagnose',s,'entry','admin','--scope','admin','--at',AT)['payload']['diagnosis']=='REACHABLE'
        assert not cli('scope-diff',s,pruned['id'],'--scope','admin','--at',AT)['payload']['added']
        a=file('actual-policy-a.json',dict(version=1));b=file('actual-policy-b.json',dict(version=1,denied_scopes=['admin']))
        assert cli('policy-compare',s,a,b,'--at',AT,code=2)['payload']['introduced_findings']
        batch=file('actual-requests.json',[dict(id='request',source='entry',target='admin',scope='admin')]);assert cli('access-batch',s,batch,'--at',AT,code=2)['payload']['metrics']['denied']==1
        edge_routes=file('actual-resilience.json',[dict(source='entry',target='admin')]);assert cli('resilience-audit',s,edge_routes,'--at',AT,code=2)['payload']['routes']
        assert cli('edge-impact',s,edge_routes,'--at',AT)['payload']['edges']
        trace=tmp_path/'actual-test-session.jsonl';trace.write_text(json.dumps(dict(id='actual-event',session='actual-session',time=AT,edge='read',source='worker',target='records',scope='read'))+'\n',encoding='utf-8')
        causal=cli('causal-trace',s,trace);inventory=cli('usage-inventory',s,causal['id']);assert inventory['payload']['unique_events']==1
        bundle=cli('evidence-bundle',run['id'],inventory['id']);verified=cli('bundle-check',bundle['id'],'--expected-head',bundle['payload']['audit_head']);assert verified['valid'] and verified['independently_anchored']
        exported=tmp_path/'actual-bundle.json';cli('export',bundle['id'],'--output',exported)
        absent=tmp_path/'must-not-open-state';p=subprocess.run([sys.executable,'launch.py','--data',str(absent),'verify-bundle',str(exported),'--expected-head',bundle['payload']['audit_head']],cwd=root,capture_output=True,text=True,timeout=30)
        assert p.returncode==0 and json.loads(p.stdout)['valid'] and not absent.exists()
        assert c.bundle_check(bundle['id'])['valid'] and c.usage_inventory(s,[causal['id']])['payload']['unique_events']==1
        operator=cli('operator-plan',s,b,'--at',AT);active=cli('operator-apply',operator['id'],'--expected-sha256',operator['payload']['plan_sha256']);assert active['revision']==1
        assert c.get('verify')['valid'] and server.app._gpu is None
    finally:server.shutdown();server.server_close();thread.join()

def test_core_operations_do_not_escape_origin_or_allow_arbitrary_methods(tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        with pytest.raises(Error):c.request('/api/task',dict(operation='__getattribute__',input={}))
        with pytest.raises(Error):c.task('containment-plan',snapshot='0'*32,routes=[])
        with pytest.raises(Error):c.task('causal-trace',snapshot='0'*32,content_base64='%%%',filename='x.jsonl')
        assert c.get('status')['gpu']['state']=='not loaded'
    finally:server.shutdown();server.server_close();thread.join()
