import json,subprocess,sys,threading
from pathlib import Path
import pytest
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server
from trustgraph.execution import EXECUTION_OPERATIONS
from advanced_inputs import internal_topology,request
from conftest import AT


def test_all_operational_commands_use_real_processes_jobs_and_files(tmp_path):
    root=Path(__file__).resolve().parents[1];server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();client=Client(server.server_port)
    try:
        caps=client.capabilities();assert set(EXECUTION_OPERATIONS)<={row['operation'] for row in caps['operations']}
        s=client.request('/api/ingest',dict(filename='actual-declared-input.json',text=json.dumps(internal_topology())))['id']
        def file(name,value):
            path=tmp_path/name;path.write_text(json.dumps(value),encoding='utf-8');return path
        def cli(*args,code=0):
            result=subprocess.run([sys.executable,'launch.py',*map(str,args),'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=45)
            assert result.returncode==code,(args,result.stdout,result.stderr)
            return json.loads(result.stdout)
        values=file('actual request.json',request());p=cli('permit-issue',s,values)
        assert cli('permit-status',p['id'])['state']=='PENDING'
        receipt=cli('permit-consume',p['id'],values,'--expected-sha256',p['sha256']);assert receipt['kind']=='permit_consumption'
        other=cli('permit-issue',s,values)
        assert cli('permit-revoke',other['id'],'--expected-sha256',other['sha256'],'--reason','Actual interface revocation')['kind']=='permit_revocation'
        assert cli('permit-audit',p['id'],other['id'])['payload']['valid']
        spec=file('actual runbook.json',dict(version=1,stages=[dict(id='actual-check',operation='analyze',input=dict(snapshot=s))]))
        book=cli('runbook-create',spec,'--title','Actual interface sequence');run=cli('runbook-run',book['id'],'--at',AT)
        assert run['payload']['status']=='COMPLETE'
        checkpoint=client.get('report',id=run['payload']['checkpoint'])
        assert cli('runbook-status',checkpoint['id'])['recorded_status']=='COMPLETE'
        failure=cli('runbook-resume',checkpoint['id'],'--expected-sha256',checkpoint['sha256'],code=2);assert failure['code']=='RUNBOOK_COMPLETE'
        tables=cli('tables-export',s);table_file=file('actual tables.json',tables);adopted=cli('tables-import',table_file);assert adopted['payload']['topology']==internal_normalized(server.app,s)
        analysis=cli('analyze',s,'--at',AT)
        bundle=client.evidence_bundle([analysis['id']]);bundle_file=tmp_path/'actual bundle.json';cli('export',bundle['id'],'--output',bundle_file)
        intake=cli('bundle-intake',bundle_file,'--expected-head',bundle['payload']['audit_head'])
        inventory=cli('bundle-snapshots',intake['id']);assert any(row['id']==s for row in inventory['payload']['snapshots'])
        assert cli('bundle-adopt',intake['id'],s,'--expected-sha256',intake['sha256'])['payload']['external_record']==s
        assert cli('subgraph-plan',s,'--node','alice','--hops','1','--at',AT)['payload']['selected_nodes']==['alice','reader']
        controls=file('actual control requirements.json',[dict(id='controls',edge_kinds=['INVOKES'],require_approval=True)])
        assert not cli('edge-requirements-audit',s,controls,'--at',AT,code=2)['payload']['passed']
        combinations=file('actual target combination.json',[dict(id='distinct-targets',actors=['alice'],requires=[dict(target='reader',scope='read'),dict(target='sender',scope='send')])])
        assert cli('capability-audit',s,combinations,'--at',AT)['payload']['passed']
        changes=file('actual disappearances.json',[dict(kind='edge',id='read-call')]);assert cli('finding-impact',analysis['id'],changes)['payload']['cases']
        contexts=file('actual contexts.json',dict(baseline=dict(at=AT),candidate=dict(at=AT,approvals=['reviewed']),requests=[request()]))
        assert cli('context-diff',s,contexts)['payload']['candidate_context']['approvals']==['reviewed']
        life=file('actual lifetimes.json',dict(changes=[dict(edge='read-call',expires_at='2027-01-01T00:00:00Z')]))
        scope=file('actual restrictions.json',dict(changes=[dict(edge='read-call',scopes=['read'])]))
        a=cli('lifetime-plan',s,life,'--at',AT);b=cli('attenuation-plan',s,scope,'--at',AT)
        composed=cli('hardening-compose',a['id'],b['id']);assert composed['payload']['applicable']
        assert client.get('verify')['valid'] and server.app._gpu is None
        assert client.permit_status(p['id'])['state']=='CONSUMED'
    finally:server.shutdown();server.server_close();thread.join()


def internal_normalized(app,snapshot):return app.snapshot(snapshot)['payload']['topology']
