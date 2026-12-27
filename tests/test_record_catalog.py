import json,subprocess,sys,threading,os,shutil
from pathlib import Path
import pytest
from trustgraph.app import App
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server
from advanced_inputs import internal_topology, put
from conftest import AT


def test_actual_catalog_pages_are_stable_across_new_records_and_filter_exact_snapshot(tmp_path):
    app=App(tmp_path/'state')
    try:
        a=put(app,internal_topology());b=put(app,internal_topology())
        first=app.analysis(a,at=AT);second=app.analysis(b,at=AT)
        page=app.records(limit=2)
        assert [row['id'] for row in page['records']]==[a,b] and page['has_more']
        late=app.analysis(a,at=AT)
        next_page=app.records(after=page['next_after'],watermark=page['watermark'],limit=2)
        assert [row['id'] for row in next_page['records']]==[first['id'],second['id']] and not next_page['has_more']
        selected=app.records(kind='analysis',snapshot=a)
        assert [row['id'] for row in selected['records']]==[first['id'],late['id']]
        assert all(row['sha256']==app.report(row['id'])['sha256'] for row in selected['records'])
        assert not app.records(kind='not_a_stored_kind')['records'] and app._gpu is None
    finally:app.close()


@pytest.mark.parametrize('bad',[dict(after=-1),dict(after=False),dict(limit=0),dict(limit=101),dict(watermark=999),dict(kind="x' OR 1=1 --"),dict(after=5,watermark=0)])
def test_catalog_invalid_filters_do_not_query_unbounded_or_modify_state(tmp_path,bad):
    app=App(tmp_path/'state')
    try:
        put(app,internal_topology());before=app.store.verify()
        with pytest.raises(Error):app.records(**bad)
        assert app.store.verify()==before
    finally:app.close()


def test_catalog_live_cli_sdk_and_unknown_filters_are_real_requests(tmp_path):
    root=Path(__file__).resolve().parents[1]
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();client=Client(server.server_port)
    try:
        s=client.request('/api/ingest',dict(filename='declared-test.json',text=json.dumps(internal_topology())))['id']
        analysis=client.task('analyze',snapshot=s,at=AT)
        output=subprocess.run([sys.executable,'launch.py','records','--kind','analysis','--snapshot',s,'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=30)
        assert output.returncode==0 and json.loads(output.stdout)['records'][0]['id']==analysis['id']
        assert client.records(kind='analysis',snapshot=s)['records'][0]['id']==analysis['id']
        with pytest.raises(Error):client.get('records',removed='read-call')
        with pytest.raises(Error):client.request('/api/records?limit=1&limit=2')
        with pytest.raises(Error):client.request('/api/records?limit=')
        with pytest.raises(Error):client.request('/api/records?unknown=')
        assert server.app._gpu is None
    finally:server.shutdown();server.server_close();thread.join()


@pytest.mark.skipif(os.name!='nt',reason='Actual native Windows PowerShell launcher')
def test_native_powershell_launches_new_workflow_from_directory_with_spaces(tmp_path):
    root=Path(__file__).resolve().parents[1]
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();client=Client(server.server_port)
    try:
        a,b=[client.request('/api/ingest',dict(filename='declared-test.json',text=json.dumps(internal_topology())))['id'] for _ in range(2)]
        directory=tmp_path/'operator working directory';directory.mkdir()
        values=directory/'actual request file.json';values.write_text(json.dumps([dict(id='actual-read',source='alice',target='reader',scope='read')]),encoding='utf-8')
        shell=shutil.which('pwsh') or shutil.which('powershell')
        assert shell,'Actual PowerShell must be installed for this Windows launcher check'
        result=subprocess.run([shell,'-NoLogo','-NoProfile','-File',str(root/'run.ps1'),'access-diff',a,b,str(values),'--at',AT,'--port',str(server.server_port)],cwd=directory,capture_output=True,text=True,timeout=45)
        assert result.returncode==0,(result.stdout,result.stderr)
        output=json.loads(result.stdout)
        assert output['kind']=='access_regression' and not output['payload']['newly_allowed'] and not output['payload']['newly_denied']
        assert server.app._gpu is None
    finally:server.shutdown();server.server_close();thread.join()


def test_catalog_recovers_completed_subreports_after_actual_composite_failure(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();first=put(app,t)
        t['nodes']=[n for n in t['nodes'] if n['id']!='bob'];t['edges']=[e for e in t['edges'] if e['id']!='send-call'];second=put(app,t)
        app.set_policy(dict(version=1,route_rules=[dict(id='govern-bob',source='bob',target='sender',mode='authority',effect='deny')]),0)
        contract=app.contract_create(first,dict(version=1,assertions=[dict(id='actual-read',source='alice',target='reader',reachable=True)]),'Actual partial-suite requirements')
        with pytest.raises(Error,match='unknown node'):app.contract_suite([first,second],contract['id'],[dict(id='actual-case')],at=AT)
        recovered=app.records(kind='contract_run',snapshot=first)['records']
        assert len(recovered)==1 and app.report(recovered[0]['id'])['payload']['passed']
        assert not app.records(kind='contract_suite')['records'] and app.store.integrity()['valid']
    finally:app.close()
