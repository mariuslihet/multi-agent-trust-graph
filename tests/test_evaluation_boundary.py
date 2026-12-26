import json,threading
import pytest
from trustgraph.app import App
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server
from conftest import AT

def test_hidden_edge_removal_cannot_change_public_analysis_or_workflow(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id'];edges=[e['id'] for e in app.snapshot(s)['payload']['topology']['edges']]
        with pytest.raises(Error,match='public evaluation'):app.analysis(s,at=AT,removed=edges)
        with pytest.raises(Error,match='public evaluation'):app.quarantine_plan(s,['worker'],at=AT,removed=edges)
        assert app.store.count('analysis')==0 and app.store.count('quarantine_plan')==0
        assert app.analysis(s,at=AT)['payload']['gate_decision']=='BLOCK'
    finally:app.close()

def test_scoped_path_enumeration_and_dominators_use_the_same_projection(topology_value,tmp_path):
    topology_value['edges'].append(dict(id='unscoped-bypass',source='entry',target='admin',kind='INVOKES',scopes=['read']))
    app=App(tmp_path/'state')
    try:
        s=app.ingest(raw=json.dumps(topology_value).encode(),filename='declared-scope-query-test.json')['id']
        r=app.query(s,'entry','admin',scope='admin',all_paths=True,at=AT)
        assert [p['edges'] for p in r['paths']]==[['delegate','invoke']] and r['dominators']['nodes']==['worker']
        unscoped=app.query(s,'entry','admin',all_paths=True,at=AT);assert len(unscoped['paths'])==2 and unscoped['dominators']['nodes']==[]
        with pytest.raises(Error):app.query(s,'entry','admin',all_paths='false',at=AT)
        with pytest.raises(Error):app.analysis(s,review='false',at=AT)
    finally:app.close()

def test_actual_api_rejects_unrecorded_what_if_parameters(source_file,tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        s=c.request('/api/ingest',dict(filename=source_file.name,text=source_file.read_text(encoding='utf-8')))['id'];edges=[e['id'] for e in c.get('snapshot',id=s)['payload']['topology']['edges']]
        with pytest.raises(Error,match='public evaluation'):c.task('analyze',snapshot=s,removed=edges,at=AT)
        assert c.get('jobs')['jobs'][0]['status']=='FAILED' and server.app.store.count('analysis')==0 and server.app._gpu is None
    finally:server.shutdown();server.server_close();thread.join()

@pytest.mark.parametrize('bad',[dict(at=False),dict(at=''),dict(approvals=False),dict(approvals='')])
def test_falsey_malformed_evaluation_values_are_not_silently_substituted(source_file,tmp_path,bad):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id']
        with pytest.raises(Error):app.analysis(s,**bad)
        assert app.store.count('analysis')==0
    finally:app.close()
