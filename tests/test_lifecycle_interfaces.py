import json,subprocess,sys,threading
from pathlib import Path
from trustgraph.client import Client
from trustgraph.web import make_server
from trustgraph.lifecycle import LIFECYCLE_OPERATIONS
from advanced_inputs import internal_topology
from conftest import AT


def test_all_lifecycle_commands_use_actual_cli_http_jobs_and_files(tmp_path):
    root=Path(__file__).resolve().parents[1];server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();client=Client(server.server_port)
    try:
        assert set(LIFECYCLE_OPERATIONS)<={row['operation'] for row in client.capabilities()['operations']}
        s=client.request('/api/ingest',dict(filename='actual-input.json',text=json.dumps(internal_topology())))['id'];called=set()
        def file(name,value):
            path=tmp_path/name;path.write_text(json.dumps(value),encoding='utf-8');return path
        def cli(*args,code=0):
            result=subprocess.run([sys.executable,'launch.py',*map(str,args),'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=45)
            assert result.returncode==code,(args,result.stdout,result.stderr);called.add(args[0]);return json.loads(result.stdout)
        reference=cli('reference-set','head',s,'--expected-revision',0);assert cli('reference-show','head')['id']==reference['id']
        assert len(cli('reference-list')['references'])==len(cli('reference-history','head')['revisions'])==1
        manifest=cli('reference-capture','head');assert cli('reference-drift',manifest['id'])['payload']['decision']=='PASS'
        assert cli('reference-diff','head',s,'--at',AT)['payload']['decision']=='PASS'
        plan=cli('promotion-plan','head',s,'--expected-revision',1,'--at',AT);assert cli('promotion-apply',plan['id'],'--expected-sha256',plan['payload']['plan_sha256'])['payload']['revision']==2
        assert cli('reference-drift',manifest['id'],code=2)['payload']['decision']=='BLOCK'
        assert cli('reference-assess','head','--at',AT)['payload']['decision']=='PASS'
        cli('reference-retire','head','--expected-revision',2,'--reason','Actual interface retirement')
        cli('reference-set','head',s,'--expected-revision',3)
        actual_source=file('actual replacement topology.json',dict(internal_topology(),name='Actual replacement input'))
        refresh=cli('source-refresh-plan',s,actual_source,'--at',AT);assert cli('plan-verify',refresh['id'])['payload']['passed']
        access=file('actual proposed access.json',[dict(id='read',source='alice',target='reader',scope='read')]);assert cli('plan-access',refresh['id'],access)['payload']['decision']=='PASS'
        graph_contract=client.task('contract-create',snapshot=s,spec=dict(version=1,assertions=[dict(id='route',source='alice',target='reader',reachable=True,scope='read')]),title='Actual prospective route requirement')
        assert cli('plan-contract',refresh['id'],graph_contract['id'])['payload']['decision']=='PASS'
        contexts=file('actual proposed contexts.json',[dict(id='captured')]);assert cli('plan-scenarios',refresh['id'],contexts)['payload']['decision']=='PASS'
        assert cli('plan-compare',refresh['id'],refresh['id'])['payload']['changes']['edges']==dict(added=[],removed=[],changed=[])
        child=cli('workflow-apply',refresh['id'],'--expected-sha256',refresh['payload']['plan_sha256']);assert child['payload']['source']['filename']==actual_source.name
        event=dict(id='supplied-event',time=AT,edge='read-call',source='alice',target='reader',scope='read',outcome='allowed')
        trace=client.request('/api/trace',dict(snapshot=s,filename='actual-evidence.jsonl',text=json.dumps(event)+'\n'))
        spec=file('actual event requirements.json',dict(version=1,rules=[dict(id='seen',kind='count',selector=dict(basis='all'),minimum=1)]))
        contract=cli('event-contract-create',spec,'--title','Actual interface event requirements')
        assert cli('event-contract-run',s,contract['id'],trace['id'])['payload']['decision']=='PASS'
        cases=file('actual evidence cases.json',[dict(id='selected',snapshot=s,reports=[trace['id']])]);assert cli('event-contract-suite',contract['id'],cases)['payload']['decision']=='PASS'
        window=cli('trace-window',s,AT,'2026-12-25T12:01:00Z',trace['id'])
        assert cli('evidence-conflicts',s,trace['id'],window['id'])['payload']['decision']=='PASS'
        assert cli('event-timeline',s,trace['id'],'--group-by','source')['payload']['events']==1
        budget=file('actual reachability budgets.json',[dict(id='one',actors=['alice'],scopes=['read'],maximum_targets=1)])
        assert cli('trust-budget-audit',s,budget,'--at',AT)['payload']['passed']
        topology=internal_topology();topology['edges']=[dict(id='delegate',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='invoke',source='bob',target='reader',kind='INVOKES',scopes=['read'])]
        mediated=client.request('/api/ingest',dict(filename='actual-mediated-input.json',text=json.dumps(topology)))['id']
        isolation=file('actual weighted nodes.json',dict(routes=[dict(source='alice',target='reader',scope='read')],candidates=[dict(node='bob',cost=1)]))
        assert cli('node-containment-plan',mediated,isolation,'--at',AT)['payload']['selected_nodes']==['bob']
        assert set(LIFECYCLE_OPERATIONS)<=called and client.reference_show('head')['payload']['revision']==4
        assert client.get('verify')['valid'] and server.app._gpu is None
    finally:server.shutdown();server.server_close();thread.join()
