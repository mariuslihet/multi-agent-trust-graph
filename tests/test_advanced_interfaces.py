"""Actual subprocesses and authenticated loopback tasks for every added command."""
import json,subprocess,sys,threading
from pathlib import Path
import pytest
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server
from trustgraph.advanced import ADVANCED_OPERATIONS
from advanced_inputs import internal_topology, request
from conftest import AT


def test_all_advanced_cli_operations_use_actual_jobs_and_files(tmp_path):
    root=Path(__file__).resolve().parents[1]
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();client=Client(server.server_port)
    try:
        caps=client.capabilities();assert set(ADVANCED_OPERATIONS)<={row['operation'] for row in caps['operations']}
        t=internal_topology()
        def ingest(value):return client.request('/api/ingest',dict(filename='declared-interface-test.json',text=json.dumps(value)))['id']
        a,b,c=[ingest(t) for _ in range(3)]
        def file(name,value):
            path=tmp_path/name;path.write_text(json.dumps(value),encoding='utf-8');return path
        def cli(*args,code=0):
            process=subprocess.run([sys.executable,'launch.py',*map(str,args),'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=45)
            assert process.returncode==code,(args,process.stdout,process.stderr)
            return json.loads(process.stdout)
        plan=cli('merge-plan',a,b,c,'--name','Actual interface merge','--at',AT)
        merged=cli('workflow-apply',plan['id'],'--expected-sha256',plan['payload']['plan_sha256'])
        life=file('operator lifetimes.json',dict(changes=[dict(edge='read-call',expires_at='2027-01-01T00:00:00Z')]))
        assert cli('lifetime-plan',a,life,'--at',AT)['payload']['applicable']
        control=file('operator conditions.json',dict(changes=[dict(edge='read-call',approval='reviewed')]))
        assert cli('control-plan',a,control,'--at',AT)['payload']['applicable']
        impact=file('operator assertions.json',[dict(kind='approval',id='reviewed')])
        assert cli('control-impact',a,impact,'--approval','reviewed','--at',AT)['payload']['withdrawals']
        values=file('actual requests.json',[request()])
        assert not cli('access-diff',a,b,values,'--at',AT)['payload']['newly_allowed']
        assert cli('access-windows',a,values,AT,'2026-12-25T12:01:00Z')['payload']['decision']=='PASS'
        spec=file('actual contract.json',dict(version=1,assertions=[dict(id='actual-read',source='alice',target='reader',reachable=True)]))
        contract=cli('contract-create',a,spec,'--title','Actual operator requirements')
        cases=file('actual cases.json',[dict(id='current')])
        suite=cli('contract-suite',contract['id'],cases,a,b,'--at',AT);assert suite['payload']['passed']
        assert cli('finding-history',a,b,'--at',AT)['payload']['decision']=='PASS'
        assert cli('scc-audit',a,'--at',AT)['payload']['components']
        assert not cli('zone-audit',a,'--at',AT)['payload']['direct_crossings']
        assert cli('coalition-audit',a,'--actor','alice','--actor','bob','--scope','read','--scope','send','--at',AT)['payload']['minimum_members']==2
        assert cli('policy-lint',a,'--at',AT)['payload']['structurally_valid']
        p=file('actual request policy.json',dict(version=1,denied_scopes=['read']))
        controls=file('actual ablation.json',[dict(collection='denied_scopes',id='read')])
        assert cli('policy-ablation',a,controls,'--policy',p,'--at',AT)['payload']['controls']
        boundaries=file('actual boundaries.json',[dict(id='reader-only',actors=['alice'],targets=['reader'],scopes=['read'])])
        assert cli('boundary-audit',a,boundaries,'--at',AT)['payload']['passed']
        observed=tmp_path/'actual events.jsonl';observed.write_text(json.dumps(dict(id='actual-event',session='actual-session',time=AT,edge='read-call',source='alice',target='reader',scope='read'))+'\n',encoding='utf-8')
        trace=cli('causal-trace',a,observed)
        assert cli('trace-gate',trace['id'])['payload']['decision']=='PASS'
        replay=cli('trace-replay',trace['id'],b)
        assert cli('trace-diff',trace['id'],replay['payload']['replayed_report'])['payload']['changed']==[]
        assert cli('session-audit',a,trace['id'],'--at',AT)['payload']['unique_events']==1
        assert cli('lineage-audit',merged['id'])['payload']['links']
        failed=file('actual failures.json',dict(routes=[dict(source='alice',target='reader')],failures=[dict(kind='edge',id='read-call')]))
        assert not cli('failure-sweep',a,failed,'--at',AT,code=2)['payload']['passed']
        analysis=cli('analyze',a,'--at',AT)
        assert cli('analysis-verify',analysis['id'])['payload']['passed']
        for result in [suite,replay,plan]:
            bundle=client.evidence_bundle([result['id']]);assert client.bundle_check(bundle['id'])['valid']
        assert client.get('verify')['valid'] and server.app._gpu is None
        assert client.lineage_audit(merged['id'])['payload']['links']
        assert client.analysis_verify(analysis['id'])['payload']['passed']
    finally:server.shutdown();server.server_close();thread.join()


def test_new_operations_cannot_smuggle_internal_filters_or_unknown_methods(tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();client=Client(server.server_port)
    try:
        s=client.request('/api/ingest',dict(filename='declared-test.json',text=json.dumps(internal_topology())))['id']
        with pytest.raises(Error,match='public evaluation'):client.scc_audit(s,removed=['read-call'],at=AT)
        with pytest.raises(Error):client.task('analysis_verify',analysis='0'*32)
        with pytest.raises(Error):client.control_plan(s,[dict(edge='read-call',approval=None)],at=AT)
        assert server.app._gpu is None
    finally:server.shutdown();server.server_close();thread.join()
