import copy,hashlib,itertools,json,sqlite3,threading
from pathlib import Path
import pytest
from blake3 import blake3
from trustgraph.app import App
from trustgraph.common import Error,sha
from trustgraph.model import topology,policy
from conftest import AT

def test_actual_files_hashes_immutable_snapshots_and_restart(source_file,tmp_path):
    app=App(tmp_path/'state');raw=source_file.read_bytes()
    try:
        first=app.ingest(source_file);second=app.ingest(source_file)
        assert first['id']!=second['id'] and first['payload']['source']['sha256']==hashlib.sha256(raw).hexdigest()
        assert first['payload']['source']['blake3']==blake3(raw).hexdigest()
        report=app.analysis(first['id'],at=AT)
        assert report['payload']['gate_decision']=='BLOCK' and app._gpu is None
        assert len({f['id'] for f in report['payload']['findings']})==len(report['payload']['findings'])
        assert app.report(report['id'])==report and app.snapshot(first['id'])==first
        assert source_file.read_bytes()==raw and app.store.verify()['valid']
    finally:app.close()
    reopened=App(tmp_path/'state')
    try:assert reopened.snapshot(first['id'])==first and reopened.report(report['id'])==report
    finally:reopened.close()

def test_source_and_index_tampering_are_detected(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        r=app.ingest(source_file);db=app.store.db
        old=db.execute('SELECT body FROM nodes WHERE snapshot=? AND id=?',(r['id'],'entry')).fetchone()[0]
        with db:db.execute('UPDATE nodes SET body=? WHERE snapshot=? AND id=?',('{}',r['id'],'entry'))
        with pytest.raises(Error,match='Indexed graph'):app.snapshot(r['id'])
        with db:db.execute('UPDATE nodes SET body=? WHERE snapshot=? AND id=?',(old,r['id'],'entry'))
        with db:db.execute('UPDATE sources SET raw=? WHERE snapshot=?',(b'changed',r['id']))
        with pytest.raises(Error,match='Source bytes'):app.snapshot(r['id'])
    finally:app.close()

@pytest.mark.parametrize('which',['body','record_hash','audit_body','audit_tail','jsonl','jsonl_tail'])
def test_real_database_and_jsonl_tampering(source_file,tmp_path,which):
    app=App(tmp_path/'state')
    try:
        r=app.ingest(source_file);app.analysis(r['id'],at=AT);db=app.store.db
        with db:
            if which=='body':db.execute('UPDATE records SET body=? WHERE id=?',('{}',r['id']))
            elif which=='record_hash':db.execute('UPDATE records SET digest=? WHERE id=?',('0'*64,r['id']))
            elif which=='audit_body':db.execute('UPDATE audit SET body=? WHERE seq=1',('{}',))
            elif which=='audit_tail':db.execute('DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)')
        if which=='jsonl':app.store.audit_path.write_text('{}\n')
        elif which=='jsonl_tail':app.store.audit_path.write_text(app.store.audit_path.read_text().splitlines()[0]+'\n')
        with pytest.raises((Error,KeyError)):app.snapshot(r['id'])
    finally:app.close()

def test_exclusive_state_lease(tmp_path):
    app=App(tmp_path/'state')
    try:
        with pytest.raises(Error,match='already open'):App(tmp_path/'state')
    finally:app.close()

def test_bound_removal_plan_before_after_and_required_route(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        r=app.ingest(source_file);cut=app.cut(r['id'],'entry','admin',at=AT)
        assert cut['payload']['solution']['verified']
        p=app.removal_plan(r['id'],['delegate'],at=AT)
        assert p['payload']['eliminated']
        with pytest.raises(Error,match='digest'):app.apply_removal(p['id'],'0'*64)
        child=app.apply_removal(p['id'],p['payload']['plan_sha256'])
        assert child['payload']['parent']==r['id'] and len(app.snapshot(r['id'])['payload']['topology']['edges'])==6
        assert not app.query(child['id'],'entry','admin',at=AT)['path']
        required=policy(dict(version=1,required_paths=[['entry','admin']]))
        blocked=app.removal_plan(r['id'],['delegate'],required,at=AT)
        assert not blocked['payload']['applicable']
        with pytest.raises(Error,match='required'):app.apply_removal(blocked['id'],blocked['payload']['plan_sha256'])
        c=app.cut(r['id'],'entry','admin',policy=required,at=AT);assert not c['payload']['applicable']
    finally:app.close()

def test_diff_new_same_pair_route_and_same_context(topology_value,tmp_path):
    app=App(tmp_path/'state')
    try:
        def ingest(t):return app.ingest(raw=json.dumps(t).encode(),filename='actual-test-topology.json')['id']
        old=ingest(topology_value)
        topology_value['edges'].append(dict(id='parallel',source='entry',target='worker',kind='DELEGATES_TO'))
        new=ingest(topology_value);delta=app.diff(old,new,at=AT)['payload']
        assert delta['changes']['edges']['added']==['parallel'] and delta['new_routes'] and delta['decision']=='BLOCK'
        assert all('parallel' in x['witness']['edges'] for x in delta['new_routes'])
        before=app.report(app.report(app.store.list('diff')[0]['id'])['payload']['baseline_analysis'])['payload']
        after=app.report(app.store.list('diff')[0]['payload']['candidate_analysis'])['payload']
        assert before['evaluation']==after['evaluation']==delta['evaluation']
        same=app.diff(old,old,at=AT)['payload'];assert same['decision']=='PASS' and not same['new_findings'] and not same['new_routes'] and same['candidate_decision']=='BLOCK'
    finally:app.close()

def test_positive_authorization_requires_source_target_and_path_scopes(tmp_path):
    value=dict(version=1,name='Declared internal scope test',zones=[dict(id='internal',tier=2)],nodes=[dict(id='caller',kind='agent',zone='internal',scopes=['read']),dict(id='tool',kind='tool',zone='internal',scopes=['read'])],edges=[dict(id='invoke',source='caller',target='tool',kind='INVOKES',scopes=['read'])])
    app=App(tmp_path/'state')
    try:
        r=app.ingest(raw=json.dumps(value).encode(),filename='operator.json');identifier=r['id']
        assert app.authorize(identifier,'caller','tool','read',at=AT)['payload']['decision']=='ALLOW'
        deny=app.authorize(identifier,'caller','tool','delete',at=AT)['payload'];assert deny['decision']=='DENY' and len(deny['reasons'])==3
        assert app.authorize(identifier,'caller','tool','read',dict(version=1,denied_scopes=['read']),at=AT)['payload']['decision']=='DENY'
        with pytest.raises(Error):app.authorize(identifier,'caller','tool','*',at=AT)
        assert app._gpu is None
    finally:app.close()

def test_real_exports_escaped_and_repeatable(source_file,tmp_path):
    from xml.etree import ElementTree as ET
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file);report=app.analysis(s['id'],at=AT)
        raw,_=app.export(report['id'],'json');assert json.loads(raw)==report
        raw,_=app.export(s['id'],'graphml');root=ET.fromstring(raw);assert len(root.findall('.//{http://graphml.graphdrawing.org/xmlns}node'))==6
        raw,_=app.export(report['id'],'csv');assert b'DATA_LEAKAGE' in raw
    finally:app.close()
