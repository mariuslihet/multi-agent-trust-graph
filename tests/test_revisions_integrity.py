import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from conftest import AT

def test_actual_atomic_revisions_and_dangling_endpoints(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file);operations=[dict(op='remove',kind='edge',id='invoke'),dict(op='remove',kind='node',id='admin')]
        p=app.revision_plan(s['id'],operations,at=AT)
        assert p['payload']['result_topology_sha256'] and p['payload']['applicable']
        with pytest.raises(Error,match='digest'):app.apply_revision(p['id'],'0'*64)
        r=app.apply_revision(p['id'],p['payload']['plan_sha256']);assert r['payload']['parent']==s['id'] and len(r['payload']['topology']['nodes'])==5
        assert len(app.snapshot(s['id'])['payload']['topology']['nodes'])==6
        assert app.snapshot(r['id'])==r and app.store.integrity()['records_verified']==3
        with pytest.raises(Error):app.revision_plan(s['id'],[dict(op='remove',kind='node',id='worker')],at=AT)
        with pytest.raises(Error):app.revision_plan(s['id'],[dict(op='replace',kind='edge',id='missing',value={})],at=AT)
        with pytest.raises(Error):app.revision_plan(s['id'],[dict(op='remove',kind='edge',id='invoke',value={})],at=AT)
    finally:app.close()

def test_source_check_distinguishes_formatting_from_actual_graph_change(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file);raw=source_file.read_bytes()
        assert app.source_check(s['id'],raw,source_file.name)['payload']['decision']=='PASS'
        value=json.loads(raw);formatted=json.dumps(value,indent=2).encode();check=app.source_check(s['id'],formatted,'actual-format.json')['payload']
        assert not check['raw_match'] and check['semantic_match'] and check['decision']=='BLOCK'
        value['edges'].pop();changed=app.source_check(s['id'],json.dumps(value).encode(),'actual-change.json')['payload']
        assert not changed['semantic_match']
    finally:app.close()

def test_inventory_deletion_fails_deep_verification(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file);record=app.analysis(s['id'],at=AT)
        assert app.store.integrity()['records_verified']==2
        with app.store.db:app.store.db.execute('DELETE FROM records WHERE id=?',(record['id'],))
        with pytest.raises(Error,match='inventory'):app.store.integrity()
    finally:app.close()

def test_policy_unknown_zone_is_never_silently_ignored(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)
        with pytest.raises(Error,match='unknown trust zone'):app.analysis(s['id'],dict(version=1,forbidden_crossings=[['typo','core']]),at=AT)
    finally:app.close()
