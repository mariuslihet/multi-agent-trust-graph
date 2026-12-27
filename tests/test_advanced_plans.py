import copy
import pytest
from trustgraph.app import App
from trustgraph.common import Error, sha
from advanced_inputs import internal_topology, put
from conftest import AT


def test_three_way_merge_coalesces_only_independent_object_changes(tmp_path):
    app = App(tmp_path/'state')
    try:
        t=internal_topology(); base=put(app,t)
        a=copy.deepcopy(t); a['nodes'][0]['label']='Operator left label'; left=put(app,a)
        b=copy.deepcopy(t); b['nodes'][1]['label']='Operator right label'; right=put(app,b)
        plan=app.merge_plan(base,left,right,'Explicit merged architecture',at=AT)
        assert plan['payload']['applicable'] and len(plan['payload']['changes'])==2
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        nodes={row['id']:row for row in child['payload']['topology']['nodes']}
        assert nodes['alice']['label']=='Operator left label' and nodes['bob']['label']=='Operator right label'
        assert child['payload']['parent']==base and len(app.snapshot(base)['payload']['topology']['edges'])==2
        assert app.store.integrity()['valid']
    finally:app.close()


@pytest.mark.parametrize('take',['base','left','right','delete'])
def test_divergent_edits_require_exact_explicit_resolution(tmp_path,take):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();base=put(app,t)
        a=copy.deepcopy(t);a['nodes'][-1]['label']='left';left=put(app,a)
        b=copy.deepcopy(t);b['nodes'][-1]['label']='right';right=put(app,b)
        with pytest.raises(Error,match='Explicit resolution'):app.merge_plan(base,left,right,'Conflict',at=AT)
        plan=app.merge_plan(base,left,right,'Chosen conflict',resolutions=[dict(kind='nodes',id='vault',take=take)],at=AT)
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        nodes={row['id']:row for row in child['payload']['topology']['nodes']}
        if take=='delete':assert 'vault' not in nodes
        else:assert nodes['vault']['label']=={'base':'vault','left':'left','right':'right'}[take]
    finally:app.close()


def test_delete_edit_conflict_and_dangling_result_are_never_guessed(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();base=put(app,t)
        a=copy.deepcopy(t);a['edges']=a['edges'][1:];a['nodes']=[n for n in a['nodes'] if n['id']!='reader'];left=put(app,a)
        b=copy.deepcopy(t);b['nodes'][2]['label']='Changed reader';right=put(app,b)
        with pytest.raises(Error):app.merge_plan(base,left,right,'Must choose',at=AT)
        resolution=[dict(kind='nodes',id='reader',take='right')]
        plan=app.merge_plan(base,left,right,'Restore node only',resolutions=resolution,at=AT)
        assert not any(e['id']=='read-call' for e in plan['payload']['result_topology']['edges'])
        with pytest.raises(Error,match='real divergent'):app.merge_plan(base,left,right,'Unused choice',resolutions=resolution+[dict(kind='edges',id='send-call',take='base')],at=AT)
        c=copy.deepcopy(t);c['nodes'][2]['label']='another';other=put(app,c)
        with pytest.raises(Error):app.merge_plan(base,right,other,'Dangling deletion',resolutions=[dict(kind='nodes',id='reader',take='delete')],at=AT)
    finally:app.close()


def test_lifetime_narrowing_binds_exact_window_and_preservation(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0]['expires_at']='2026-12-25T13:00:00Z';s=put(app,t)
        p=app.lifetime_plan(s,[dict(edge='read-call',expires_at='2026-12-25T12:30:00Z')],required=[dict(source='alice',target='reader',scope='read')],at=AT)
        child=app.workflow_apply(p['id'],p['payload']['plan_sha256'])
        assert app.query(child['id'],'alice','reader',scope='read',at='2026-12-25T12:30:00Z')['path'] is None
        for change in [dict(edge='read-call',expires_at=None),dict(edge='read-call',expires_at='2026-12-25T14:00:00Z'),dict(edge='read-call',not_before='2026-12-25T14:00:00Z')]:
            with pytest.raises(Error):app.lifetime_plan(s,[change],at=AT)
        blocked=app.lifetime_plan(s,[dict(edge='read-call',expires_at='2026-12-25T11:00:00Z')],required=[dict(source='alice',target='reader')],at=AT)
        assert not blocked['payload']['applicable']
        with pytest.raises(Error):app.workflow_apply(blocked['id'],blocked['payload']['plan_sha256'])
    finally:app.close()


@pytest.mark.parametrize('operation',['lifetime','merge'])
def test_advanced_publication_is_stale_after_policy_change(tmp_path,operation):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();s=put(app,t)
        if operation=='lifetime':plan=app.lifetime_plan(s,[dict(edge='read-call',expires_at='2027-01-01T00:00:00Z')],at=AT)
        else:plan=app.merge_plan(s,put(app,t),put(app,t),'Three actual records',at=AT)
        app.set_policy(dict(version=1,denied_scopes=['purge']),0)
        with pytest.raises(Error,match='policy changed'):app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
    finally:app.close()


def test_transitive_lineage_includes_original_and_all_merge_sources(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();s=put(app,t);old=app.removal_plan(s,['send-call'],at=AT)
        pruned=app.apply_removal(old['id'],old['payload']['plan_sha256'])
        revision=app.revision_plan(pruned['id'],[dict(op='replace',kind='node',id='vault',value=dict(id='vault',kind='resource',zone='internal',label='Revised vault',scopes=['read']))],at=AT)
        revised=app.apply_revision(revision['id'],revision['payload']['plan_sha256'])
        other=put(app,t)
        merged=app.merge_plan(s,revised['id'],other,'Actual ancestry',at=AT)
        child=app.workflow_apply(merged['id'],merged['payload']['plan_sha256'])
        report=app.lineage_audit(child['id'])['payload']
        assert {n['id'] for n in report['ancestors']}=={s,pruned['id'],revised['id'],other,child['id']}
        assert set(report['roots'])=={s,other}
        bundle=app.evidence_bundle([app.lineage_audit(child['id'])['id']]);assert app.bundle_check(bundle['id'])['valid']
    finally:app.close()

@pytest.mark.parametrize('which',['plan_hash','result_body','blocked_plan'])
def test_lineage_refuses_inconsistent_publication_even_with_intact_creation_receipts(tmp_path,which):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology())
        original=app.lifetime_plan(s,[dict(edge='read-call',expires_at='2027-01-01T00:00:00Z')],at=AT)
        payload=copy.deepcopy(original['payload'])
        if which=='plan_hash':payload['plan_sha256']='0'*64
        else:
            if which=='result_body':payload['result_topology']['name']='Explicit inconsistent plan input'
            else:payload['applicable']=False
            payload['plan_sha256']=sha({key:value for key,value in payload.items() if key!='plan_sha256'})
        inconsistent=app.store.put('lifetime_plan',payload)
        child=app.store.put('snapshot',dict(topology=original['payload']['result_topology'],source=None,origin='declared-invalid-publication-test',parent=s,plan=inconsistent['id']))
        assert app.store.get(child['id'])['receipt'] and app.snapshot(child['id'])
        with pytest.raises(Error,match='plan|Plan'):app.lineage_audit(child['id'])
        assert app.store.count('lineage_audit')==0
    finally:app.close()
