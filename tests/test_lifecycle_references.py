import json,threading
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put
from conftest import AT


def test_actual_reference_cas_retirement_reactivation_history_and_reopen(tmp_path):
    app=App(tmp_path/'state');s=put(app,internal_topology())
    first=app.reference_set('production',s,0);assert first['payload']['revision']==1
    with pytest.raises(Error,match='moved'):app.reference_set('production',s,0)
    retired=app.reference_retire('production',1,'Actual operator retirement');assert app.reference_list()['references']==[]
    assert app.reference_show('production')['payload']['state']=='RETIRED'
    with pytest.raises(Error):app.reference_retire('production',2,'Already retired')
    app.reference_set('production',s,2);assert len(app.reference_history('production')['revisions'])==3;app.close()
    app=App(tmp_path/'state')
    try:
        assert app.reference_show('production')['payload']['revision']==3
        assert app.store.integrity()['valid']
    finally:app.close()


def test_two_actual_threads_cannot_win_same_reference_revision(tmp_path):
    app=App(tmp_path/'state');results=[]
    try:
        s=put(app,internal_topology());app.reference_set('head',s,0)
        def move():
            try:results.append(app.reference_set('head',s,1)['kind'])
            except Error as error:results.append(error.code)
        threads=[threading.Thread(target=move) for _ in range(2)]
        for thread in threads:thread.start()
        for thread in threads:thread.join()
        assert sorted(results)==['STALE_REFERENCE','snapshot_reference']
    finally:app.close()


def test_actual_promotion_gates_staleness_manifests_and_evidence_closure(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());other=put(app,dict(internal_topology(),name='Actual candidate declaration'))
        app.reference_set('head',s,0);manifest=app.reference_capture(['head']);assert app.reference_drift(manifest['id'])['payload']['decision']=='PASS'
        assert app.reference_diff('head',other,at=AT)['payload']['decision']=='PASS'
        plan=app.promotion_plan('head',other,1,at=AT);assert plan['payload']['applicable']
        with pytest.raises(Error):app.promotion_apply(plan['id'],'0'*64)
        promoted=app.promotion_apply(plan['id'],plan['payload']['plan_sha256']);assert promoted['payload']['snapshot']==other
        assert app.reference_drift(manifest['id'])['payload']['heads'][0]['state']=='MOVED'
        with pytest.raises(Error):app.promotion_apply(plan['id'],plan['payload']['plan_sha256'])
        assessed=app.reference_assess(['head'],at=AT);assert assessed['payload']['decision']=='PASS'
        assert app.bundle_check(app.evidence_bundle([promoted['id'],assessed['id'],manifest['id']])['id'])['valid']
        plan=app.promotion_plan('head',s,2,at=AT);app.set_policy(dict(version=1,denied_scopes=['read']),0)
        with pytest.raises(Error):app.promotion_apply(plan['id'],plan['payload']['plan_sha256'])
        assert app.promotion_plan('head',s,2,at=AT)['payload']['decision']=='BLOCK'
    finally:app.close()


def test_reference_inventory_detects_actual_record_deletion(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());record=app.reference_set('head',s,0)
        with app.store.db:app.store.db.execute('DELETE FROM records WHERE id=?',(record['id'],))
        with pytest.raises(Error,match='inventory'):app.reference_list()
    finally:app.close()


def test_requested_promotion_review_missing_real_manifest_blocks_without_substitute(tmp_path):
    app=App(tmp_path/'state',manifest=tmp_path/'not-configured.json')
    try:
        s=put(app,internal_topology());app.reference_set('head',s,0)
        result=app.promotion_plan('head',s,1,review=True,at=AT)
        assert not result['payload']['applicable'] and result['payload']['decision']=='BLOCK' and app.gpu.process is None
        compared=app.report(result['payload']['source_report']);difference=app.report(compared['payload']['source_report'])
        assert all(app.report(difference['payload'][k])['payload']['review']['status']=='UNAVAILABLE' for k in ['baseline_analysis','candidate_analysis'])
    finally:app.close()
