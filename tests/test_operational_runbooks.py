import copy
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put
from conftest import AT


def spec(snapshot):return dict(version=1,stages=[dict(id='lineage',operation='lineage-audit',input=dict(snapshot=snapshot)),dict(id='graph',operation='analyze',input=dict(snapshot=snapshot))])


def test_real_runbook_creates_actual_checkpoints_and_complete_stage_receipts(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());book=app.runbook_create(spec(s),'Actual runbook');run=app.runbook_run(book['id'],at=AT)
        assert run['payload']['status']=='COMPLETE' and len(run['payload']['completed'])==2
        checkpoint=app.report(run['payload']['checkpoint']);status=app.runbook_status(checkpoint['id'])
        assert status['recorded_status']=='COMPLETE' and not status['remaining']
        for row in checkpoint['payload']['completed']:assert app.report(row['result'])['sha256']==row['sha256']
        with pytest.raises(Error,match='completed'):app.runbook_resume(checkpoint['id'],checkpoint['sha256'])
        assert app.bundle_check(app.evidence_bundle([run['id']])['id'])['valid'] and app._gpu is None
    finally:app.close()


def test_blocked_actual_runbook_reuses_only_verified_prefix_on_resume(tmp_path):
    directory=tmp_path/'state';app=App(directory)
    s=put(app,internal_topology());book=app.runbook_create(spec(s),'Actual blocked sequence',policy=dict(version=1,forbidden_crossings=[['absent','internal']]))
    first=app.runbook_run(book['id'],at=AT);checkpoint=app.report(first['payload']['checkpoint']);assert first['payload']['status']=='BLOCKED' and app.store.count('lineage_audit')==1
    app.close();app=App(directory)
    try:
        resumed=app.runbook_resume(checkpoint['id'],checkpoint['sha256'])
        assert resumed['payload']['status']=='BLOCKED' and app.store.count('lineage_audit')==1
        next_checkpoint=app.report(resumed['payload']['checkpoint']);assert next_checkpoint['payload']['last_attempt']['error']['code']=='POLICY'
        assert app.store.integrity()['valid']
        app.set_policy(dict(version=1,denied_scopes=['read']),0)
        with pytest.raises(Error,match='changed'):app.runbook_resume(checkpoint['id'],checkpoint['sha256'])
    finally:app.close()


@pytest.mark.parametrize('bad',[dict(id='bad',operation='permit-consume',input={}),dict(id='bad',operation='__getattribute__',input={}),dict(id='bad',operation='analyze',input=dict(snapshot='0'*32,removed=[]))])
def test_runbooks_cannot_smuggle_mutations_or_internal_filters(tmp_path,bad):
    app=App(tmp_path/'state')
    try:
        with pytest.raises(Error):app.runbook_create(dict(version=1,stages=[bad]),'Invalid actual input')
        assert app.store.count('runbook')==0
    finally:app.close()


def test_requested_review_failure_is_real_and_not_replaced_with_an_answer(tmp_path):
    app=App(tmp_path/'state',manifest=tmp_path/'not-configured.json')
    try:
        s=put(app,internal_topology());book=app.runbook_create(dict(version=1,stages=[dict(id='model',operation='analyze',input=dict(snapshot=s))]),'Actual unavailable model')
        run=app.runbook_run(book['id'],review=True,at=AT);checkpoint=app.report(run['payload']['checkpoint'])
        assert run['payload']['decision']=='BLOCK' and checkpoint['payload']['next_stage']==0
        analysis=app.report(checkpoint['payload']['last_attempt']['result']);assert analysis['payload']['review']['status']=='UNAVAILABLE'
        assert app.gpu.process is None
    finally:app.close()
