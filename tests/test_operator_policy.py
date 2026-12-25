import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from conftest import AT

def test_per_request_policy_cannot_weaken_operator_controls(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        assert app.policy_control()['revision']==0
        active=app.set_policy(dict(version=1,max_delegation_hops=2,forbidden_crossings=[['worker','out']],denied_scopes=['admin'],block_severity='MEDIUM'),0)
        assert active['revision']==1
        with pytest.raises(Error,match='changed'):app.set_policy(dict(version=1),0)
        p=app.resolve_policy(dict(version=1,max_delegation_hops=10,block_severity='CRITICAL'))
        assert p['max_delegation_hops']==2 and p['block_severity']=='MEDIUM' and p['denied_scopes']==['admin'] and p['forbidden_crossings']==[['worker','out']]
        s=app.ingest(source_file);report=app.analysis(s['id'],dict(version=1),at=AT)['payload']
        assert report['operator_control']==active and report['policy']['denied_scopes']==['admin']
        assert any(f['kind']=='FORBIDDEN_CROSSING' for f in report['findings'])
    finally:app.close()
    app=App(tmp_path/'state')
    try:assert app.policy_control()==active
    finally:app.close()

def test_operator_change_invalidates_prepared_plans(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file);removal=app.removal_plan(s['id'],['invoke'],at=AT)
        revision=app.revision_plan(s['id'],[dict(op='remove',kind='edge',id='invoke')],at=AT)
        app.set_policy(dict(version=1,denied_scopes=['delete']),0)
        with pytest.raises(Error,match='policy changed'):app.apply_removal(removal['id'],removal['payload']['plan_sha256'])
        with pytest.raises(Error,match='policy changed'):app.apply_revision(revision['id'],revision['payload']['plan_sha256'])
    finally:app.close()
