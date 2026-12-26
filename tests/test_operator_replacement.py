import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from conftest import AT

def test_actual_operator_replacement_is_explicit_reviewable_and_stale_checked(source_file,tmp_path):
    app=App(tmp_path/'state')
    try:
        s=app.ingest(source_file)['id'];app.set_policy(dict(version=1,denied_scopes=['admin'],max_delegation_hops=2),0)
        plan=app.operator_plan(s,dict(version=1,max_delegation_hops=5),at=AT);p=plan['payload']
        assert {'removed_denied_scopes','higher_delegation_depth'}<=set(p['weakening_indicators']) and app.policy_control()['revision']==1
        assert app.resolve_policy(dict(version=1))['denied_scopes']==['admin']
        with pytest.raises(Error):app.operator_apply(plan['id'],'0'*64)
        active=app.operator_apply(plan['id'],p['plan_sha256']);assert active['revision']==2 and active['policy']['denied_scopes']==[] and active['policy']['max_delegation_hops']==5
        with pytest.raises(Error,match='changed'):app.operator_apply(plan['id'],p['plan_sha256'])
        assert app.report(plan['id'])==plan
    finally:app.close()
