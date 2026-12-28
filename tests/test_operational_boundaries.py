"""Additional actual-file and policy boundary checks; no provider substitutes."""
import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put
from conftest import AT


def test_resume_binds_actual_manifest_bytes_and_requires_exact_checkpoint(tmp_path):
    manifest=tmp_path/'operator-config.json';manifest.write_text('{}',encoding='utf-8')
    app=App(tmp_path/'state',manifest=manifest)
    try:
        s=put(app,internal_topology())
        book=app.runbook_create(dict(version=1,stages=[dict(id='review',operation='analyze',input=dict(snapshot=s))]),'Actual invalid manifest')
        run=app.runbook_run(book['id'],review=True,at=AT);checkpoint=app.report(run['payload']['checkpoint'])
        assert run['payload']['decision']=='BLOCK' and checkpoint['payload']['model_manifest_sha256']
        with pytest.raises(Error,match='Exact checkpoint'):app.runbook_resume(checkpoint['id'],'0'*64)
        manifest.write_text('{"changed":true}',encoding='utf-8')
        with pytest.raises(Error,match='configuration changed'):app.runbook_resume(checkpoint['id'],checkpoint['sha256'])
        assert app.gpu.process is None and app.store.integrity()['valid']
    finally:app.close()


def test_new_policy_ablation_is_diagnostic_and_does_not_weaken_active_baseline(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());rule=dict(id='controlled-call',edge_kinds=['INVOKES'],require_expiry=True)
        active=app.set_policy(dict(version=1,edge_requirements=[rule]),0)
        before=app.analysis(s,at=AT);assert before['payload']['gate_decision']=='BLOCK'
        report=app.policy_ablation(s,[dict(collection='edge_requirements',id=rule['id'])],at=AT)
        assert report['payload']['controls'][0]['removed_finding_keys']
        assert app.policy_control()==active and app.analysis(s,at=AT)['payload']['gate_decision']=='BLOCK'
        with pytest.raises(Error,match='cannot alter'):app.analysis(s,dict(version=1,edge_requirements=[dict(rule,severity='LOW')]),at=AT)
    finally:app.close()


def test_finite_lifetime_rule_reports_real_overlong_and_unbounded_grants(tmp_path):
    app=App(tmp_path/'state')
    try:
        topology=internal_topology();topology['edges'][0].update(not_before='2026-01-01T00:00:00Z',expires_at='2026-01-03T00:00:00Z')
        s=put(app,topology)
        audit=app.edge_requirements_audit(s,[dict(id='short-only',edge_kinds=['INVOKES'],max_lifetime_seconds=3600)],at=AT)
        reasons={f['subject']['edge']:f['subject']['requirements'] for f in audit['payload']['findings']}
        assert reasons['read-call']==['LIFETIME_TOO_LONG'] and reasons['send-call']==['UNBOUNDED_LIFETIME']
        assert audit['payload']['decision']=='BLOCK' and not audit['payload']['passed']
    finally:app.close()
