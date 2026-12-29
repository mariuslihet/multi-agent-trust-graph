import base64,copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error,sha,source_digests
from advanced_inputs import internal_topology,put
from conftest import AT


def test_actual_source_refresh_retains_bom_crlf_parent_bytes_and_recomputes_plan(tmp_path):
    app=App(tmp_path/'state')
    try:
        value=internal_topology();s=put(app,value);value['name']='Actual revised file';value['nodes'][0]['label']='Actual changed label'
        raw=b'\xef\xbb\xbf'+json.dumps(value,indent=2).replace('\n','\r\n').encode()
        plan=app.source_refresh_plan(s,base64.b64encode(raw).decode(),'actual-source.json',at=AT)
        assert app.plan_verify(plan['id'])['payload']['passed']
        child=app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert child['payload']['parent']==s and child['payload']['source']['sha256']==source_digests(raw)['sha256']
        with app.store.lock:stored=app.store.db.execute('SELECT raw FROM sources WHERE snapshot=?',(child['id'],)).fetchone()['raw']
        assert stored==raw and app.snapshot(s)['payload']['topology']['name']!=value['name']
        assert app.lineage_audit(child['id'])['payload']['roots']==[s]
        assert app.bundle_check(app.evidence_bundle([child['id']])['id'])['valid']
    finally:app.close()


def test_source_refresh_invalid_bytes_and_stale_baseline_fail_without_publication(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology())
        with pytest.raises(Error):app.source_refresh_plan(s,'bad','actual.json',at=AT)
        raw=json.dumps(internal_topology()).encode();plan=app.source_refresh_plan(s,base64.b64encode(raw).decode(),'actual.json',at=AT)
        app.set_policy(dict(version=1,denied_scopes=['read']),0)
        with pytest.raises(Error):app.workflow_apply(plan['id'],plan['payload']['plan_sha256'])
        assert app.store.count('snapshot')==1
    finally:app.close()


def mediated_topology():
    value=internal_topology();value['edges']=[dict(id='through-bob',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='bob-read',source='bob',target='reader',kind='INVOKES',scopes=['read'])]
    return value


def test_weighted_node_containment_is_exact_preserves_routes_and_never_uses_irrevocable_edges(tmp_path):
    app=App(tmp_path/'state')
    try:
        value=mediated_topology();s=put(app,value);routes=[dict(source='alice',target='reader',mode='authority',scope='read')]
        plan=app.node_containment_plan(s,routes,[dict(node='bob',cost=7),dict(node='alice',cost=1)],at=AT)
        p=plan['payload'];assert p['applicable'] and p['selected_nodes']==['bob'] and p['cost']==7 and p['subsets_checked']==2 and p['ineligible'][0]['reason']=='PROTECTED_OR_ENDPOINT'
        assert app.plan_verify(plan['id'])['payload']['passed']
        child=app.workflow_apply(plan['id'],p['plan_sha256']);assert app.query(child['id'],'alice','reader',scope='read',at=AT)['path'] is None
        blocked=app.node_containment_plan(s,routes,[dict(node='bob',cost=7)],required=[dict(source='alice',target='reader',scope='read')],at=AT)
        assert not blocked['payload']['applicable'] and app.plan_verify(blocked['id'])['payload']['passed']
        with pytest.raises(Error):app.workflow_apply(blocked['id'],blocked['payload']['plan_sha256'])
        value['edges'][0]['revocable']=False;other=put(app,value)
        rejected=app.node_containment_plan(other,routes,[dict(node='bob',cost=1)],at=AT)
        assert not rejected['payload']['applicable'] and rejected['payload']['ineligible'][0]['reason']=='IRREVOCABLE_INCIDENT_EDGE'
    finally:app.close()


def test_new_validation_stages_integrate_with_real_resumable_sequences(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());plan=app.attenuation_plan(s,[dict(edge='read-call',scopes=['read'])],at=AT)
        contract=app.event_contract_create(dict(version=1,rules=[dict(id='seen',kind='count',selector=dict(basis='all'),minimum=1)]),'Actual event count')
        event=dict(id='supplied',time=AT,edge='read-call',source='alice',target='reader',scope='read');trace=app.trace(s,(json.dumps(event)+'\n').encode(),'actual-input.jsonl')
        book=app.runbook_create(dict(version=1,stages=[dict(id='plan',operation='plan-verify',input=dict(plan=plan['id'])),dict(id='budget',operation='trust-budget-audit',input=dict(snapshot=s,rules=[dict(id='one',actors=['alice'],scopes=['read'],maximum_targets=1)])),dict(id='events',operation='event-contract-run',input=dict(snapshot=s,event_contract=contract['id'],reports=[trace['id']]))]),'Actual integrated checks')
        assert app.runbook_run(book['id'],at=AT)['payload']['status']=='COMPLETE'
    finally:app.close()
