import base64,copy,json
import pytest
from trustgraph.app import App
from trustgraph.common import Error,canonical
from advanced_inputs import internal_topology,put
from conftest import AT


def test_actual_foreign_bundle_intake_preserves_namespace_and_original_source_bytes(tmp_path):
    sender=App(tmp_path/'sender');receiver=App(tmp_path/'receiver')
    try:
        s=put(sender,internal_topology());analysis=sender.analysis(s,at=AT);bundle=sender.evidence_bundle([analysis['id']]);raw,_=sender.export(bundle['id'])
        intake=receiver.bundle_intake(base64.b64encode(raw).decode(),'actual-export.json',bundle['payload']['audit_head'])
        assert receiver.store.count('snapshot')==receiver.store.count('analysis')==0
        inventory=receiver.bundle_snapshots(intake['id'])['payload']['snapshots'];assert inventory[0]['id']==s
        local=receiver.bundle_adopt(intake['id'],s,intake['sha256'])
        assert local['id']!=s and local['payload']['external_record']==s and local['payload']['topology']==sender.snapshot(s)['payload']['topology']
        assert local['payload']['materialization']=='ORIGINAL_TOPOLOGY_BYTES' and local['payload']['source']==sender.snapshot(s)['payload']['source']
        assert receiver.analysis(local['id'],at=AT)['payload']['gate_decision']=='PASS'
        native=receiver.evidence_bundle([local['id']]);assert receiver.bundle_check(native['id'])['valid']
        # A foreign archive nested inside another intake is intentionally refused.
        with pytest.raises(Error,match='nested'):receiver.bundle_intake(base64.b64encode(receiver.export(native['id'])[0]).decode(),'nested.json')
        assert receiver.store.integrity()['valid'] and receiver._gpu is None
    finally:sender.close();receiver.close()


def test_foreign_tampering_anchor_and_wrong_selection_fail_before_snapshot_creation(tmp_path):
    sender=App(tmp_path/'sender');receiver=App(tmp_path/'receiver')
    try:
        s=put(sender,internal_topology());b=sender.evidence_bundle([s]);raw,_=sender.export(b['id']);encoded=base64.b64encode(raw).decode()
        with pytest.raises(Error):receiver.bundle_intake(encoded,'actual.json','0'*64)
        changed=json.loads(raw);changed['payload']['records'][0]['payload']['topology']['name']='Changed actual input'
        with pytest.raises(Error):receiver.bundle_intake(base64.b64encode(json.dumps(changed).encode()).decode(),'changed.json')
        intake=receiver.bundle_intake(encoded,'actual.json')
        with pytest.raises(Error):receiver.bundle_adopt(intake['id'],s,'0'*64)
        with pytest.raises(Error):receiver.bundle_adopt(intake['id'],'0'*32,intake['sha256'])
        assert receiver.store.count('snapshot')==0
    finally:sender.close();receiver.close()


def test_typed_tables_round_trip_all_fields_without_formula_prefixes_or_type_guessing(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['nodes'][0]['label']='=SUM(1,2)';t['edges'][0].update(approval='reviewed',context={'environment':'production'},expires_at='2027-01-01T00:00:00Z')
        s=put(app,t);tables=app.tables_export(s);child=app.tables_import(tables)
        assert child['payload']['topology']==app.snapshot(s)['payload']['topology']
        assert all('json:' in value for value in tables['payload']['tables'].values())
        assert child['payload']['origin']=='typed_tables' and app.report(child['payload']['input_record'])['kind']=='topology_table_input'
        corrupt=copy.deepcopy(tables['payload']);corrupt['tables']['nodes']=corrupt['tables']['nodes'].replace('json:', 'unsafe:',1)
        with pytest.raises(Error):app.tables_import(corrupt)
        assert app.bundle_check(app.evidence_bundle([child['id']])['id'])['valid'] and app.store.integrity()['valid']
    finally:app.close()
