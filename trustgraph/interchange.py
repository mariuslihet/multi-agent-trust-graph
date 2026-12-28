"""Verified foreign evidence and lossless, non-executable JSON-cell CSV tables."""
import base64,csv,io
from . import evidence,model
from .common import Error,canonical,parse_json,sha,source_digests
from .workflow_support import check,commit

TABLE_COLUMNS={
    'zones':['id','tier','external','label'],
    'nodes':['id','kind','zone','label','scopes','sensitivity','impact','entry'],
    'edges':['id','source','target','kind','scopes','cost','revocable','not_before','expires_at','approval','context'],
}


def bundle_payload(bundle):
    return bundle['payload'] if isinstance(bundle,dict) and bundle.get('kind')=='evidence_bundle' else bundle


def verify_foreign(bundle,expected_head=None):
    payload=bundle_payload(bundle)
    if isinstance(payload,dict) and isinstance(payload.get('records'),list) and any(isinstance(row,dict) and row.get('kind') in {'external_evidence','evidence_bundle'} for row in payload['records']):
        raise Error('BUNDLE_NESTING','Foreign intake accepts one native evidence layer, not nested foreign/bundle records')
    return evidence.verify(bundle,expected_head)


def intake(app,content_base64,filename,expected_head=None,cancel_event=None):
    model.clean_text(filename,'Evidence filename',160)
    if not isinstance(content_base64,str) or len(content_base64)>27962028:raise Error('BUNDLE_LIMIT','Evidence upload exceeds the 20 MiB raw-file limit')
    try:raw=base64.b64decode(content_base64,validate=True)
    except ValueError as error:raise Error('BUNDLE','Invalid actual file-byte encoding') from error
    if len(raw)>20971520:raise Error('BUNDLE_LIMIT','Evidence upload exceeds 20 MiB')
    bundle=parse_json(raw);verified=verify_foreign(bundle,expected_head);check(cancel_event)
    return commit(app,'external_evidence',dict(filename=filename,bundle=bundle,verification=verified,expected_head=expected_head,
        input_bytes=len(raw),input_sha256=source_digests(raw)['sha256'],input_blake3=source_digests(raw)['blake3'],
        coverage='Actual verified foreign evidence in a separate namespace. Intake preserves the parsed bundle, original topology source bytes and input-file digests, not original JSON whitespace. No foreign report is relabeled as a native calculation; no publisher identity or code execution is inferred.'),cancel_event)


def foreign(app,identifier):
    record=app.report(identifier,'external_evidence');p=record['payload'];verify_foreign(p['bundle'],p['expected_head'])
    return record,bundle_payload(p['bundle'])


def snapshots(app,external_evidence,cancel_event=None):
    record,bundle=foreign(app,external_evidence)
    rows=[dict(id=row['id'],sha256=row['sha256'],name=row['payload']['topology']['name'],nodes=len(row['payload']['topology']['nodes']),edges=len(row['payload']['topology']['edges']),has_original_bytes=row['id'] in bundle['source_bytes']) for row in bundle['records'] if row['kind']=='snapshot']
    return commit(app,'foreign_snapshot_inventory',dict(external_evidence=external_evidence,external_evidence_sha256=record['sha256'],snapshots=rows,audit_head=bundle['audit_head'],coverage='Actual foreign snapshot inventory. IDs are foreign record IDs, not native snapshot IDs or inferred local ancestry.'),cancel_event)


def adopt(app,external_evidence,foreign_snapshot,expected_sha256,cancel_event=None):
    record,bundle=foreign(app,external_evidence)
    if record['sha256']!=expected_sha256:raise Error('STALE_EVIDENCE','Exact intake-record digest required')
    matches=[row for row in bundle['records'] if row['kind']=='snapshot' and row['id']==foreign_snapshot]
    if not matches:raise Error('BUNDLE_SNAPSHOT','Choose an actual foreign snapshot ID')
    selected=matches[0];topology=model.topology(selected['payload']['topology'])
    encoded=bundle['source_bytes'].get(foreign_snapshot)
    if encoded is not None:
        raw=base64.b64decode(encoded,validate=True);filename=selected['payload']['source']['filename'];materialization='ORIGINAL_TOPOLOGY_BYTES'
    else:
        raw=(canonical(topology)+'\n').encode();filename='derived-evidence-topology.json';materialization='DERIVED_NORMALIZED_JSON'
    model.clean_text(filename,'Topology filename',160)
    if len(raw)>1048576:raise Error('SIZE','Adopted topology source exceeds the 1 MiB native import bound')
    source=dict(filename=filename,bytes=len(raw),**source_digests(raw));check(cancel_event)
    return app.store.put('snapshot',dict(topology=topology,source=source,origin='external_evidence',external_evidence=external_evidence,
        external_evidence_sha256=record['sha256'],external_record=foreign_snapshot,external_record_sha256=selected['sha256'],materialization=materialization),raw)


def export_tables(app,snapshot,cancel_event=None):
    source=app.snapshot(snapshot);topology=source['payload']['topology'];tables={}
    for collection,columns in TABLE_COLUMNS.items():
        check(cancel_event);stream=io.StringIO(newline='');writer=csv.writer(stream);writer.writerow(columns)
        for row in topology[collection]:writer.writerow(['json:'+canonical(row[key]) for key in columns])
        tables[collection]=stream.getvalue()
    return commit(app,'topology_tables',dict(snapshot=snapshot,snapshot_sha256=source['sha256'],format='trustgraph-json-cell-csv-v1',name=topology['name'],tables=tables,columns=TABLE_COLUMNS,
        coverage='Actual complete typed topology tables. Every cell starts with json: followed by a strict JSON value; no field type is guessed and spreadsheet formula prefixes are never emitted as the cell prefix.'),cancel_event)


def import_tables(app,value,cancel_event=None):
    if isinstance(value,dict) and value.get('kind')=='topology_tables':
        if sha({key:value[key] for key in ['id','kind','created','payload']})!=value.get('sha256'):raise Error('TABLES','Export record content hash differs; pass edited table payload explicitly')
        value=value['payload']
    model.fields(value,{'format','name','tables'},{'snapshot','snapshot_sha256','columns','coverage'})
    if value['format']!='trustgraph-json-cell-csv-v1':raise Error('TABLES','Use the explicit JSON-cell CSV interchange format')
    model.clean_text(value['name'],'Topology name',120);model.fields(value['tables'],set(TABLE_COLUMNS))
    topology=dict(version=1,name=value['name']);total=0
    for collection,columns in TABLE_COLUMNS.items():
        text=value['tables'][collection]
        if not isinstance(text,str):raise Error('TABLES','Actual UTF-8 table text required')
        total+=len(text.encode())
        if total>8388608:raise Error('TABLES_LIMIT','Typed tables exceed 8 MiB')
        reader=csv.reader(io.StringIO(text.lstrip('\ufeff'),newline=''))
        if next(reader,None)!=columns:raise Error('TABLES','Exact typed column header/order required for '+collection)
        rows=[]
        for cells in reader:
            check(cancel_event)
            if len(cells)!=len(columns) or any(not cell.startswith('json:') for cell in cells):raise Error('TABLES','Every cell must use the explicit json: codec')
            rows.append({key:parse_json(cell[5:]) for key,cell in zip(columns,cells)})
            if len(rows)>{'zones':32,'nodes':128,'edges':512}[collection]:raise Error('TABLES_LIMIT','Table row count exceeds native topology bounds')
        topology[collection]=rows
    topology=model.topology(topology);raw=(canonical(topology)+'\n').encode()
    if len(raw)>1048576:raise Error('SIZE','Materialized native topology exceeds 1 MiB; narrow the actual input')
    input_record=commit(app,'topology_table_input',dict(format=value['format'],name=value['name'],tables=value['tables'],table_sha256=sha(value['tables']),coverage='Actual operator-supplied typed tables, not authenticated claims about an earlier source snapshot.'),cancel_event)
    source=dict(filename='derived-table-topology.json',bytes=len(raw),**source_digests(raw));check(cancel_event)
    return app.store.put('snapshot',dict(topology=topology,source=source,origin='typed_tables',input_record=input_record['id'],input_record_sha256=input_record['sha256']),raw)
