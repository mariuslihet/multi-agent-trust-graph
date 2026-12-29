"""Portable integrity evidence, verified without importing or executing a topology."""
import base64,copy
from . import model
from .common import Error,canonical,parse_json,sha,source_digests
from .workflow_support import check,commit

def references(record):
    p=record['payload'];ids=[]
    for key in ['snapshot','parent','plan','analysis','baseline_analysis','candidate_analysis','contract','source_report','baseline','candidate','merge_base','left','right','original_snapshot','baseline_snapshot','candidate_snapshot','replayed_report','authorization','permit','book','checkpoint','previous_checkpoint','resumed_from','external_evidence','input_record']:
        value=p.get(key)
        if isinstance(value,str) and len(value)==32 and all(c in '0123456789abcdef' for c in value):ids.append(value)
    ids.extend(row['id'] for row in p.get('sources',[]) if isinstance(row,dict) and 'id' in row)
    ids.extend(p.get('reports',[]))
    ids.extend(p.get('permits',[]))
    for key in ['reference','event_contract','source_input','promotion_plan']:
        if p.get(key):ids.append(p[key])
    if record['kind']=='snapshot_reference' and p.get('previous'):ids.append(p['previous'])
    if isinstance(p.get('operator_control'),dict) and p['operator_control'].get('record'):ids.append(p['operator_control']['record'])
    return ids

def create(app,records,cancel_event=None):
    if not isinstance(records,list) or not 1<=len(records)<=16 or len(set(records))!=len(records):raise Error('BUNDLE','Choose 1–16 distinct actual record IDs')
    queue=list(records);selected={};sources={}
    while queue:
        check(cancel_event);identifier=queue.pop()
        if identifier in selected:continue
        if len(selected)>=128:raise Error('BUNDLE_LIMIT','Dependency closure exceeds 128 records')
        record=app.report(identifier)
        if record['kind']=='evidence_bundle':raise Error('BUNDLE','Nested evidence bundles are not accepted')
        selected[identifier]=record;queue.extend(references(record))
        if record['kind']=='snapshot' and record['payload'].get('source'):
            with app.store.lock:row=app.store.db.execute('SELECT raw FROM sources WHERE snapshot=?',(identifier,)).fetchone()
            if not row:raise Error('BUNDLE','Actual source bytes are missing')
            sources[identifier]=base64.b64encode(row['raw']).decode()
    with app.store.lock:
        app.store.verify();last=max(r['receipt']['seq'] for r in selected.values());events=[dict(body=parse_json(row['body']),sha256=row['digest']) for row in app.store.db.execute('SELECT body,digest FROM audit WHERE seq<=? ORDER BY seq',(last,))]
    payload=dict(format='trust-graph-evidence-v1',roots=records,records=[selected[k] for k in sorted(selected)],source_bytes=sources,audit=events,audit_head=events[-1]['sha256'],coverage='Internal content/creation-chain consistency of actual local records and original source bytes, using the audit prefix through the newest selected creation receipt. No publisher identity, external signature or algorithm re-execution is claimed.')
    verify(payload)
    return commit(app,'evidence_bundle',payload,cancel_event)

def verify(value,expected_head=None):
    if isinstance(value,dict) and value.get('kind')=='evidence_bundle':
        envelope=value;body={k:envelope[k] for k in ['id','kind','created','payload']}
        if sha(body)!=envelope.get('sha256'):raise Error('BUNDLE_CORRUPT','Bundle record content hash differs')
        value=envelope['payload']
    model.fields(value,{'format','roots','records','source_bytes','audit','audit_head','coverage'})
    if value['format']!='trust-graph-evidence-v1' or not isinstance(value['records'],list) or not 1<=len(value['records'])<=128 or not isinstance(value['audit'],list) or len(value['audit'])>50000 or not isinstance(value['source_bytes'],dict):raise Error('BUNDLE','Invalid bounded evidence structure')
    if len(canonical(value).encode())>16777216:raise Error('BUNDLE_LIMIT','Bundle payload exceeds 16 MiB')
    previous='0'*64;receipts={};created_ids=set()
    for sequence,event in enumerate(value['audit'],1):
        model.fields(event,{'body','sha256'});body=event['body']
        if not isinstance(body,dict) or body.get('seq')!=sequence or body.get('previous')!=previous or sha(body)!=event['sha256']:raise Error('BUNDLE_CORRUPT','Audit chain differs at '+str(sequence))
        if body.get('event')=='record_created':
            identifier=body.get('data',{}).get('id')
            if not isinstance(identifier,str) or identifier in created_ids:raise Error('BUNDLE_CORRUPT','Duplicate or invalid creation identity in audit prefix')
            created_ids.add(identifier)
        previous=event['sha256'];receipts[sequence]=event
    if previous!=value['audit_head']:raise Error('BUNDLE_CORRUPT','Exported audit head differs')
    if expected_head is not None:
        if not isinstance(expected_head,str) or len(expected_head)!=64 or expected_head!=previous:raise Error('BUNDLE_ANCHOR','Independently supplied audit head does not match')
    indexed={};sources_verified=0
    for record in value['records']:
        model.fields(record,{'id','kind','created','payload','sha256','receipt'})
        identifier=record['id']
        if not isinstance(identifier,str) or len(identifier)!=32 or any(c not in '0123456789abcdef' for c in identifier) or identifier in indexed:raise Error('BUNDLE_CORRUPT','Duplicate or invalid record identity')
        body={k:record[k] for k in ['id','kind','created','payload']}
        if sha(body)!=record['sha256']:raise Error('BUNDLE_CORRUPT','Record content digest differs')
        receipt=record['receipt'];event=receipts.get(receipt.get('seq')) if isinstance(receipt,dict) else None
        if not event or event['sha256']!=receipt.get('sha256') or event['body'].get('event')!='record_created' or event['body'].get('data')!=dict(id=identifier,kind=record['kind'],sha256=record['sha256']):raise Error('BUNDLE_CORRUPT','Record creation receipt differs')
        indexed[identifier]=record
        if record['kind']=='external_evidence':
            from .interchange import verify_foreign
            verify_foreign(record['payload']['bundle'],record['payload']['expected_head'])
        if record['kind']=='snapshot':
            t=model.topology(record['payload']['topology'])
            if t!=record['payload']['topology']:raise Error('BUNDLE_CORRUPT','Snapshot is not normalized')
            source=record['payload'].get('source')
            if source:
                encoded=value['source_bytes'].get(identifier)
                if not isinstance(encoded,str) or len(encoded)>1398110:raise Error('BUNDLE_CORRUPT','Missing bounded original source bytes')
                try:raw=base64.b64decode(encoded,validate=True)
                except ValueError:raise Error('BUNDLE_CORRUPT','Invalid source byte encoding')
                digests=source_digests(raw)
                if len(raw)!=source['bytes'] or digests['sha256']!=source['sha256'] or digests['blake3']!=source['blake3'] or model.topology(model.parse(raw,source['filename']))!=t:raise Error('BUNDLE_CORRUPT','Original source bytes differ from the actual snapshot')
                sources_verified+=1
    if not isinstance(value['roots'],list) or not value['roots'] or len(set(value['roots']))!=len(value['roots']) or set(value['roots'])-set(indexed):raise Error('BUNDLE_CORRUPT','Bundle root records are missing')
    for record in indexed.values():
        if set(references(record))-set(indexed):raise Error('BUNDLE_CORRUPT','A required record dependency is missing')
    expected_sources={i for i,r in indexed.items() if r['kind']=='snapshot' and r['payload'].get('source')}
    if set(value['source_bytes'])!=expected_sources:raise Error('BUNDLE_CORRUPT','Unexpected or missing raw-source entries')
    return dict(valid=True,records_verified=len(indexed),sources_verified=sources_verified,audit_events=len(receipts),audit_head=previous,independently_anchored=expected_head is not None,coverage='Content and chain consistency only. An unanchored bundle is not authenticated publisher evidence; no code or topology is executed or imported.')
