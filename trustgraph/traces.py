"""Evaluate actual operator-supplied JSONL handoff logs against a pinned topology."""
import hashlib
from blake3 import blake3
from . import model
from .common import Error,parse_json,sha
from .graph import Graph

def inspect(app,snapshot,raw,filename,policy=None):
    if not isinstance(raw,bytes) or len(raw)>1048576:raise Error('TRACE','Trace limit is 1 MiB')
    stored=app.snapshot(snapshot);p=app.resolve_policy(policy);topology=stored['payload']['topology'];declared={e['id']:e for e in topology['edges']};events=[];ids=set()
    lines=raw.decode('utf-8-sig').splitlines()
    if len(lines)>1000:raise Error('TRACE','At most 1000 JSONL lines per trace')
    for number,line in enumerate(lines,1):
        if not line.strip():continue
        row=parse_json(line);model.fields(row,{'id','time','edge','source','target','scope'},{'approvals','context','outcome'})
        event_id=model.ident(row['id'])
        if event_id in ids:raise Error('TRACE','Duplicate event ID')
        ids.add(event_id);model.ident(row['edge']);model.ident(row['source']);model.ident(row['target']);model.clean_text(row['scope'],'Observed scope',96)
        if row.get('outcome','attempted') not in {'attempted','allowed','denied'}:raise Error('TRACE','Unknown declared event outcome')
        from .app import evaluation
        ev=evaluation(row['time'],row.get('approvals'),row.get('context'));g=Graph(topology,**ev);reasons=[];edge=declared.get(row['edge'])
        if edge is None:reasons.append('UNDECLARED_EDGE')
        elif edge['source']!=row['source'] or edge['target']!=row['target']:reasons.append('ENDPOINT_MISMATCH')
        else:
            if edge['id'] not in g.edges:reasons.append('INACTIVE_EDGE')
            if row['scope']=='*' or '*' not in edge['scopes'] and row['scope'] not in edge['scopes']:reasons.append('EDGE_SCOPE')
            source=g.nodes[edge['source']];target=g.nodes[edge['target']]
            if row['scope'] not in source['scopes'] and '*' not in source['scopes']:reasons.append('SOURCE_SCOPE')
            if row['scope'] not in target['scopes'] and '*' not in target['scopes']:reasons.append('TARGET_SCOPE')
            if row['scope'] in p['denied_scopes']:reasons.append('POLICY_SCOPE')
            if [source['zone'],target['zone']] in p['forbidden_crossings']:reasons.append('POLICY_ZONE')
        events.append(dict(id=event_id,line=number,time=ev['at'],evaluation=ev,edge=row['edge'],source=row['source'],target=row['target'],scope=row['scope'],declared_outcome=row.get('outcome','attempted'),decision='DENY' if reasons else 'ALLOW',reasons=reasons))
    if not events:raise Error('TRACE','Trace has no events')
    return app.store.put('trace',dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],filename=model.clean_text(filename,'Filename',160),source_sha256=hashlib.sha256(raw).hexdigest(),source_blake3=blake3(raw).hexdigest(),policy=p,events=events,metrics=dict(events=len(events),denied=sum(e['decision']=='DENY' for e in events),declared_allowed_but_denied=sum(e['decision']=='DENY' and e['declared_outcome']=='allowed' for e in events)),decision='BLOCK' if any(e['decision']=='DENY' for e in events) else 'PASS',coverage='Checks supplied recorded handoffs against declared edge activation, scopes and zone policy. Log truth, actual execution and full-graph authorization are not inferred. No event is fabricated.'))
