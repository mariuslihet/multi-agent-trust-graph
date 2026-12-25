"""Atomic declarative topology edits bound to immutable before/after plans."""
import copy,hashlib
from blake3 import blake3
from . import model
from .common import Error,sha,read_file,source_digests
from .graph import Graph,analyze

def plan(app,snapshot,operations,policy=None,**ev):
    from .app import evaluation
    if not isinstance(operations,list) or not 1<=len(operations)<=32:raise Error('REVISION','Provide 1–32 explicit revision operations')
    stored=app.snapshot(snapshot);candidate=copy.deepcopy(stored['payload']['topology']);p=app.resolve_policy(policy);context=evaluation(**ev)
    for operation in operations:
        model.fields(operation,{'op','kind','id'},{'value'})
        action=operation['op'];kind=operation['kind'];identifier=model.ident(operation['id'])
        if action not in {'add','replace','remove'} or kind not in {'node','edge','zone'}:raise Error('REVISION','Use add/replace/remove for node/edge/zone')
        collection=candidate[kind+'s'];present=next((x for x in collection if x['id']==identifier),None)
        if action=='add' and present is not None or action in {'replace','remove'} and present is None:raise Error('REVISION','Revision target does not match the current graph')
        if action=='remove':
            if 'value' in operation:raise Error('REVISION','Remove operations do not accept replacement data')
            collection.remove(present)
        else:
            value=operation.get('value')
            if not isinstance(value,dict) or value.get('id')!=identifier:raise Error('REVISION','Replacement value must contain the same explicit ID')
            if present is not None:collection.remove(present)
            collection.append(copy.deepcopy(value))
    candidate=model.topology(candidate);before=analyze(Graph(stored['payload']['topology'],**context),p);after=analyze(Graph(candidate,**context),p)
    baseline={f['key'] for f in before['findings']};introduced=[f for f in after['findings'] if f['key'] not in baseline]
    broken=[f['subject'] for f in after['findings'] if f['kind']=='REQUIRED_PATH_MISSING']
    result=dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],operations=operations,policy=p,operator_control_sha256=app.policy_control()['sha256'],evaluation=context,result_topology=candidate,result_topology_sha256=sha(candidate),before=before,after=after,new_findings=introduced,broken_required_paths=broken,applicable=not broken,coverage='Publication edits a local topology document only. Graph findings remain active and no tool execution or authorization is implied.')
    result['plan_sha256']=sha(result)
    return app.store.put('revision_plan',result)

def apply(app,identifier,expected_sha256):
    with app.lock:
        record=app.report(identifier,'revision_plan');p=record['payload']
        if p['plan_sha256']!=expected_sha256 or sha(p['result_topology'])!=p['result_topology_sha256']:raise Error('STALE_PLAN','Revision digest differs from the actual plan')
        if p['operator_control_sha256']!=app.policy_control()['sha256']:raise Error('STALE_POLICY','Operator policy changed after this revision plan')
        if not p['applicable']:raise Error('REQUIRED_PATH','Revision breaks a required operational route')
        if app.snapshot(p['snapshot'])['sha256']!=p['snapshot_sha256']:raise Error('STALE_PLAN','Revision source changed')
        return app.store.put('snapshot',dict(topology=p['result_topology'],source=None,origin='revision',parent=p['snapshot'],plan=identifier))

def source_check(app,snapshot,raw,filename):
    if not isinstance(raw,bytes):raise Error('SOURCE','Provide actual file bytes')
    stored=app.snapshot(snapshot);source=stored['payload']['source']
    if source is None:raise Error('SOURCE','This derived snapshot has no original ingested file; check its parent source instead')
    actual=model.topology(model.parse(raw,filename));digests=source_digests(raw);s256=digests['sha256'];b3=digests['blake3'];matched=source['sha256']==s256 and source['blake3']==b3
    return app.store.put('source_check',dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],filename=model.clean_text(filename,'Filename',160),raw_match=matched,semantic_match=sha(actual)==sha(stored['payload']['topology']),expected=dict(sha256=source['sha256'],blake3=source['blake3']),actual=dict(sha256=s256,blake3=b3),decision='PASS' if matched else 'BLOCK'))
