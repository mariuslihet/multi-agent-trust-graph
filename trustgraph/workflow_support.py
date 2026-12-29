"""Shared bounds and provenance for core engine workflows."""
from . import model
from .common import Error,canonical,sha
from .graph import Graph,analyze

def check(cancel_event=None):
    if cancel_event is not None and cancel_event.is_set():raise Error('CANCELLED','Work cancelled; inspect committed records before resubmitting')

def source_blocks_review(payload):
    if payload.get('search_complete') is False:return True
    if payload.get('decision') in {'BLOCK','DENY'} or payload.get('gate_decision') in {'BLOCK','DENY'} or payload.get('passed') is False or payload.get('applicable') is False:return True
    for key in ['after','candidate_result']:
        value=payload.get(key)
        if isinstance(value,dict) and (value.get('gate_decision',value.get('decision')) in {'BLOCK','DENY'} or value.get('passed') is False):return True
    return False

def report_findings(payload):
    result=[]
    for container in [payload,*[payload[k] for k in ['before','after','baseline_result','candidate_result'] if isinstance(payload.get(k),dict)]]:
        for key in ['findings','introduced_findings','new_findings','risk_windows']:
            for value in container.get(key,[]):
                if isinstance(value,dict) and {'key','kind','severity'}<=set(value):result.append(value)
    return result

def bound(value,maximum=32768):
    if len(canonical(value).encode())>maximum:raise Error('INPUT_LIMIT','Workflow input exceeds its explicit byte bound')

def binding(app,snapshot,policy=None,**ev):
    stored,g,context=app.graph(snapshot,**ev);p=app.resolve_policy(policy);control=app.policy_control()
    return stored,g,p,dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],policy=p,policy_sha256=sha(p),operator_control_sha256=control['sha256'],evaluation=context)

def summary(result,policy):
    return dict(decision='BLOCK' if result['decision']=='BLOCK' or policy['require_gpu'] else 'PASS',deterministic_decision=result['decision'],gpu_review_required=policy['require_gpu'],review_status='NOT_PERFORMED',metrics=result['metrics'],finding_keys=[f['key'] for f in result['findings']])

def commit(app,kind,payload,cancel_event=None):
    check(cancel_event)
    if payload.get('operator_control_sha256') and payload['operator_control_sha256']!=app.policy_control()['sha256']:raise Error('STALE_POLICY','Operator policy changed during the workflow')
    if len(canonical(payload).encode())>16777216:raise Error('REPORT_LIMIT','Workflow report exceeds 16 MiB; narrow the actual input')
    return app.store.put(kind,payload)

def node_ids(g,values,name,limit=32):
    if not isinstance(values,list) or not 1<=len(values)<=limit:raise Error('INPUT',name+' must contain 1–'+str(limit)+' node IDs')
    for x in values:model.ident(x)
    if len(set(values))!=len(values) or set(values)-set(g.nodes):raise Error('NODE','Duplicate or unknown '+name)
    return sorted(values)

def pairs(g,values,limit=32):
    if not isinstance(values,list) or len(values)>limit:raise Error('INPUT','Too many required routes')
    out=[]
    for row in values:
        model.fields(row,{'source','target'},{'scope'})
        for key in ['source','target']:
            if model.ident(row[key]) not in g.nodes:raise Error('NODE','Unknown required-route endpoint')
        if 'scope' in row:
            model.clean_text(row['scope'],'Scope',96)
            if row['scope']=='*':raise Error('SCOPE','Use concrete required scopes')
        out.append(dict(row))
    return out

def missing_routes(g,required):
    return [dict(row) for row in required if row['source'] not in g.nodes or row['target'] not in g.nodes or g.shortest(row['source'],row['target'],scope=row.get('scope')) is None]

def apply_snapshot(app,identifier,expected_sha256,kind):
    with app.lock:
        record=app.report(identifier,kind);p=record['payload']
        if p['plan_sha256']!=expected_sha256:raise Error('STALE_PLAN','Exact workflow plan digest is required')
        if p['operator_control_sha256']!=app.policy_control()['sha256']:raise Error('STALE_POLICY','Operator policy changed after planning')
        if not p['applicable']:raise Error('PLAN_BLOCKED','This plan is incomplete or violates preservation constraints')
        if app.snapshot(p['snapshot'])['sha256']!=p['snapshot_sha256']:raise Error('STALE_PLAN','Source snapshot changed')
        for source in p.get('sources',[]):
            if app.snapshot(source['id'])['sha256']!=source['sha256']:raise Error('STALE_PLAN','A composition source changed')
        topology=model.topology(p['result_topology'])
        if sha(topology)!=p['result_topology_sha256']:raise Error('PLAN_CORRUPT','Planned topology differs from its digest')
        source=None;raw=None
        if kind=='source_refresh_plan':
            from .revision_workflows import materialize
            source,raw=materialize(app,p)
        return app.store.put('snapshot',dict(topology=topology,source=source,origin=kind,parent=p['snapshot'],plan=identifier),raw)

def finish_plan(app,kind,base,topology,required=(),extra=None,cancel_event=None):
    topology=model.topology(topology);before=analyze(Graph(app.snapshot(base['snapshot'])['payload']['topology'],**base['evaluation']),base['policy']);g=Graph(topology,**base['evaluation']);after=analyze(g,base['policy'])
    preservation=[dict(source=a,target=b) for a,b in base['policy']['required_paths']]+list(required)
    missing=missing_routes(g,preservation);result=dict(base,result_topology=topology,result_topology_sha256=sha(topology),before=before,after=after,required_routes=preservation,missing_required_routes=missing,applicable=not missing)
    if extra:result.update(extra)
    if result.get('additional_blocked') or 'solution' in result and (not result['solution'].get('feasible') or not result['solution'].get('complete')):result['applicable']=False
    result['plan_sha256']=sha(result)
    return commit(app,kind,result,cancel_event)
