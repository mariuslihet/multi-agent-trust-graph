"""Prospective checks on actual prepared topology results without publication."""
from . import model
from .common import Error,sha
from .graph import Graph,analyze
from .workflow_support import bound,check,commit,missing_routes,summary
from .temporal_access import access_rows


def load(app,plan):
    from .extended import PLAN_KINDS
    record=app.report(plan);p=record['payload']
    if record['kind'] not in PLAN_KINDS or 'result_topology' not in p:raise Error('PLAN_CHECK','Choose a native topology-result workflow plan')
    if sha({key:value for key,value in p.items() if key!='plan_sha256'})!=p['plan_sha256']:raise Error('PLAN_CHECK','Actual plan content digest differs')
    source=app.snapshot(p['snapshot']);topology=model.topology(p['result_topology'])
    if source['sha256']!=p['snapshot_sha256'] or sha(topology)!=p['result_topology_sha256']:raise Error('PLAN_CHECK','Actual source or result topology digest differs')
    policy=app.resolve_policy(p['policy']);control=app.policy_control();graph=Graph(topology,**p['evaluation'])
    base=dict(snapshot=source['id'],snapshot_sha256=source['sha256'],plan=plan,source_report=plan,source_report_sha256=record['sha256'],prepared_plan_sha256=p['plan_sha256'],policy=policy,policy_sha256=sha(policy),evaluation=p['evaluation'],
        operator_control_sha256=control['sha256'],source_plan_applicable=p['applicable'],source_plan_control_current=control['sha256']==p['operator_control_sha256'],result_topology=topology,result_topology_sha256=sha(topology))
    return record,source,graph,policy,base


def eligible(base):return base['source_plan_applicable'] and base['source_plan_control_current']


def access(app,plan,requests,cancel_event=None):
    record,source,g,p,base=load(app,plan);bound(requests)
    if not isinstance(requests,list) or not 1<=len(requests)<=64:raise Error('PLAN_CHECK','Supply 1–64 actual concrete access requests')
    known=set(g.nodes)|{n['id'] for n in source['payload']['topology']['nodes']};seen=set()
    for row in requests:
        model.fields(row,{'id','source','target','scope'});model.ident(row['id'])
        if row['id'] in seen:raise Error('PLAN_CHECK','Duplicate request ID')
        seen.add(row['id'])
        for key in ['source','target']:
            if model.ident(row[key]) not in known:raise Error('PLAN_CHECK','Request names neither an actual original nor proposed node')
        model.clean_text(row['scope'],'Concrete request scope',96)
        if row['scope']=='*':raise Error('PLAN_CHECK','Use concrete requested scopes')
    check(cancel_event);actual=analyze(g,p);assessment=summary(actual,p);rows=access_rows(g,p,assessment['decision'],requests);passed=all(r['decision']=='ALLOW' for r in rows)
    return commit(app,'plan_access',dict(base,requests=rows,after=actual,assessment=assessment,passed=passed,decision='PASS' if passed and eligible(base) else 'BLOCK',review_status='NOT_PERFORMED',
        coverage='Actual concrete access calculations on a prepared result topology without publishing it. Removed endpoints deny. Current restrictive baseline is enforced; original plan inapplicability/staleness and required unperformed model review cannot be bypassed. No action or model answer is produced.'),cancel_event)


def contract(app,plan,contract,cancel_event=None):
    from .assessments import assertion_rows,contract_spec
    record,source,g,p,base=load(app,plan);definition=app.report(contract,'graph_contract');spec=contract_spec(definition['payload']['spec'])
    if sha(spec)!=definition['payload']['spec_sha256']:raise Error('PLAN_CHECK','Actual graph-contract definition changed')
    rows=assertion_rows(g,spec,cancel_event);actual=analyze(g,p);assessment=summary(actual,p);passed=all(r['passed'] for r in rows)
    return commit(app,'plan_contract',dict(base,contract=contract,contract_sha256=definition['sha256'],assertions=rows,after=actual,assessment=assessment,passed=passed,decision='PASS' if passed and assessment['decision']=='PASS' and eligible(base) else 'BLOCK',review_status='NOT_PERFORMED',
        coverage='Actual reusable graph requirements evaluated on the proposed topology without publication. Assertion success does not erase the complete policy gate, a stale/blocked source plan or required unperformed GPU review.'),cancel_event)


def scenarios(app,plan,cases,cancel_event=None):
    from .app import evaluation
    record,source,g,p,base=load(app,plan);bound(cases)
    if not isinstance(cases,list) or not 1<=len(cases)<=32:raise Error('PLAN_CHECK','Supply 1–32 explicit proposed-plan contexts')
    rows=[];seen=set();preservation=list(record['payload'].get('required_routes',[]))+[dict(source=a,target=b) for a,b in p['required_paths']]
    routes=record['payload'].get('routes',[]) if record['kind'] in {'containment_plan','node_containment_plan'} else []
    for case in cases:
        check(cancel_event);model.fields(case,{'id'},{'at','approvals','context'});model.ident(case['id'])
        if case['id'] in seen:raise Error('PLAN_CHECK','Duplicate scenario ID')
        if any(case[key] is None for key in ['at','approvals','context'] if key in case):raise Error('PLAN_CHECK','Omit inherited context fields or supply their explicit typed values, not null')
        seen.add(case['id']);context=evaluation(**{key:case.get(key,base['evaluation'][key]) for key in ['at','approvals','context']});candidate=Graph(g.topology,**context)
        before=analyze(Graph(source['payload']['topology'],**context),p);after=analyze(candidate,p);assessment=summary(after,p);missing=missing_routes(candidate,preservation)
        reopened=[dict(route=route,witness=path) for route in routes if (path:=candidate.shortest(route['source'],route['target'],route['mode'],route.get('scope'))) is not None]
        previous={r['key'] for r in before['findings']};current={r['key'] for r in after['findings']}
        passed=not missing and not reopened and assessment['decision']=='PASS' and eligible(base)
        rows.append(dict(id=case['id'],evaluation=context,before=summary(before,p),after=assessment,missing_required_routes=missing,reopened_threats=reopened,introduced_findings=[r for r in after['findings'] if r['key'] not in previous],resolved_finding_keys=sorted(previous-current),decision='PASS' if passed else 'BLOCK'))
    return commit(app,'plan_scenarios',dict(base,cases=rows,decision='PASS' if all(r['decision']=='PASS' for r in rows) else 'BLOCK',review_status='NOT_PERFORMED',
        coverage='Actual prepared-result calculations across explicitly supplied contexts, including recorded required-route preservation and containment threat intentions. Unspecified contexts and missing AI reviews are not inferred. No snapshot or external action is published.'),cancel_event)


def compare(app,left_plan,right_plan,cancel_event=None):
    left,source,a,p,left_base=load(app,left_plan);right,other,b,q,base=load(app,right_plan)
    if source['id']!=other['id'] or p!=q or left_base['evaluation']!=base['evaluation']:raise Error('PLAN_CHECK','Compare plans with the same actual source, effective policy and captured context')
    check(cancel_event);before=analyze(a,p);after=analyze(b,p);old={r['key'] for r in before['findings']};new={r['key'] for r in after['findings']};changes={}
    for collection in ['zones','nodes','edges']:
        x={r['id']:r for r in a.topology[collection]};y={r['id']:r for r in b.topology[collection]}
        changes[collection]=dict(added=sorted(y.keys()-x.keys()),removed=sorted(x.keys()-y.keys()),changed=sorted(key for key in x.keys()&y.keys() if x[key]!=y[key]))
    a_gate=summary(before,p);b_gate=summary(after,p)
    return commit(app,'plan_comparison',dict(base,reports=[left_plan,right_plan],left_plan=left_plan,right_plan=right_plan,left_result_topology_sha256=sha(a.topology),before=before,after=after,left_assessment=a_gate,right_assessment=b_gate,changes=changes,introduced_findings=[r for r in after['findings'] if r['key'] not in old],resolved_finding_keys=sorted(old-new),
        decision='PASS' if eligible(left_base) and eligible(base) and a_gate['decision']==b_gate['decision']=='PASS' else 'BLOCK',review_status='NOT_PERFORMED',coverage='Exact result-topology and full-policy differences between two actual prepared plans. No weighted costs with different meanings are combined, no best plan is invented and no publication is performed.'),cancel_event)
