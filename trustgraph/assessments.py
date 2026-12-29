"""Exact temporal slices, explicit contexts, executable graph contracts and policy comparisons."""
from datetime import timedelta
from . import model
from .common import Error,sha,timestamp
from .graph import Graph,analyze,chokepoints
from .workflow_support import binding,bound,check,commit,summary
from .graph import SEVERITY

def sweep(app,snapshot,start,end,approvals=None,context=None,policy=None,cancel_event=None):
    left=timestamp(start);right=timestamp(end)
    if left>=right:raise Error('WINDOW','Use a strictly increasing time window')
    stored,g,p,base=binding(app,snapshot,policy,at=start,approvals=approvals,context=context)
    points={left,right}
    for e in g.topology['edges']:
        for field in ['not_before','expires_at']:
            if e[field] is not None:
                instant=timestamp(e[field])
                if left<instant<right:points.add(instant)
    points=sorted(points)
    if len(points)>65:raise Error('WINDOW_LIMIT','Window exceeds 64 exact constant-activation intervals')
    intervals=[];previous=set();transitions=[];risk_windows={}
    for a,b in zip(points,points[1:]):
        check(cancel_event);ev=dict(base['evaluation'],at=a.isoformat().replace('+00:00','Z'));active=Graph(g.topology,**ev);result=analyze(active,p);keys={f['key'] for f in result['findings']}
        micros=((b-a).days*86400+(b-a).seconds)*1000000+(b-a).microseconds
        row=dict(start=ev['at'],end=b.isoformat().replace('+00:00','Z'),duration_microseconds=micros,active_edge_ids=sorted(active.edges),**summary(result,p));intervals.append(row)
        transitions.append(dict(at=ev['at'],introduced=sorted(keys-previous),resolved=sorted(previous-keys)))
        for f in result['findings']:
            risk=risk_windows.setdefault(f['key'],dict(key=f['key'],kind=f['kind'],severity=f['severity'],windows=[]))
            if risk['windows'] and risk['windows'][-1]['end']==row['start']:risk['windows'][-1]['end']=row['end']
            else:risk['windows'].append(dict(start=row['start'],end=row['end']))
        previous=keys
    result=dict(base,start=points[0].isoformat(),end=points[-1].isoformat(),intervals=intervals,transitions=transitions,risk_windows=sorted(risk_windows.values(),key=lambda x:x['key']),decision='BLOCK' if any(r['decision']=='BLOCK' for r in intervals) else 'PASS',coverage='Exact half-open intervals induced by declared edge windows with fixed approvals/context; no runtime behavior or AI review inferred.')
    return commit(app,'temporal_sweep',result,cancel_event)

def scenarios(app,snapshot,cases,policy=None,cancel_event=None,**ev):
    bound(cases)
    if not isinstance(cases,list) or not 1<=len(cases)<=32:raise Error('SCENARIOS','Use 1–32 explicit evaluation contexts')
    stored,g,p,base=binding(app,snapshot,policy,**ev);rows=[];seen=set();universe=set()
    for case in cases:
        check(cancel_event);model.fields(case,{'id'},{'at','approvals','context'});name=model.ident(case['id'])
        if name in seen:raise Error('SCENARIOS','Duplicate case ID')
        seen.add(name)
        from .app import evaluation
        c=evaluation(**{key:case.get(key,base['evaluation'][key]) for key in ['at','approvals','context']});active=Graph(g.topology,**c);r=analyze(active,p);universe.update(f['key'] for f in r['findings'])
        rows.append(dict(id=name,evaluation=c,active_edge_ids=sorted(active.edges),**summary(r,p)))
    common=set(rows[0]['finding_keys'])
    for r in rows:common&=set(r['finding_keys'])
    return commit(app,'scenario_matrix',dict(base,cases=rows,common_findings=sorted(common),context_dependent_findings=sorted(universe-common),decision='BLOCK' if any(r['decision']=='BLOCK' for r in rows) else 'PASS',coverage='Actual deterministic evaluations of every supplied context; unspecified contexts and required AI review are not inferred.'),cancel_event)

def contract_spec(value):
    bound(value);model.fields(value,{'version','assertions'})
    if type(value['version'])is not int or value['version']!=1 or not isinstance(value['assertions'],list) or not 1<=len(value['assertions'])<=32:raise Error('CONTRACT','Use version 1 and 1–32 assertions')
    result=[];seen=set()
    for row in value['assertions']:
        model.fields(row,{'id','source','target','reachable'},{'mode','scope','max_hops','via'})
        r=dict(row,mode=row.get('mode','authority'),via=row.get('via',[]));model.ident(r['id']);model.ident(r['source']);model.ident(r['target']);model.boolean(r['reachable'])
        if r['id'] in seen or r['mode'] not in {'authority','data','delegation'}:raise Error('CONTRACT','Duplicate assertion ID or invalid projection')
        seen.add(r['id'])
        if 'scope' in r:model.clean_text(r['scope'],'Scope',96)
        if 'max_hops' in r:model.integer(r['max_hops'],0,128,'Contract hop bound')
        if not isinstance(r['via'],list) or len(r['via'])>16 or len(set(r['via']))!=len(r['via']):raise Error('CONTRACT','At most 16 distinct required chokepoints')
        for n in r['via']:model.ident(n)
        if not r['reachable'] and ('max_hops' in r or r['via']):raise Error('CONTRACT','An expected absent route cannot require hop/chokepoint assertions')
        result.append(r)
    return dict(version=1,assertions=result)

def create_contract(app,snapshot,spec,title):
    stored=app.snapshot(snapshot);model.clean_text(title,'Contract title',120);s=contract_spec(spec)
    return commit(app,'graph_contract',dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],title=title,spec=s,spec_sha256=sha(s),coverage='Operator requirements, not expected AI answers or claimed observations.'))

def assertion_rows(g,spec,cancel_event=None):
    rows=[]
    for a in spec['assertions']:
        check(cancel_event);known=a['source'] in g.nodes and a['target'] in g.nodes and all(n in g.nodes for n in a['via']);path=g.shortest(a['source'],a['target'],a['mode'],a.get('scope')) if known else None
        checks=[dict(code='KNOWN_ENDPOINTS',passed=known),dict(code='REACHABILITY',passed=known and (path is not None)==a['reachable'])]
        if 'max_hops' in a:checks.append(dict(code='MAX_HOPS',passed=path is not None and path['hops']<=a['max_hops'],actual=path['hops'] if path else None,maximum=a['max_hops']))
        for via in a['via']:
            mandatory=path is not None and via not in {a['source'],a['target']} and g.shortest(a['source'],a['target'],a['mode'],a.get('scope'),exclude_node=via) is None
            checks.append(dict(code='MANDATORY_NODE',node=via,passed=mandatory))
        rows.append(dict(id=a['id'],passed=all(c['passed'] for c in checks),witness=path,checks=checks))
    return rows


def run_contract(app,snapshot,contract,policy=None,review=False,cancel_event=None,**ev):
    model.boolean(review);stored,g,p,base=binding(app,snapshot,policy,**ev);definition=app.report(contract,'graph_contract');spec=contract_spec(definition['payload']['spec']);rows=assertion_rows(g,spec,cancel_event)
    report=app.analysis(snapshot,p,review=review,cancel_event=cancel_event,**base['evaluation']);passed=all(r['passed'] for r in rows)
    return commit(app,'contract_run',dict(base,contract=contract,contract_sha256=definition['sha256'],spec_sha256=sha(spec),analysis=report['id'],assertions=rows,passed=passed,decision='PASS' if passed and report['payload']['gate_decision']=='PASS' else 'BLOCK',coverage='Actual graph assertions plus the full effective graph/AI policy gate; requirements do not substitute for observations.'),cancel_event)

def compare_policies(app,snapshot,baseline_policy,candidate_policy,cancel_event=None,**ev):
    stored,g,p,base=binding(app,snapshot,None,**ev);a=app.resolve_policy(baseline_policy);b=app.resolve_policy(candidate_policy);before=analyze(g,a);after=analyze(g,b);left={f['key']:f for f in before['findings']};right={f['key']:f for f in after['findings']}
    return commit(app,'policy_comparison',dict(base,baseline_policy=a,candidate_policy=b,changed_fields=sorted(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k)),baseline_result=summary(before,a),candidate_result=summary(after,b),introduced_findings=[right[k] for k in sorted(right.keys()-left.keys())],resolved_finding_keys=sorted(left.keys()-right.keys()),decision=summary(after,b)['decision'],coverage='Both policies are constrained by the actual operator baseline; no baseline activation or AI review occurs.'),cancel_event)

def operator_plan(app,snapshot,candidate_policy,cancel_event=None,**ev):
    stored,g,before_policy,base=binding(app,snapshot,None,**ev);control=app.policy_control();candidate=model.policy(candidate_policy);before=analyze(g,before_policy);after=analyze(g,candidate);indicators=[]
    if candidate['max_delegation_hops']>before_policy['max_delegation_hops']:indicators.append('higher_delegation_depth')
    if candidate['min_entry_tier']<before_policy['min_entry_tier']:indicators.append('narrower_entry_detection')
    if candidate['sensitive_threshold']>before_policy['sensitive_threshold']:indicators.append('narrower_sensitive_detection')
    if SEVERITY[candidate['block_severity']]>SEVERITY[before_policy['block_severity']]:indicators.append('higher_block_threshold')
    if before_policy['require_gpu'] and not candidate['require_gpu']:indicators.append('required_gpu_review_removed')
    for collection in ['denied_scopes','forbidden_crossings','required_paths']:
        old={str(v) for v in before_policy[collection]};new={str(v) for v in candidate[collection]}
        if old-new:indicators.append('removed_'+collection)
    rule_changes={}
    for collection in ['route_rules','scope_combinations','capability_boundaries','edge_requirements','capability_combinations','trust_budgets']:
        old={r['id']:r for r in before_policy.get(collection,[])};new={r['id']:r for r in candidate.get(collection,[])}
        rule_changes[collection]=dict(removed=sorted(old.keys()-new.keys()),changed=sorted(k for k in old.keys()&new.keys() if old[k]!=new[k]),added=sorted(new.keys()-old.keys()))
        if old.keys()-new.keys():indicators.append('removed_'+collection)
    result=dict(base,expected_revision=control['revision'],candidate_policy=candidate,candidate_policy_sha256=sha(candidate),before=before,after=after,weakening_indicators=sorted(indicators),rule_changes=rule_changes,applicable=True,coverage='Actual prospective baseline replacement, unlike restrictive per-request comparison. Indicators are not a complete semantic ordering proof. No policy activation, AI review or action execution occurs until explicit bound application.')
    result['plan_sha256']=sha(result)
    return commit(app,'operator_policy_plan',result,cancel_event)
