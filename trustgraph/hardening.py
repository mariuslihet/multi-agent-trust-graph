"""Actual context/risk counterfactuals and monotone composition of prepared plans."""
import copy
from . import model
from .common import Error,canonical,sha,timestamp
from .graph import Graph,analyze
from .advanced_support import distinct_ids,selected_nodes,requests as checked_requests
from .temporal_access import access_rows
from .workflow_support import binding,bound,check,commit,finish_plan,pairs,summary


def subgraph(app,snapshot,nodes,hops=0,mode='authority',scope=None,required=None,policy=None,cancel_event=None,**ev):
    model.integer(hops,0,8,'Neighborhood hops');source,g,p,base=binding(app,snapshot,policy,**ev)
    selected=set(selected_nodes(g,nodes,maximum=64))
    if scope is not None:
        model.clean_text(scope,'Concrete scope',96)
        if scope=='*':raise Error('SCOPE','Use a concrete scope or omit it')
    adjacency=g.adjacency(mode,scope);frontier=set(selected)
    for _ in range(hops):
        check(cancel_event);frontier={arc['target'] for node in frontier for arc in adjacency[node]}-selected;selected.update(frontier)
    topology=copy.deepcopy(g.topology);topology['nodes']=[n for n in topology['nodes'] if n['id'] in selected];topology['edges']=[e for e in topology['edges'] if e['source'] in selected and e['target'] in selected]
    return finish_plan(app,'subgraph_plan',base,topology,pairs(g,[] if required is None else required),extra=dict(seed_nodes=nodes,hops=hops,mode=mode,scope=scope,selected_nodes=sorted(selected),
        coverage='Induced subset of actual declared nodes/edges, selected by active outgoing projected neighborhoods. Retains declared inactive/future edges between selected nodes and all zone metadata. No route, identity or policy rewrite is inferred; incompatible policy references fail closed.'),cancel_event=cancel_event)


def context_diff(app,snapshot,baseline,candidate,requests=None,policy=None,cancel_event=None):
    from .app import evaluation
    anchor=evaluation();contexts=[]
    for value in [baseline,candidate]:
        model.fields(value,set(),{'at','approvals','context'});contexts.append(evaluation(**{key:value.get(key,anchor[key]) for key in anchor}))
    source,left,p,base=binding(app,snapshot,policy,**contexts[0]);right=Graph(left.topology,**contexts[1]);before=analyze(left,p);after=analyze(right,p)
    previous={f['key']:f for f in before['findings']};current={f['key']:f for f in after['findings']};values=[] if requests is None else checked_requests(left,requests)
    a=access_rows(left,p,summary(before,p)['decision'],values);b=access_rows(right,p,summary(after,p)['decision'],values)
    return commit(app,'context_comparison',dict(base,baseline_context=contexts[0],candidate_context=contexts[1],before=summary(before,p),after=summary(after,p),
        activated_edges=sorted(set(right.edges)-set(left.edges)),deactivated_edges=sorted(set(left.edges)-set(right.edges)),
        introduced_findings=[current[k] for k in sorted(current.keys()-previous.keys())],resolved_finding_keys=sorted(previous.keys()-current.keys()),
        access_changes=[dict(id=x['id'],before=x,after=y) for x,y in zip(a,b) if x['decision']!=y['decision'] or x['reasons']!=y['reasons']],
        review_status='NOT_PERFORMED',coverage='Actual same-snapshot calculations under two explicitly supplied assertion/time contexts. Missing timestamps share one captured anchor. No approval is granted and required unperformed model review remains blocked.'),cancel_event)


def finding_impact(app,analysis,changes,cancel_event=None):
    bound(changes)
    if not isinstance(changes,list) or not 1<=len(changes)<=32:raise Error('FINDING_IMPACT','Select 1–32 declared node/edge disappearance cases')
    original=app.report(analysis,'analysis');payload=original['payload'];source,g,p,base=binding(app,payload['snapshot'],payload['policy'],**payload['evaluation'])
    before=analyze(g,p);keys={row['key'] for row in before['findings']};edges={e['id']:e for e in g.topology['edges']};rows=[];seen=set()
    for value in changes:
        check(cancel_event);model.fields(value,{'kind','id'});model.ident(value['id'])
        if value['kind'] not in {'node','edge'} or (value['kind'],value['id']) in seen:raise Error('FINDING_IMPACT','Unknown or duplicate disappearance selector')
        seen.add((value['kind'],value['id']))
        if value['id'] not in (g.nodes if value['kind']=='node' else edges):raise Error('FINDING_IMPACT','Selected object does not exist')
        removed=[e['id'] for e in edges.values() if e['id']==value['id']] if value['kind']=='edge' else [e['id'] for e in edges.values() if value['id'] in {e['source'],e['target']}]
        result=analyze(Graph(g.topology,**base['evaluation'],removed=removed),p);current={r['key'] for r in result['findings']}
        rows.append(dict(change=value,removed_edges=removed,resolved_finding_keys=sorted(keys-current),introduced_findings=[r for r in result['findings'] if r['key'] not in keys],result=summary(result,p)))
    return commit(app,'finding_impact',dict(base,source_report=analysis,source_report_sha256=original['sha256'],policy_changed=p!=payload['policy'],baseline_result=summary(before,p),cases=rows,
        coverage='Exact independent finding changes when declared relationships disappear, including physical loss of irrevocable relationships. Current baseline is enforced; no revocation is executed and fewer findings do not prove a safer outcome.'),cancel_event)


def compose(app,plans,required=None,cancel_event=None):
    distinct_ids(plans,minimum=2,maximum=8);records=[app.report(i) for i in plans];allowed={'attenuation_plan','lifetime_plan','control_plan','quarantine_plan','removal_plan'}
    first=records[0]['payload'];source,g,p,base=binding(app,first['snapshot'],first['policy'],**first['evaluation']);variants=[];preservation=pairs(g,[] if required is None else required)
    original_edges={e['id']:e for e in g.topology['edges']}
    mutable={'scopes','not_before','expires_at','approval','context'}
    for record in records:
        check(cancel_event);value=record['payload']
        if record['kind'] not in allowed or value.get('applicable') is not True:raise Error('COMPOSE','Select applicable monotone hardening/removal plans')
        if sha({key:item for key,item in value.items() if key!='plan_sha256'})!=value['plan_sha256']:raise Error('COMPOSE','Input plan digest differs')
        if any(value[key]!=base[key] for key in ['snapshot','snapshot_sha256','policy','operator_control_sha256','evaluation']):raise Error('COMPOSE','Plans must share exact source, policy, control revision and evaluation context')
        if record['kind']=='removal_plan':
            topology=copy.deepcopy(g.topology);topology['edges']=[e for e in topology['edges'] if e['id'] not in value['edges']]
            inherited=[dict(source=a,target=b) for a,b in p['required_paths']]
        else:
            if 'required_routes' not in value:raise Error('COMPOSE','Regenerate older plans to capture their explicit preservation requirements')
            topology=model.topology(value['result_topology']);inherited=value['required_routes']
            if sha(topology)!=value['result_topology_sha256']:raise Error('COMPOSE','Input result topology differs')
        if topology['nodes']!=g.topology['nodes'] or topology['zones']!=g.topology['zones']:raise Error('COMPOSE','Only relationship hardening can be composed')
        indexed={e['id']:e for e in topology['edges']}
        if set(indexed)-set(original_edges):raise Error('COMPOSE','A hardening plan cannot introduce relationships')
        for identifier,old in original_edges.items():
            edge=indexed.get(identifier)
            if not old['revocable'] and edge!=old:raise Error('COMPOSE','Irrevocable relationships cannot change')
            if edge is None:continue
            if any(edge[key]!=old[key] for key in set(old)-mutable):raise Error('COMPOSE','A plan changes non-permission relationship metadata')
            if '*' not in old['scopes'] and ('*' in edge['scopes'] or set(edge['scopes'])-set(old['scopes'])):raise Error('COMPOSE','Input plan widens a grant')
            if old['approval'] is not None and edge['approval']!=old['approval'] or any(edge['context'].get(k)!=v for k,v in old['context'].items()):raise Error('COMPOSE','Input plan weakens a control')
            for key in ['not_before','expires_at']:
                if old[key] is not None and (edge[key] is None or (timestamp(edge[key])<timestamp(old[key]) if key=='not_before' else timestamp(edge[key])>timestamp(old[key]))):raise Error('COMPOSE','Input plan widens a lifetime')
        preservation+=pairs(g,inherited,limit=512);variants.append(indexed)
    topology=copy.deepcopy(g.topology);result=[];conflicts=[]
    for old in topology['edges']:
        candidates=[indexed.get(old['id']) for indexed in variants]
        if any(row is None for row in candidates):continue
        edge=copy.deepcopy(old);scopes=None;starts=[];ends=[];approvals=set();context={};bad=[]
        for row in candidates:
            if '*' not in row['scopes']:scopes=set(row['scopes']) if scopes is None else scopes&set(row['scopes'])
            if row['not_before'] is not None:starts.append(row['not_before'])
            if row['expires_at'] is not None:ends.append(row['expires_at'])
            if row['approval'] is not None:approvals.add(row['approval'])
            for key,value in row['context'].items():
                if key in context and context[key]!=value:bad.append('CONTEXT_CONFLICT')
                context[key]=value
        start=max(starts,key=timestamp) if starts else None;end=min(ends,key=timestamp) if ends else None
        if len(approvals)>1:bad.append('APPROVAL_CONFLICT')
        if len(context)>8:bad.append('CONTEXT_LIMIT')
        if start is not None and end is not None and timestamp(start)>=timestamp(end):bad.append('EMPTY_TIME_INTERSECTION')
        if bad:conflicts.append(dict(edge=old['id'],reasons=sorted(set(bad))));result.append(old);continue
        edge.update(scopes=['*'] if scopes is None else sorted(scopes),not_before=start,expires_at=end,approval=next(iter(approvals)) if approvals else None,context=context);result.append(edge)
    topology['edges']=result;unique={canonical(row):row for row in preservation}
    return finish_plan(app,'hardening_plan',base,topology,list(unique.values()),extra=dict(reports=plans,input_plans=[dict(id=r['id'],sha256=r['sha256']) for r in records],conflicts=conflicts,additional_blocked=bool(conflicts),
        coverage='Intersection of actual prepared relationship restrictions under one pinned source/policy/context. Preserves every recorded input-plan route requirement. Conflicting controls or empty time intersections make the proposal inapplicable; no condition or approval is silently dropped.'),cancel_event=cancel_event)
