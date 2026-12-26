"""Scope-level regressions, denial frontiers and exact edge-failure influence."""
from . import model
from .common import Error
from .graph import Graph,SEVERITY
from .containment import threats
from .workflow_support import binding,bound,check,commit

def diagnose(app,snapshot,source,target,mode='authority',scope=None,policy=None,cancel_event=None,**ev):
    stored,g,p,base=binding(app,snapshot,policy,**ev)
    for node in [source,target]:
        if model.ident(node) not in g.nodes:raise Error('NODE','Unknown diagnostic endpoint')
    if scope is not None:model.clean_text(scope,'Scope',96)
    active=g.shortest(source,target,mode,scope);reachable=set(g.tree(source,mode,scope));declared=Graph(g.topology,**base['evaluation'])
    # This projection shows declared structure only, explicitly ignoring activation.
    declared.edges={e['id']:e for e in g.topology['edges']};unconditional=declared.shortest(source,target,mode,scope);structural=declared.shortest(source,target,mode)
    reasons={r['edge']:r['reason'] for r in g.inactive};frontier=[]
    for arc in declared.arcs(mode):
        if arc['source'] not in reachable or arc['target'] in reachable:continue
        edge=declared.edges[arc['edge']];blocked=[]
        if edge['id'] in reasons:blocked.append(reasons[edge['id']])
        if scope is not None and '*' not in edge['scopes'] and scope not in edge['scopes']:blocked.append('edge scope does not carry the request')
        if blocked:frontier.append(dict(arc=arc,reasons=blocked,declared_conditions={k:edge[k] for k in ['not_before','expires_at','approval','context','scopes']}))
    state='REACHABLE' if active is not None else 'STRUCTURAL_GAP' if structural is None else 'SCOPE_ATTENUATED' if unconditional is None else 'CONDITIONS_BLOCK'
    preconditions=[]
    if scope is not None:
        if scope in p['denied_scopes']:preconditions.append('Requested scope is denied by operator policy')
        for node,label in [(source,'Source'),(target,'Target')]:
            if scope not in g.nodes[node]['scopes'] and '*' not in g.nodes[node]['scopes']:preconditions.append(label+' does not declare the requested scope')
    return commit(app,'route_diagnostic',dict(base,source=source,target=target,mode=mode,scope=scope,diagnosis=state,active_path=active,reachable_nodes=sorted(reachable),blocked_frontier=frontier,declared_structural_path=structural,declared_scoped_path=unconditional,authorization_preconditions=preconditions,coverage='Exact current path and blocking frontier. Declared-only paths may require incompatible conditions and are NOT proposed approval/context grants or authorization.'),cancel_event)

def edge_impact(app,snapshot,routes,policy=None,cancel_event=None,**ev):
    stored,g,p,base=binding(app,snapshot,policy,**ev);routes=threats(g,routes);baseline=[g.shortest(r['source'],r['target'],r['mode'],r.get('scope')) for r in routes];rows=[]
    for eid in sorted(g.edges):
        check(cancel_event);candidate=Graph(g.topology,**base['evaluation'],removed=[eid]);lost=[]
        for index,row in enumerate(routes):
            if baseline[index] is not None and candidate.shortest(row['source'],row['target'],row['mode'],row.get('scope')) is None:lost.append(index)
        score=sum(max(g.nodes[routes[i]['target']]['impact'],g.nodes[routes[i]['target']]['sensitivity']) for i in lost)
        rows.append(dict(edge=eid,revocable=g.edges[eid]['revocable'],revocation_cost=g.edges[eid]['cost'],broken_route_indexes=lost,affected_routes=len(lost),weighted_target_loss=score))
    return commit(app,'edge_impact',dict(base,routes=[dict(r,baseline_witness=w) for r,w in zip(routes,baseline)],edges=sorted(rows,key=lambda r:(-r['weighted_target_loss'],-r['affected_routes'],r['edge'])),coverage='Exact loss of supplied active routes under each individual original-edge failure. No runtime failure or compromise probability is estimated.'),cancel_event)

def scope_diff(app,baseline,candidate,scopes=None,policy=None,cancel_event=None,**ev):
    stored,left,p,base=binding(app,baseline,policy,**ev);right_source=app.snapshot(candidate);right=Graph(right_source['payload']['topology'],**base['evaluation'])
    if scopes is None:
        selected=sorted({scope for g in [left,right] for row in [*g.nodes.values(),*g.edges.values()] for scope in row['scopes']}|model.policy_scopes(p))
    else:
        selected=model.strings(scopes,128)
        if not selected or '*' in selected:raise Error('SCOPE_DIFF','Select concrete scopes, or omit the list to include symbolic wildcard exposure')
    operations=[0]
    def exposure(g):
        found={}
        for actor in sorted(g.nodes):
            if g.nodes[actor]['kind'] not in model.ACTORS:continue
            for scope in selected:
                check(cancel_event);reachable=g.tree(actor,scope=scope)
                for target in sorted(g.nodes):
                    node=g.nodes[target]
                    if node['kind'] not in {'tool','resource','sink'}:continue
                    operations[0]+=1
                    if operations[0]>100000:raise Error('SCOPE_DIFF_LIMIT','More than 100,000 capability checks; select fewer concrete scopes')
                    if target in reachable and (scope in node['scopes'] or '*' in node['scopes']):found[(actor,target,scope)]=True
                    if len(found)>20000:raise Error('SCOPE_DIFF_LIMIT','More than 20,000 potential capability routes; select fewer scopes')
        return found
    before=exposure(left);after=exposure(right);added=[];removed=[];arcs=0
    for key in sorted(after.keys()-before.keys()):
        actor,target,scope=key;path=right.shortest(actor,target,scope=scope);arcs+=path['hops']
        if arcs>50000:raise Error('SCOPE_DIFF_LIMIT','New witness output exceeds 50,000 arcs')
        node=right.nodes[target];source=right.nodes[actor];untrusted=source['entry'] or right.zones[source['zone']]['tier']<=p['min_entry_tier'];severity='CRITICAL' if untrusted and max(node['impact'],node['sensitivity'])==3 else 'HIGH'
        added.append(dict(actor=actor,target=target,scope=scope,symbolic_wildcard=scope=='*',severity=severity,source_declares_scope=scope in source['scopes'] or '*' in source['scopes'],policy_denied=scope in p['denied_scopes'],witness=path))
    for actor,target,scope in sorted(before.keys()-after.keys()):removed.append(dict(actor=actor,target=target,scope=scope))
    block=p['require_gpu'] or any(SEVERITY[r['severity']]>=SEVERITY[p['block_severity']] for r in added)
    return commit(app,'scope_regression',dict(base,baseline=baseline,candidate=candidate,candidate_sha256=right_source['sha256'],scopes=selected,baseline_routes=len(before),candidate_routes=len(after),added=added,removed=removed,checks=operations[0],decision='BLOCK' if block else 'PASS',gpu_review_required=p['require_gpu'],review_status='NOT_PERFORMED',coverage='Exact potential target-declared scope routes in the selected vocabulary and context, distinct from full authorization. A wildcard row is symbolic, not enumeration of infinite scope names.'),cancel_event)
