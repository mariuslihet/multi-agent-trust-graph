"""Multi-route separation, scope attenuation, quarantine and composition plans."""
import copy,time
from . import model
from .common import Error,canonical,sha
from .graph import Graph,minimum_cut
from .workflow_support import binding,bound,check,commit,finish_plan,missing_routes,node_ids,pairs

def threats(g,values):
    bound(values)
    if not isinstance(values,list) or not 1<=len(values)<=16:raise Error('CONTAINMENT','Specify 1–16 actual threat routes')
    out=[]
    for row in values:
        model.fields(row,{'source','target'},{'mode','scope'});r=dict(row,mode=row.get('mode','authority'))
        if r['source']==r['target'] or r['mode'] not in {'authority','data','delegation'}:raise Error('CONTAINMENT','Threat endpoints must differ and use a known projection')
        for key in ['source','target']:
            if model.ident(r[key]) not in g.nodes:raise Error('NODE','Unknown threat endpoint')
        if 'scope' in r:
            model.clean_text(r['scope'],'Scope',96)
            if r['scope']=='*':raise Error('SCOPE','Use a concrete threat scope')
        out.append(r)
    if len({canonical(r) for r in out})!=len(out):raise Error('CONTAINMENT','Duplicate threat route')
    return out

def solve(g,routes,required,protected,cancel_event=None,budget=30000,seconds=5):
    protected=set(protected)
    if protected-set(g.edges):raise Error('CONTAINMENT','Protected edges must be active')
    if missing_routes(g,required):return dict(feasible=False,complete=True,optimal=True,edges=[],cost=None,states=0,reason='A required route is already missing')
    lower=0
    for row in routes:
        check(cancel_event);projection=g
        if row.get('scope') is not None:
            topology=copy.deepcopy(g.topology)
            topology['edges']=[e for e in topology['edges'] if '*' in e['scopes'] or row['scope'] in e['scopes']]
            retained={e['id'] for e in topology['edges']}
            projection=Graph(topology,g.at,g.approvals,g.context,g.removed&retained)
        cut=minimum_cut(projection,row['source'],row['target'],row['mode'],protected&set(projection.edges))
        if not cut['feasible']:return dict(feasible=False,complete=True,optimal=True,edges=[],cost=None,states=0,reason='A threat has no revocable separation')
        lower=max(lower,cut['cost'])
    start=time.monotonic();stack=[frozenset()];seen=set();best=None;states=0;complete=True
    while stack:
        check(cancel_event)
        if states>=budget or time.monotonic()-start>=seconds:complete=False;break
        removed=stack.pop()
        if removed in seen:continue
        seen.add(removed);states+=1;cost=sum(g.edges[e]['cost'] for e in removed)
        if best and cost>=best[0]:continue
        active=Graph(g.topology,g.at,g.approvals,g.context,g.removed|set(removed))
        if missing_routes(active,required):continue
        witnesses=[]
        for row in routes:
            path=active.shortest(row['source'],row['target'],row['mode'],row.get('scope'))
            if path is not None:witnesses.append(path)
        if not witnesses:
            best=(cost,sorted(removed))
            if cost==lower:break
            continue
        choices=[]
        for w in witnesses:
            choices.append(sorted({e for e in w['edges'] if g.edges[e]['revocable'] and e not in protected},key=lambda e:(g.edges[e]['cost'],e),reverse=True))
        chosen=min(choices,key=lambda c:(len(c),c))
        for eid in chosen:stack.append(removed|{eid})
    if best:
        after=Graph(g.topology,g.at,g.approvals,g.context,g.removed|set(best[1]))
        verified=not missing_routes(after,required) and all(after.shortest(r['source'],r['target'],r['mode'],r.get('scope')) is None for r in routes)
        if not verified:raise Error('CONTAINMENT','Internal multi-route separation verification failed')
    return dict(feasible=best is not None,complete=complete,optimal=complete,edges=best[1] if best else [],cost=best[0] if best else None,states=states,verified=bool(best),lower_bound=lower,reason=None if best else 'No preserving cut found'+(' within search bounds' if not complete else ''),coverage='Exact minimum shared-edge revocation cost only when complete; mixed projections/scopes verified independently. Bound: 30,000 states / five seconds.')

def plan(app,snapshot,routes,protected=None,required=None,policy=None,cancel_event=None,**ev):
    stored,g,p,base=binding(app,snapshot,policy,**ev);routes=threats(g,routes);required=pairs(g,[] if required is None else required)+[dict(source=a,target=b) for a,b in p['required_paths']]
    protected=[] if protected is None else protected
    if not isinstance(protected,list) or len(protected)>64:raise Error('CONTAINMENT','At most 64 protected edge IDs')
    for x in protected:model.ident(x)
    solution=solve(g,routes,required,protected,cancel_event);topology=copy.deepcopy(g.topology);topology['edges']=[e for e in topology['edges'] if e['id'] not in solution['edges']]
    report=finish_plan(app,'containment_plan',base,topology,required,extra=dict(routes=routes,protected_edges=sorted(set(protected)),solution=solution,coverage=solution.get('coverage','Exact infeasibility or required-route refusal; no cut is published.')),cancel_event=cancel_event)
    return report

def attenuation(app,snapshot,changes,required=None,policy=None,cancel_event=None,**ev):
    bound(changes);stored,g,p,base=binding(app,snapshot,policy,**ev)
    if not isinstance(changes,list) or not 1<=len(changes)<=32:raise Error('ATTENUATION','Use 1–32 explicit edge scope restrictions')
    topology=copy.deepcopy(g.topology);all_edges={e['id']:e for e in topology['edges']};seen=set();observations=[]
    for row in changes:
        model.fields(row,{'edge','scopes'});eid=model.ident(row['edge']);scopes=model.strings(row['scopes']);old=all_edges.get(eid)
        if eid in seen or old is None:raise Error('ATTENUATION','Duplicate or unknown edge')
        seen.add(eid)
        if not old['revocable']:raise Error('ATTENUATION','Irrevocable relationships cannot be attenuated')
        if '*' not in old['scopes'] and ('*' in scopes or set(scopes)-set(old['scopes'])):raise Error('ATTENUATION','Scope restriction cannot grant or broaden authority')
        observations.append(dict(edge=eid,before=list(old['scopes']),after=scopes));old['scopes']=scopes
    required=pairs(g,[] if required is None else required)
    return finish_plan(app,'attenuation_plan',base,topology,required,extra=dict(changes=observations,coverage='Only explicit edge-scope narrowing; structural authority/data routes may remain. Required concrete-scope routes are checked separately.'),cancel_event=cancel_event)

def quarantine(app,snapshot,nodes,required=None,policy=None,cancel_event=None,**ev):
    stored,g,p,base=binding(app,snapshot,policy,**ev);nodes=node_ids(g,nodes,'quarantined nodes',16);incident=[e for e in g.topology['edges'] if e['source'] in nodes or e['target'] in nodes]
    blocked=sorted(e['id'] for e in incident if not e['revocable']);topology=copy.deepcopy(g.topology);removed=sorted(e['id'] for e in incident if e['revocable']);topology['edges']=[e for e in topology['edges'] if e['id'] not in removed]
    return finish_plan(app,'quarantine_plan',base,topology,pairs(g,[] if required is None else required),extra=dict(nodes=nodes,removed_edges=removed,irrevocable_incident_edges=blocked,additional_blocked=bool(blocked),coverage='Revokes every declared incident relationship, including inactive/future edges. It isolates graph nodes only; no host process is stopped.'),cancel_event=cancel_event)

def impact(app,snapshot,nodes,policy=None,cancel_event=None,**ev):
    stored,g,p,base=binding(app,snapshot,policy,**ev);nodes=node_ids(g,nodes,'failure nodes',16);removed=[e['id'] for e in g.topology['edges'] if e['source'] in nodes or e['target'] in nodes];after=Graph(g.topology,**base['evaluation'],removed=removed);lost=[]
    for actor in sorted(g.nodes):
        check(cancel_event)
        if g.nodes[actor]['kind'] not in model.ACTORS:continue
        before=g.reachable(actor);remaining=after.reachable(actor)
        for target in sorted(before-remaining):lost.append(dict(source=actor,target=target,kind=g.nodes[target]['kind'],witness=g.shortest(actor,target)))
    return commit(app,'failure_impact',dict(base,nodes=nodes,removed_edges=removed,lost_routes=lost,affected_actors=sorted({x['source'] for x in lost}),missing_required_routes=missing_routes(after,[dict(source=a,target=b) for a,b in p['required_paths']]),coverage='Actual reachability loss when all incident edges disappear, regardless of revocability; not a simulated runtime outage.'),cancel_event)

def compose(app,snapshots,name,resolutions=None,policy=None,cancel_event=None,**ev):
    if not isinstance(snapshots,list) or not 2<=len(snapshots)<=8 or len(set(snapshots))!=len(snapshots):raise Error('COMPOSITION','Choose 2–8 distinct actual snapshots')
    model.clean_text(name,'Composed topology name',120);resolutions=[] if resolutions is None else resolutions
    if not isinstance(resolutions,list):raise Error('COMPOSITION','Conflict resolutions must be a list')
    bound(resolutions);sources=[app.snapshot(i) for i in snapshots];stored,g,p,base=binding(app,snapshots[0],policy,**ev);choices={}
    for row in resolutions:
        model.fields(row,{'kind','id','snapshot'});key=(row['kind'],model.ident(row['id']))
        if row['kind'] not in {'zones','nodes','edges'} or row['snapshot'] not in snapshots or key in choices:raise Error('COMPOSITION','Invalid or duplicate explicit conflict resolution')
        choices[key]=row['snapshot']
    topology=dict(version=1,name=name);conflicts=[];used=set()
    for collection in ['zones','nodes','edges']:
        entries={}
        for source in sources:
            for value in source['payload']['topology'][collection]:entries.setdefault(value['id'],[]).append((source['id'],value))
        result=[]
        for identifier,versions in sorted(entries.items()):
            different=len({canonical(v) for _,v in versions})>1;key=(collection,identifier)
            if different:
                selected=choices.get(key)
                if selected is None:raise Error('COMPOSITION_CONFLICT','Resolve differing '+collection+' ID '+identifier+' explicitly')
                values=[v for source,v in versions if source==selected]
                if not values:raise Error('COMPOSITION','Chosen source does not contain the conflicting ID')
                value=values[0];used.add(key);conflicts.append(dict(kind=collection,id=identifier,selected_snapshot=selected))
            else:value=versions[0][1]
            result.append(copy.deepcopy(value))
        topology[collection]=result
    if set(choices)-used:raise Error('COMPOSITION','Resolution does not correspond to an actual conflict')
    return finish_plan(app,'composition_plan',base,topology,extra=dict(sources=[dict(id=s['id'],sha256=s['sha256']) for s in sources],resolved_conflicts=conflicts,coverage='Exact ID-based union of actual snapshots with explicit conflict choices; no identities or relationships are inferred.'),cancel_event=cancel_event)
