"""Source-preserving refreshes and independently recomputed containment plans."""
import base64,copy,itertools
from . import model
from .common import Error,sha,source_digests
from .graph import Graph,analyze
from .containment import threats
from .workflow_support import binding,check,commit,finish_plan,missing_routes,pairs


def source_input(app,content_base64,filename,cancel_event=None):
    model.clean_text(filename,'Source filename',160)
    if not isinstance(content_base64,str) or len(content_base64)>1398110:raise Error('SIZE','Provide at most 1 MiB of actual topology source bytes')
    try:raw=base64.b64decode(content_base64,validate=True)
    except ValueError as error:raise Error('INPUT','Invalid actual source-byte encoding') from error
    if len(raw)>1048576:raise Error('SIZE','Source exceeds 1 MiB')
    topology=model.topology(model.parse(raw,filename));record=commit(app,'topology_source_input',dict(filename=filename,content_base64=content_base64,bytes=len(raw),**source_digests(raw),topology_sha256=sha(topology),coverage='Actual operator-supplied topology bytes, not a reconstructed or inferred source file.'),cancel_event)
    return record,topology


def refresh(app,snapshot,content_base64,filename,required=None,policy=None,cancel_event=None,**ev):
    source,g,p,base=binding(app,snapshot,policy,**ev);incoming,topology=source_input(app,content_base64,filename,cancel_event)
    changes={}
    for collection in ['zones','nodes','edges']:
        before={r['id']:r for r in g.topology[collection]};after={r['id']:r for r in topology[collection]}
        changes[collection]=dict(added=sorted(after.keys()-before.keys()),removed=sorted(before.keys()-after.keys()),changed=sorted(k for k in before.keys()&after.keys() if before[k]!=after[k]))
    return finish_plan(app,'source_refresh_plan',base,topology,pairs(g,[] if required is None else required),extra=dict(source_input=incoming['id'],source_input_sha256=incoming['sha256'],changes=changes,coverage='Actual replacement-source preview with before/after graph findings and preservation checks. Publication creates a source-preserving child snapshot. Applicability is not an authorization or assertion that added authority is safe.'),cancel_event=cancel_event)


def materialize(app,p):
    record=app.report(p['source_input'],'topology_source_input');value=record['payload']
    if record['sha256']!=p['source_input_sha256']:raise Error('SOURCE_BINDING','Actual replacement source receipt changed')
    raw=base64.b64decode(value['content_base64'],validate=True)
    if source_digests(raw)!={key:value[key] for key in ['sha256','blake3']} or len(raw)!=value['bytes']:raise Error('SOURCE_BINDING','Actual source bytes differ')
    topology=model.topology(model.parse(raw,value['filename']))
    if sha(topology)!=value['topology_sha256'] or topology!=p['result_topology']:raise Error('SOURCE_BINDING','Actual source topology differs from the prepared result')
    return dict(filename=value['filename'],bytes=len(raw),**source_digests(raw)),raw


def node_containment(app,snapshot,routes,candidates,max_nodes=4,protected=None,required=None,policy=None,cancel_event=None,**ev):
    from .workflow_support import bound
    bound(candidates);model.integer(max_nodes,1,4,'Maximum selected containment nodes');source,g,p,base=binding(app,snapshot,policy,**ev);routes=threats(g,routes)
    if not isinstance(candidates,list) or not 1<=len(candidates)<=12:raise Error('NODE_CONTAINMENT','Choose 1–12 explicit weighted node candidates')
    protected=[] if protected is None else protected
    if not isinstance(protected,list) or len(protected)>32 or len(set(protected))!=len(protected):raise Error('NODE_CONTAINMENT','At most 32 distinct protected nodes')
    for node in protected:
        if model.ident(node) not in g.nodes:raise Error('NODE','Unknown protected node')
    endpoints={r[key] for r in routes for key in ['source','target']};seen=set();incident={};costs={};ineligible=[]
    for row in candidates:
        model.fields(row,{'node','cost'});node=model.ident(row['node']);model.integer(row['cost'],1,1000000,'Isolation cost')
        if node not in g.nodes or node in seen:raise Error('NODE','Duplicate or unknown node candidate')
        seen.add(node);edges=[e for e in g.topology['edges'] if node in {e['source'],e['target']}]
        reason='PROTECTED_OR_ENDPOINT' if node in endpoints or node in protected else 'IRREVOCABLE_INCIDENT_EDGE' if any(not e['revocable'] for e in edges) else None
        if reason:ineligible.append(dict(node=node,reason=reason));continue
        incident[node]={e['id'] for e in edges};costs[node]=row['cost']
    explicit=pairs(g,[] if required is None else required);preservation=[dict(source=a,target=b) for a,b in p['required_paths']]+explicit
    best=None;checked=0;eligible=sorted(incident)
    for size in range(min(max_nodes,len(eligible))+1):
        for selected in itertools.combinations(eligible,size):
            check(cancel_event);checked+=1;removed=set().union(*(incident[n] for n in selected));after=Graph(g.topology,**base['evaluation'],removed=removed)
            if any(after.shortest(r['source'],r['target'],r['mode'],r.get('scope')) is not None for r in routes) or missing_routes(after,preservation):continue
            key=(sum(costs[n] for n in selected),len(selected),selected)
            if best is None or key<best[0]:best=(key,selected,removed)
    topology=copy.deepcopy(g.topology);selected=[];removed=[]
    if best is not None:selected=list(best[1]);removed=sorted(best[2]);topology['edges']=[e for e in topology['edges'] if e['id'] not in best[2]]
    return finish_plan(app,'node_containment_plan',base,topology,explicit,extra=dict(routes=routes,candidates=candidates,protected=protected,selected_nodes=selected,removed_edges=removed,cost=best[0][0] if best else None,ineligible=ineligible,max_nodes=max_nodes,subsets_checked=checked,search_complete=True,feasible=best is not None,additional_blocked=best is None,
        coverage='Exact minimum supplied cost over the eligible selected nodes and explicit maximum cardinality, at most 794 subsets. Removes only incident revocable relationships; nodes and metadata remain for lineage. Endpoints/protected/irrevocable candidates are excluded explicitly. No global optimum outside the supplied search space or live isolation is claimed.'),cancel_event=cancel_event)


def verify_plan(app,plan,cancel_event=None):
    record=app.report(plan);p=record['payload']
    if record['kind'] not in {'containment_plan','attenuation_plan','quarantine_plan','composition_plan','merge_plan','lifetime_plan','control_plan','subgraph_plan','hardening_plan','source_refresh_plan','node_containment_plan'}:raise Error('PLAN_VERIFY','Choose a native topology-result workflow plan')
    if 'required_routes' not in p:raise Error('PLAN_VERIFY','Regenerate older plans to retain explicit route-preservation requirements')
    source=app.snapshot(p['snapshot']);differences=[];check(cancel_event)
    if sha({key:value for key,value in p.items() if key!='plan_sha256'})!=p['plan_sha256']:differences.append('plan_sha256')
    if source['sha256']!=p['snapshot_sha256']:differences.append('snapshot_sha256')
    topology=model.topology(p['result_topology'])
    if sha(topology)!=p['result_topology_sha256']:differences.append('result_topology_sha256')
    before=analyze(Graph(source['payload']['topology'],**p['evaluation']),p['policy']);after=analyze(Graph(topology,**p['evaluation']),p['policy'])
    if before!=p['before']:differences.append('before')
    if after!=p['after']:differences.append('after')
    missing=missing_routes(Graph(topology,**p['evaluation']),p['required_routes'])
    if missing!=p['missing_required_routes']:differences.append('missing_required_routes')
    if record['kind']=='source_refresh_plan':materialize(app,p)
    return commit(app,'plan_verification',dict(snapshot=p['snapshot'],snapshot_sha256=source['sha256'],source_report=plan,source_report_sha256=record['sha256'],policy=p['policy'],evaluation=p['evaluation'],differences=differences,passed=not differences,decision='PASS' if not differences else 'BLOCK',operator_policy_changed=app.policy_control()['sha256']!=p['operator_control_sha256'],
        coverage='Independent re-execution of stored source/result graph calculations and explicit route-preservation checks using the current analyzer. Does not certify solver optimality, omitted assumptions, current plan applicability or authorization. A consistent blocked plan can verify successfully.'),cancel_event)
