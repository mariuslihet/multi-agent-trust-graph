"""Deterministic directed graph algorithms; original edge IDs survive all projections."""
from collections import defaultdict,deque
import time
from .common import Error,sha,timestamp
from .model import AUTH,ACTORS,policy_scopes

SEVERITY={'LOW':1,'MEDIUM':2,'HIGH':3,'CRITICAL':4}

class Graph:
    def __init__(self,topology,at,approvals=(),context=None,removed=()):
        self.topology=topology;self.nodes={n['id']:n for n in topology['nodes']};self.zones={z['id']:z for z in topology['zones']}
        self.at=at;self.instant=timestamp(at);self.approvals=set(approvals);self.context=context or {};self.removed=set(removed)
        self._arc_cache={};self._adjacency_cache={};self._tree_cache={}
        all_edges={e['id']:e for e in topology['edges']}
        if self.removed-set(all_edges):raise Error('EDGE','Unknown edge removal')
        self.edges={};self.inactive=[]
        for e in topology['edges']:
            reason='removed' if e['id'] in self.removed else 'not started' if e['not_before'] and self.instant<timestamp(e['not_before']) else 'expired' if e['expires_at'] and self.instant>=timestamp(e['expires_at']) else 'approval missing' if e['approval'] and e['approval'] not in self.approvals else 'context mismatch' if any(self.context.get(k)!=v for k,v in e['context'].items()) else None
            if reason:self.inactive.append(dict(edge=e['id'],reason=reason))
            else:self.edges[e['id']]=e
    def arcs(self,mode='authority',scope=None):
        if mode not in {'authority','data','delegation'}:raise Error('QUERY','Unknown graph mode')
        if (mode,scope) in self._arc_cache:return self._arc_cache[(mode,scope)]
        out=[]
        for e in self.edges.values():
            a,b,k=e['source'],e['target'],e['kind']
            if scope is not None and '*' not in e['scopes'] and scope not in e['scopes']:continue
            if mode=='delegation':pairs=[(a,b)] if k=='DELEGATES_TO' else []
            elif mode=='authority':pairs=[(a,b)] if k in AUTH else []
            elif k=='READS':pairs=[(b,a)]
            elif k in {'SHARES_MEMORY','INVOKES'}:pairs=[(a,b),(b,a)]
            elif k in {'ASSUMES_ROLE','GRANTS'}:pairs=[]
            else:pairs=[(a,b)]
            out.extend(dict(source=x,target=y,edge=e['id'],reverse=(x,y)!=(a,b)) for x,y in pairs)
        value=sorted(out,key=lambda a:(a['source'],a['target'],a['edge'],a['reverse']));self._arc_cache[(mode,scope)]=value;return value
    def adjacency(self,mode='authority',scope=None,exclude_node=None):
        key=(mode,scope,exclude_node)
        if key in self._adjacency_cache:return self._adjacency_cache[key]
        adjacency=defaultdict(list)
        for a in self.arcs(mode,scope):
            if exclude_node not in (a['source'],a['target']):adjacency[a['source']].append(a)
        self._adjacency_cache[key]=adjacency;return adjacency
    def tree(self,source,mode='authority',scope=None,exclude_node=None):
        key=(source,mode,scope,exclude_node)
        if key in self._tree_cache:return self._tree_cache[key]
        adjacency=self.adjacency(mode,scope,exclude_node);todo=deque([source]);previous={source:None}
        while todo:
            for arc in adjacency[todo.popleft()]:
                if arc['target'] not in previous:previous[arc['target']]=arc;todo.append(arc['target'])
        # Per-instance bounded cache; missing entries are recomputed exactly.
        if len(self._tree_cache)>=2048:self._tree_cache.clear()
        self._tree_cache[key]=previous;return previous
    def shortest(self,source,target,mode='authority',scope=None,exclude_node=None):
        if source not in self.nodes or target not in self.nodes:raise Error('NODE','Unknown query endpoint')
        if source==exclude_node or target==exclude_node:return None
        previous=self.tree(source,mode,scope,exclude_node)
        if target not in previous:return None
        path=[];node=target
        while previous[node] is not None:
            arc=previous[node];path.append(arc);node=arc['source']
        return self.witness(source,list(reversed(path)),mode)
    def reachable(self,source,mode='authority',exclude_node=None):
        if source not in self.nodes:raise Error('NODE','Unknown source')
        if source==exclude_node:return set()
        return set(self.tree(source,mode,exclude_node=exclude_node))
    def witness(self,source,arcs,mode):return dict(mode=mode,nodes=[source]+[a['target'] for a in arcs],edges=[a['edge'] for a in arcs],arcs=arcs,hops=len(arcs))
    def paths(self,source,target,mode='authority',hops=8,limit=100,expansions=20000,scope=None):
        if source not in self.nodes or target not in self.nodes:raise Error('NODE','Unknown path endpoint')
        if type(hops)is not int or not 1<=hops<=16 or type(limit)is not int or not 1<=limit<=500:raise Error('QUERY','Path limits: 1–16 hops, 1–500 paths')
        adjacency=self.adjacency(mode,scope);stack=[(source,[],{source})];result=[];steps=0;complete=True
        while stack:
            node,arcs,seen=stack.pop();steps+=1
            if steps>expansions:complete=False;break
            if node==target:
                result.append(self.witness(source,arcs,mode))
                if len(result)>=limit and stack:complete=False;break
                continue
            if len(arcs)>=hops:continue
            for a in reversed(adjacency[node]):
                if a['target'] not in seen:stack.append((a['target'],arcs+[a],seen|{a['target']}))
        return dict(paths=result,complete_within_hop_limit=complete,hop_limit=hops,expansions=min(steps,expansions),coverage='Simple paths only, bounded by explicit hop/path/expansion limits')

def components(graph,mode='delegation'):
    adjacency=graph.adjacency(mode);index=0;indices={};low={};stack=[];on=set();result=[]
    def visit(v):
        nonlocal index
        indices[v]=low[v]=index;index+=1;stack.append(v);on.add(v)
        for a in adjacency[v]:
            w=a['target']
            if w not in indices:visit(w);low[v]=min(low[v],low[w])
            elif w in on:low[v]=min(low[v],indices[w])
        if low[v]==indices[v]:
            group=[]
            while True:
                w=stack.pop();on.remove(w);group.append(w)
                if w==v:break
            if len(group)>1 or any(a['target']==v for a in adjacency[v]):result.append(sorted(group))
    for v in sorted(graph.nodes):
        if v not in indices:visit(v)
    return sorted(result)

def cycle_witness(graph,group):
    first=group[0]
    for arc in graph.adjacency('delegation')[first]:
        if arc['target'] not in group:continue
        path=graph.shortest(arc['target'],first,'delegation')
        if path:return graph.witness(first,[arc]+path['arcs'],'delegation')

def finding(kind,severity,message,witness=None,subject=None):
    # Stable semantic key deliberately excludes witness choice and random record UUID.
    basis=dict(kind=kind,subject=subject if subject is not None else (witness['nodes'][0],witness['nodes'][-1]) if witness else message)
    return dict(key=sha(basis),kind=kind,severity=severity,message=message,witness=witness,subject=basis['subject'])

def analyze(graph,policy):
    output_arcs=[0]
    class WitnessList(list):
        def append(self,value):
            path=value.get('witness')
            if path:output_arcs[0]+=len(path['arcs'])
            output_arcs[0]+=sum(len(r['witness']['arcs']) for r in value.get('capability_witnesses',[]))
            if output_arcs[0]>50000:raise Error('ANALYSIS_LIMIT','Actual witness output exceeds 50,000 arcs; use a smaller topology or narrower active context. No complete analysis is claimed.')
            super().append(value)
    findings=WitnessList();matrix=WitnessList();blast=[];effective=[];boundary=[];n=graph.nodes;z=graph.zones
    if any(a not in z or b not in z for a,b in policy['forbidden_crossings']):raise Error('POLICY','A forbidden crossing names an unknown trust zone')
    threshold=policy['sensitive_threshold'];agents=[a for a in sorted(n) if n[a]['kind'] in ACTORS]
    known_scopes=({s for item in [*n.values(),*graph.edges.values()] for s in item['scopes']}|policy_scopes(policy))-{'*'}
    entries=[a for a in agents if n[a]['entry'] or z[n[a]['zone']]['tier']<=policy['min_entry_tier']]
    sensitive=[a for a in sorted(n) if n[a]['sensitivity']>=threshold]
    targets=[a for a in sorted(n) if n[a]['impact']>=threshold or n[a]['sensitivity']>=threshold]
    sinks=[a for a in sorted(n) if n[a]['kind']=='sink' or z[n[a]['zone']]['external']]
    for a in agents:
        reachable=graph.reachable(a);risks=[b for b in targets if b in reachable and b!=a];scopes=set()
        for b in sorted(reachable):
            if n[b]['kind'] in {'tool','resource','sink'}:
                path=graph.shortest(a,b);matrix.append(dict(agent=a,target=b,hops=path['hops'],direct=path['hops']==1,witness=path))
                candidate_scopes=sorted(known_scopes|{'*'}) if '*' in n[b]['scopes'] else n[b]['scopes']
                for scope in candidate_scopes:
                    scoped_path=graph.shortest(a,b,scope=scope)
                    if scoped_path:
                        scopes.add(scope)
                        if scope in policy['denied_scopes']:findings.append(finding('FORBIDDEN_SCOPE_REACHABILITY','HIGH','An active route carries a scope prohibited by policy',scoped_path,[a,scope]))
        effective.append(dict(agent=a,potential_scopes=sorted(scopes),declared_scopes=n[a]['scopes'],excess_scopes=sorted(scopes-set(n[a]['scopes'])) if '*' not in n[a]['scopes'] else []))
        blast.append(dict(agent=a,sensitive_reachable=len(risks),weighted_score=sum(max(n[b]['impact'],n[b]['sensitivity']) for b in risks),targets=risks))
        for b in risks:
            path=graph.shortest(a,b)
            if a in entries:findings.append(finding('TRANSITIVE_PRIVILEGE' if path['hops']>=2 else 'DIRECT_SENSITIVE_ACCESS','CRITICAL' if n[b]['impact']==3 or n[b]['sensitivity']==3 else 'HIGH','Entry identity can reach a sensitive capability'+(' through intermediaries' if path['hops']>=2 else ' directly'),path))
        depth=delegation_depth(graph,a,policy['max_delegation_hops'])
        if depth['path']:findings.append(finding('DELEGATION_DEPTH','HIGH','An active simple delegation chain exceeds the allowed depth',depth['path'],a))
        if not depth['complete']:findings.append(finding('ANALYSIS_LIMIT','HIGH','Delegation-depth search exceeded its explicit expansion budget',subject=a))
    for group in components(graph):findings.append(finding('DELEGATION_CYCLE','HIGH','Circular delegation is active',cycle_witness(graph,group),group))
    for e in graph.edges.values():
        a,b=n[e['source']],n[e['target']];za,zb=z[a['zone']],z[b['zone']]
        if a['zone']!=b['zone']:
            boundary.append(dict(edge=e['id'],source_zone=a['zone'],target_zone=b['zone'],source_tier=za['tier'],target_tier=zb['tier'],approval=e['approval']))
            forbidden=[a['zone'],b['zone']] in policy['forbidden_crossings']
            if forbidden or e['kind'] in AUTH and zb['tier']>za['tier'] and not e['approval']:
                findings.append(finding('FORBIDDEN_CROSSING' if forbidden else 'UNGUARDED_TRUST_CROSSING','HIGH','Active edge crosses a prohibited or higher-trust boundary',graph.witness(a['id'],[dict(source=a['id'],target=b['id'],edge=e['id'],reverse=False)],'authority'),e['id']))
        if e['kind']=='DELEGATES_TO':
            downstream=set(b['scopes']);allowed=set(a['scopes'])
            if '*' not in allowed:
                broadened=downstream-allowed if '*' in e['scopes'] else downstream&set(e['scopes'])-allowed
                if broadened:findings.append(finding('SCOPE_AMPLIFICATION','HIGH','Delegation exposes scopes outside the delegator declaration',subject=dict(edge=e['id'],scopes=sorted(broadened))))
    for source in sensitive:
        for sink in sinks:
            if source==sink:continue
            path=graph.shortest(source,sink,'data')
            if path and (z[n[sink]['zone']]['external'] or z[n[sink]['zone']]['tier']<z[n[source]['zone']]['tier']):findings.append(finding('DATA_LEAKAGE','CRITICAL','Sensitive data can flow to a lower-trust or external destination',path))
    for resource in sorted(n):
        sharing=[e for e in graph.edges.values() if e['kind']=='SHARES_MEMORY' and e['target']==resource]
        for i,left in enumerate(sharing):
            for right in sharing[i+1:]:
                a,b=left['source'],right['source']
                if n[a]['zone']!=n[b]['zone']:
                    path=graph.shortest(a,b,'data');findings.append(finding('SHARED_MEMORY_BOUNDARY','HIGH','Agents in different zones share bidirectional memory',path,sorted([a,b,resource])))
    for a in agents:
        untrusted=next((e for e in entries if graph.shortest(e,a,'data')),None)
        read=next((s for s in sensitive if s!=a and graph.shortest(s,a,'data')),None)
        outbound=next((s for s in sinks if s!=a and graph.shortest(a,s,'data')),None)
        if untrusted is not None and read is not None and outbound is not None:findings.append(finding('TOXIC_COMBINATION','CRITICAL','Agent combines untrusted input, sensitive data and an outbound route',graph.shortest(read,outbound,'data'),a))
    for a,b in policy['required_paths']:
        if a not in n or b not in n or not graph.shortest(a,b):findings.append(finding('REQUIRED_PATH_MISSING','HIGH','Required operational authority route is absent',subject=[a,b]))
    from .route_rules import evaluate as evaluate_route_rules
    for rule_finding in evaluate_route_rules(graph,policy):findings.append(rule_finding)
    from .policy_workflows import boundary_findings
    for rule_finding in boundary_findings(graph,policy):findings.append(rule_finding)
    from .governance import findings as governance_findings
    for rule_finding in governance_findings(graph,policy):findings.append(rule_finding)
    from .trust_budgets import findings as budget_findings
    for rule_finding in budget_findings(graph,policy):findings.append(rule_finding)
    unique={f['key']:f for f in findings};findings=sorted(unique.values(),key=lambda f:(-SEVERITY[f['severity']],f['kind'],f['key']))
    blocked=any(SEVERITY[f['severity']]>=SEVERITY[policy['block_severity']] for f in findings)
    distribution={str(h):sum(f['witness'] is not None and f['witness']['hops']==h for f in findings) for h in sorted({f['witness']['hops'] for f in findings if f['witness']})}
    return dict(decision='BLOCK' if blocked else 'PASS',findings=findings,matrix=matrix,blast_radius=sorted(blast,key=lambda x:(-x['weighted_score'],x['agent'])),effective_permissions=effective,boundary_crossings=boundary,active_edges=len(graph.edges),inactive_edges=graph.inactive,metrics=dict(nodes=len(n),edges=len(graph.edges),findings=len(findings),by_severity={s:sum(f['severity']==s for f in findings) for s in SEVERITY},path_length_distribution=distribution),coverage='Exact reachability and shortest witnesses in the declared active graph. Not observed runtime permissions, semantic sanitization or proof of application security.')

def delegation_depth(graph,source,maximum,budget=20000):
    adjacency=graph.adjacency('delegation');stack=[(source,[],{source})];steps=0
    while stack:
        node,arcs,seen=stack.pop();steps+=1
        if steps>budget:return dict(path=None,complete=False)
        if len(arcs)>maximum:return dict(path=graph.witness(source,arcs,'delegation'),complete=True)
        for arc in reversed(adjacency[node]):
            if arc['target'] not in seen:stack.append((arc['target'],arcs+[arc],seen|{arc['target']}))
    return dict(path=None,complete=True)

def chokepoints(graph,source,target,mode='authority',scope=None):
    path=graph.shortest(source,target,mode,scope)
    if path is None:return dict(reachable=False,nodes=[])
    mandatory=[n for n in sorted(graph.nodes) if n not in {source,target} and graph.shortest(source,target,mode,scope,exclude_node=n) is None]
    return dict(reachable=True,nodes=mandatory,coverage='Directed source-target dominators by exact removal tests')

def minimum_cut(graph,source,target,mode='authority',protected=()):
    if source==target:raise Error('CUT','Source and target must differ')
    graph.shortest(source,target,mode);protected=set(protected)
    if protected-set(graph.edges):raise Error('CUT','Protected edge is not active')
    # Each original edge is one costed gate, shared by reverse data arcs.
    infinity=sum(e['cost'] for e in graph.edges.values())+1;capacity=defaultdict(dict)
    def add(a,b,c):capacity[a][b]=capacity[a].get(b,0)+c;capacity[b].setdefault(a,0)
    for eid,e in graph.edges.items():
        arcs=[a for a in graph.arcs(mode) if a['edge']==eid]
        if not arcs:continue
        x=('edge-in',eid);y=('edge-out',eid);add(x,y,e['cost'] if e['revocable'] and eid not in protected else infinity)
        for arc in arcs:add(('node',arc['source']),x,infinity);add(y,('node',arc['target']),infinity)
    start=('node',source);end=('node',target);flow=0
    while True:
        todo=deque([start]);previous={start:None}
        while todo and end not in previous:
            v=todo.popleft()
            for w in sorted(capacity[v]):
                if capacity[v][w]>0 and w not in previous:previous[w]=v;todo.append(w)
        if end not in previous:break
        amount=infinity;v=end
        while previous[v] is not None:amount=min(amount,capacity[previous[v]][v]);v=previous[v]
        v=end
        while previous[v] is not None:
            u=previous[v];capacity[u][v]-=amount;capacity[v][u]=capacity[v].get(u,0)+amount;v=u
        flow+=amount
        if flow>=infinity:return dict(feasible=False,edges=[],cost=None,reason='No finite cut without protected or irrevocable edges')
    reachable={start};todo=[start]
    while todo:
        for w,c in capacity[todo.pop()].items():
            if c>0 and w not in reachable:reachable.add(w);todo.append(w)
    cut=sorted(e for e in graph.edges if ('edge-in',e) in reachable and ('edge-out',e) not in reachable)
    check=Graph(graph.topology,graph.at,graph.approvals,graph.context,graph.removed|set(cut))
    if check.shortest(source,target,mode) is not None:raise Error('CUT','Internal cut verification failed')
    return dict(feasible=True,edges=cut,cost=sum(graph.edges[e]['cost'] for e in cut),verified=True,coverage='Exact minimum cost for this source/target projection. Required-route preservation must be checked separately.')

def preserving_cut(graph,source,target,mode,required_paths,protected=(),budget=20000,seconds=3):
    """Exact branch-and-bound when complete; explicit inconclusive status on bounds."""
    graph.shortest(source,target,mode);protected=set(protected)
    if source==target:raise Error('CUT','Source and target must differ')
    if protected-set(graph.edges):raise Error('CUT','Protected edge is not active')
    baseline=minimum_cut(graph,source,target,mode,protected)
    if not baseline['feasible']:return dict(baseline,optimal=True,complete=True,states=0)
    deadline=time.monotonic()+seconds;stack=[frozenset()];seen=set();best=None;states=0;complete=True
    while stack:
        if states>=budget or time.monotonic()>deadline:complete=False;break
        removed=stack.pop()
        if removed in seen:continue
        seen.add(removed);states+=1;cost=sum(graph.edges[e]['cost'] for e in removed)
        if best is not None and cost>=best[0]:continue
        candidate=Graph(graph.topology,graph.at,graph.approvals,graph.context,graph.removed|set(removed))
        if any(a not in graph.nodes or b not in graph.nodes or candidate.shortest(a,b) is None for a,b in required_paths):continue
        witness=candidate.shortest(source,target,mode)
        if witness is None:
            best=(cost,sorted(removed))
            if cost==baseline['cost']:return dict(feasible=True,edges=best[1],cost=cost,verified=True,optimal=True,complete=True,states=states,coverage='Exact minimum cost subject to preserving all required authority routes')
            continue
        choices=sorted({e for e in witness['edges'] if graph.edges[e]['revocable'] and e not in protected},key=lambda e:(graph.edges[e]['cost'],e),reverse=True)
        for e in choices:stack.append(removed|{e})
    return dict(feasible=best is not None,edges=best[1] if best else [],cost=best[0] if best else None,verified=best is not None,optimal=complete,complete=complete,states=states,reason=None if best else 'No preserving cut found'+(' within search bounds' if not complete else ''),coverage='Exact constrained optimum only when complete; bounded by states and wall time')
