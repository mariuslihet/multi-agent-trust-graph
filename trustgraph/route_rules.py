"""Exact deny/mandatory-mediation and toxic-scope policy checks."""
from .common import Error
from .model import ACTORS

def evaluate(graph,policy):
    from .graph import finding
    result=[]
    for rule in policy.get('route_rules',[]):
        if any(n not in graph.nodes for n in [rule['source'],rule['target'],*rule.get('via',[])]):raise Error('POLICY','Route rule names an unknown node')
        path=graph.shortest(rule['source'],rule['target'],rule['mode'],rule.get('scope'))
        if path is None:continue
        if rule['effect']=='deny':result.append(finding('PROHIBITED_ROUTE',rule['severity'],'An explicitly prohibited active route exists',path,rule['id']))
        else:
            for via in rule['via']:
                bypass=graph.shortest(rule['source'],rule['target'],rule['mode'],rule.get('scope'),exclude_node=via)
                if bypass:result.append(finding('MEDIATION_BYPASS',rule['severity'],'An active route bypasses a policy-required interior node',bypass,dict(rule=rule['id'],via=via)))
    for rule in policy.get('scope_combinations',[]):
        if any(a not in graph.nodes or graph.nodes[a]['kind'] not in ACTORS for a in rule.get('actors',[])):raise Error('POLICY','Scope combination names an unknown or non-actor node')
        for actor in sorted(rule.get('actors',graph.nodes)):
            if graph.nodes[actor]['kind'] not in ACTORS:continue
            witnesses=[]
            for scope in rule['scopes']:
                options=[]
                for target in sorted(graph.nodes):
                    node=graph.nodes[target]
                    if node['kind'] not in {'tool','resource','sink'} or scope not in node['scopes'] and '*' not in node['scopes']:continue
                    path=graph.shortest(actor,target,scope=scope)
                    if path is not None:options.append(path)
                if not options:break
                witness=min(options,key=lambda w:(w['hops'],w['nodes'],w['edges']));witnesses.append(dict(scope=scope,witness=witness))
            if len(witnesses)==len(rule['scopes']):
                row=finding('PROHIBITED_SCOPE_COMBINATION',rule['severity'],'An actor can reach every capability in a prohibited scope combination',witnesses[0]['witness'],dict(rule=rule['id'],actor=actor));row['capability_witnesses']=witnesses;result.append(row)
    return result
