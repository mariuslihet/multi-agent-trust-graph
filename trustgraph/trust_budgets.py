"""Enforced bounds on actual scoped terminal-target reachability."""
from . import model
from .common import Error,sha
from .workflow_support import binding,bound,commit,summary


def normalize(values):
    if not isinstance(values,list) or len(values)>32:raise Error('POLICY','At most 32 trust-budget rules')
    result=[];seen=set()
    for raw in values:
        model.fields(raw,{'id','actors','scopes','maximum_targets'},{'target_kinds','severity'});row=dict(raw)
        model.ident(row['id']);row['actors']=model.strings(row['actors'],32);row['scopes']=model.strings(row['scopes'],8);model.integer(row['maximum_targets'],0,128,'Maximum reachable targets')
        if not row['actors'] or not row['scopes'] or '*' in row['scopes']:raise Error('POLICY','Select actual actors and concrete budget scopes')
        for actor in row['actors']:model.ident(actor)
        row['target_kinds']=model.strings(row.get('target_kinds',['tool','resource','sink']),3);row['severity']=row.get('severity','HIGH')
        if not row['target_kinds'] or set(row['target_kinds'])-{'tool','resource','sink'} or row['severity'] not in {'LOW','MEDIUM','HIGH','CRITICAL'} or row['id'] in seen:raise Error('POLICY','Invalid or duplicate trust-budget rule')
        seen.add(row['id']);result.append(row)
    return sorted(result,key=lambda r:r['id'])


def evaluate(graph,rules):
    rows=[]
    for rule in rules:
        if any(a not in graph.nodes or graph.nodes[a]['kind'] not in model.ACTORS for a in rule['actors']):raise Error('POLICY','Trust budget names an unknown or non-actor node')
        for actor in rule['actors']:
            for scope in rule['scopes']:
                reachable=graph.tree(actor,scope=scope)
                targets=sorted(n for n in reachable if graph.nodes[n]['kind'] in rule['target_kinds'] and (scope in graph.nodes[n]['scopes'] or '*' in graph.nodes[n]['scopes']))
                rows.append(dict(rule=rule['id'],actor=actor,scope=scope,targets=targets,count=len(targets),maximum=rule['maximum_targets'],passed=len(targets)<=rule['maximum_targets']))
    return rows


def findings(graph,policy):
    from .graph import finding
    indexed={r['id']:r for r in policy.get('trust_budgets',[])};count=0
    for row in evaluate(graph,list(indexed.values())):
        if row['passed']:continue
        count+=1
        if count>4096:raise Error('BUDGET_LIMIT','More than 4,096 trust-budget violations; narrow rules')
        result=finding('TRUST_BUDGET_EXCEEDED',indexed[row['rule']]['severity'],'An actor reaches more actual scoped terminal targets than its declared budget',subject={key:row[key] for key in ['rule','actor','scope']})
        result['budget']=row;yield result


def lint(graph,policy):
    rows=[]
    for rule in policy.get('trust_budgets',[]):
        invalid=[a for a in rule['actors'] if a not in graph.nodes or graph.nodes[a]['kind'] not in model.ACTORS]
        if invalid:rows.append(dict(code='UNKNOWN_OR_NON_ACTOR',collection='trust_budgets',rule=rule['id'],nodes=invalid))
        for scope in rule['scopes']:
            if not any(n['kind'] in rule['target_kinds'] and (scope in n['scopes'] or '*' in n['scopes']) for n in graph.nodes.values()):rows.append(dict(code='NO_DECLARED_CAPABILITY_TARGET',collection='trust_budgets',rule=rule['id'],scope=scope))
    return rows


def audit(app,snapshot,rules,policy=None,cancel_event=None,**ev):
    from .graph import analyze
    bound(rules)
    if not isinstance(rules,list) or not rules:raise Error('BUDGET','Supply explicit nonempty trust-budget rules')
    source,g,p,base=binding(app,snapshot,policy,**ev);merged={r['id']:r for r in p.get('trust_budgets',[])}
    for rule in normalize(rules):
        if rule['id'] in merged and merged[rule['id']]!=rule:raise Error('POLICY_CONFLICT','An audit cannot alter an enforced trust-budget ID')
        merged[rule['id']]=rule
    p=model.policy(dict(p,trust_budgets=list(merged.values())));actual=analyze(g,p);rows=evaluate(g,p['trust_budgets']);passed=all(r['passed'] for r in rows);result=summary(actual,p)
    if not passed:result['decision']='BLOCK'
    return commit(app,'trust_budget_audit',dict(base,policy=p,policy_sha256=sha(p),budgets=rows,passed=passed,**result,coverage='Exact distinct terminal-target counts per concrete scope and actor under actual active grants. This measures potential modeled authority, not runtime token ownership, execution frequency or probabilistic risk. No policy is activated.'),cancel_event)
