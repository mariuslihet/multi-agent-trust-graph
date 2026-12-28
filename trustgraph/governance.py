"""Typed grant-control requirements and target-specific separation of duties."""
from datetime import timedelta
from . import model
from .common import Error,sha,timestamp
from .workflow_support import binding,bound,check,commit,summary

FAMILIES=['edge_requirements','capability_combinations']


def normalize(policy):
    result={}
    for family in FAMILIES:
        if family not in policy:continue
        values=policy[family]
        if not isinstance(values,list) or len(values)>32:raise Error('POLICY','At most 32 '+family+' rules')
        normalized=[];seen=set()
        for value in values:
            if family=='edge_requirements':
                model.fields(value,{'id','edge_kinds'},{'source_zones','target_zones','require_approval','require_expiry','max_lifetime_seconds','required_context','severity'})
                row=dict(value,edge_kinds=model.strings(value['edge_kinds'],len(model.EDGE_KINDS)),require_approval=model.boolean(value.get('require_approval',False)),require_expiry=model.boolean(value.get('require_expiry',False)),required_context=value.get('required_context',{}),severity=value.get('severity','HIGH'))
                if not row['edge_kinds'] or set(row['edge_kinds'])-model.EDGE_KINDS:raise Error('POLICY','Choose actual supported edge kinds')
                for key in ['source_zones','target_zones']:
                    if key in row:
                        row[key]=model.strings(row[key],32)
                        if not row[key]:raise Error('POLICY','Zone selectors must be nonempty when supplied')
                        for item in row[key]:model.ident(item)
                context=row['required_context']
                if not isinstance(context,dict) or len(context)>8:raise Error('POLICY','At most eight required context conditions')
                for key,item in context.items():model.ident(key);model.clean_text(item,'Required context value',96)
                if 'max_lifetime_seconds' in row:model.integer(row['max_lifetime_seconds'],1,31536000,'Maximum grant lifetime')
                if not (row['require_approval'] or row['require_expiry'] or context or 'max_lifetime_seconds' in row):raise Error('POLICY','Choose at least one actual edge-control requirement')
            else:
                model.fields(value,{'id','requires'},{'actors','severity'});row=dict(value,severity=value.get('severity','HIGH'))
                if not isinstance(row['requires'],list) or not 2<=len(row['requires'])<=8:raise Error('POLICY','Choose 2–8 actual target/scope requirements')
                pairs=[]
                for item in row['requires']:
                    model.fields(item,{'target','scope'});model.ident(item['target']);model.clean_text(item['scope'],'Concrete capability',96)
                    if item['scope']=='*':raise Error('POLICY','Use concrete capability scopes')
                    pairs.append((item['target'],item['scope']))
                if len(set(pairs))!=len(pairs):raise Error('POLICY','Duplicate target/scope requirement')
                row['requires']=[dict(target=a,scope=b) for a,b in sorted(pairs)]
                if 'actors' in row:
                    row['actors']=model.strings(row['actors'],32)
                    if not row['actors']:raise Error('POLICY','Actor selector must be nonempty')
                    for actor in row['actors']:model.ident(actor)
            model.ident(row['id'])
            if row['id'] in seen or row['severity'] not in {'LOW','MEDIUM','HIGH','CRITICAL'}:raise Error('POLICY','Duplicate rule ID or unsupported severity')
            seen.add(row['id']);normalized.append(row)
        result[family]=sorted(normalized,key=lambda row:row['id'])
    return result


def matches(graph,rule,edge):
    return edge['kind'] in rule['edge_kinds'] and (not rule.get('source_zones') or graph.nodes[edge['source']]['zone'] in rule['source_zones']) and (not rule.get('target_zones') or graph.nodes[edge['target']]['zone'] in rule['target_zones'])


def findings(graph,policy):
    from .graph import finding
    count=0
    for rule in policy.get('edge_requirements',[]):
        if any(zone not in graph.zones for key in ['source_zones','target_zones'] for zone in rule.get(key,[])):raise Error('POLICY','Edge requirement names an unknown zone')
        for edge in graph.topology['edges']:
            if not matches(graph,rule,edge):continue
            missing=[]
            if rule['require_approval'] and edge['approval'] is None:missing.append('MISSING_APPROVAL')
            if rule['require_expiry'] and edge['expires_at'] is None:missing.append('MISSING_EXPIRY')
            if any(edge['context'].get(key)!=value for key,value in rule['required_context'].items()):missing.append('REQUIRED_CONTEXT')
            if 'max_lifetime_seconds' in rule:
                if edge['not_before'] is None or edge['expires_at'] is None:missing.append('UNBOUNDED_LIFETIME')
                elif timestamp(edge['expires_at'])-timestamp(edge['not_before'])>timedelta(seconds=rule['max_lifetime_seconds']):missing.append('LIFETIME_TOO_LONG')
            if missing:
                count+=1
                if count>4096:raise Error('GOVERNANCE_LIMIT','More than 4,096 grant-control violations; narrow the selected rules')
                row=finding('EDGE_REQUIREMENT_MISSING',rule['severity'],'A declared relationship lacks required grant controls',subject=dict(rule=rule['id'],edge=edge['id'],requirements=missing))
                yield row
    for rule in policy.get('capability_combinations',[]):
        for item in rule['requires']:
            if item['target'] not in graph.nodes or graph.nodes[item['target']]['kind'] not in {'tool','resource','sink'}:raise Error('POLICY','Capability combination names an unknown or non-terminal target')
        actors=rule.get('actors',sorted(n for n,v in graph.nodes.items() if v['kind'] in model.ACTORS))
        if any(a not in graph.nodes or graph.nodes[a]['kind'] not in model.ACTORS for a in actors):raise Error('POLICY','Capability combination names an unknown or non-actor node')
        for actor in actors:
            witnesses=[]
            for item in rule['requires']:
                node=graph.nodes[item['target']]
                if item['scope'] not in node['scopes'] and '*' not in node['scopes']:break
                path=graph.shortest(actor,item['target'],scope=item['scope'])
                if path is None:break
                witnesses.append(dict(item,witness=path))
            if len(witnesses)==len(rule['requires']):
                count+=1
                if count>4096:raise Error('GOVERNANCE_LIMIT','More than 4,096 governance violations')
                row=finding('PROHIBITED_CAPABILITY_SET',rule['severity'],'An actor reaches every actual target/scope capability in a prohibited combination',witnesses[0]['witness'],dict(rule=rule['id'],actor=actor));row['capability_witnesses']=witnesses;yield row


def audit(app,snapshot,rules,family,policy=None,cancel_event=None,**ev):
    from .graph import analyze
    bound(rules)
    if not isinstance(rules,list) or not rules:raise Error('GOVERNANCE','Supply explicit rules')
    source,graph,effective,base=binding(app,snapshot,policy,**ev);requested=model.policy(dict(version=1,**{family:rules}))[family]
    merged={row['id']:row for row in effective.get(family,[])}
    for row in requested:
        if row['id'] in merged and merged[row['id']]!=row:raise Error('POLICY_CONFLICT','An audit cannot alter an existing effective rule ID')
        merged[row['id']]=row
    combined=model.policy(dict(effective,**{family:[merged[key] for key in sorted(merged)]}));result=analyze(graph,combined)
    selected=[row for row in result['findings'] if row['kind']==('EDGE_REQUIREMENT_MISSING' if family=='edge_requirements' else 'PROHIBITED_CAPABILITY_SET')]
    assessment=summary(result,combined)
    if selected:assessment['decision']='BLOCK'
    base.update(policy=combined,policy_sha256=sha(combined))
    return commit(app,'governance_audit',dict(base,family=family,findings=selected,passed=not selected,**assessment,
        coverage='Actual configured grant controls or target-specific potential capability combinations. Explicit audit assertions fail on any matching violation. No rule is activated, no execution is authenticated and no AI review is fabricated.'),cancel_event)


def lint(graph,policy):
    rows=[]
    for rule in policy.get('edge_requirements',[]):
        missing=[zone for key in ['source_zones','target_zones'] for zone in rule.get(key,[]) if zone not in graph.zones]
        if missing:rows.append(dict(code='UNKNOWN_ZONE',collection='edge_requirements',rule=rule['id'],zones=missing))
        elif not any(matches(graph,rule,edge) for edge in graph.topology['edges']):rows.append(dict(code='NO_DECLARED_MATCH',collection='edge_requirements',rule=rule['id']))
    for rule in policy.get('capability_combinations',[]):
        invalid=[a for a in rule.get('actors',[]) if a not in graph.nodes or graph.nodes[a]['kind'] not in model.ACTORS]
        if invalid:rows.append(dict(code='UNKNOWN_OR_NON_ACTOR',collection='capability_combinations',rule=rule['id'],nodes=invalid))
        for item in rule['requires']:
            node=graph.nodes.get(item['target'])
            if node is None or node['kind'] not in {'tool','resource','sink'}:rows.append(dict(code='UNKNOWN_OR_NON_TERMINAL',collection='capability_combinations',rule=rule['id'],nodes=[item['target']]))
            elif item['scope'] not in node['scopes'] and '*' not in node['scopes']:rows.append(dict(code='NO_DECLARED_CAPABILITY_TARGET',collection='capability_combinations',rule=rule['id'],scope=item['scope'],target=item['target']))
    return rows
