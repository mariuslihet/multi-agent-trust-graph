"""Session-aware handoff evidence with explicit causal and attenuation checks."""
from . import model
from .common import Error,parse_json,source_digests,timestamp
from .graph import Graph
from .workflow_support import binding,check,commit

def inspect(app,snapshot,raw,filename,policy=None,cancel_event=None):
    if not isinstance(raw,bytes) or len(raw)>1048576:raise Error('TRACE','Causal trace limit is 1 MiB')
    model.clean_text(filename,'Filename',160);stored,g,p,base=binding(app,snapshot,policy);lines=raw.decode('utf-8-sig').splitlines()
    if not 1<=len(lines)<=1000:raise Error('TRACE','Use 1–1000 JSONL lines')
    rows=[];by_id={};declared={e['id']:e for e in g.topology['edges']}
    from .app import evaluation
    for number,line in enumerate(lines,1):
        check(cancel_event)
        if not line.strip():continue
        row=parse_json(line);model.fields(row,{'id','session','time','edge','source','target','scope'},{'caused_by','outcome','approvals','context'})
        for key in ['id','session','edge','source','target']:model.ident(row[key])
        if row['id'] in by_id:raise Error('TRACE','Duplicate event ID')
        parent=row.get('caused_by')
        if parent is not None:model.ident(parent)
        model.clean_text(row['scope'],'Scope',96)
        if row.get('outcome','attempted') not in {'attempted','allowed','denied'}:raise Error('TRACE','Unknown declared event outcome')
        ev=evaluation(row['time'],row.get('approvals'),row.get('context'));active=Graph(g.topology,**ev);edge=declared.get(row['edge']);reasons=[]
        if edge is None:reasons.append('UNDECLARED_EDGE')
        elif edge['source']!=row['source'] or edge['target']!=row['target']:reasons.append('ENDPOINT_MISMATCH')
        else:
            if edge['id'] not in active.edges:reasons.append('INACTIVE_EDGE')
            if row['scope']=='*' or '*' not in edge['scopes'] and row['scope'] not in edge['scopes']:reasons.append('EDGE_SCOPE')
            for key,code in [('source','SOURCE_SCOPE'),('target','TARGET_SCOPE')]:
                scopes=active.nodes[row[key]]['scopes']
                if '*' not in scopes and row['scope'] not in scopes:reasons.append(code)
            if row['scope'] in p['denied_scopes']:reasons.append('POLICY_SCOPE')
            if [active.nodes[row['source']]['zone'],active.nodes[row['target']]['zone']] in p['forbidden_crossings']:reasons.append('POLICY_ZONE')
        result=dict(id=row['id'],session=row['session'],time=ev['at'],evaluation=ev,line=number,edge=row['edge'],source=row['source'],target=row['target'],scope=row['scope'],caused_by=parent,declared_outcome=row.get('outcome','attempted'),reasons=reasons,depth=None)
        rows.append(result);by_id[result['id']]=result
    if not rows:raise Error('TRACE','No causal events provided')
    visiting=set();done=set()
    def visit(identifier):
        row=by_id[identifier]
        if identifier in done:return
        if identifier in visiting:
            row['reasons'].append('CAUSAL_CYCLE');return
        visiting.add(identifier);parent=by_id.get(row['caused_by'])
        if row['caused_by'] is None:row['depth']=0
        elif parent is None:row['reasons'].append('MISSING_PARENT')
        else:
            visit(parent['id'])
            if parent['session']!=row['session']:row['reasons'].append('CROSS_SESSION_PARENT')
            if parent['target']!=row['source']:row['reasons'].append('CAUSAL_DISCONTINUITY')
            if timestamp(parent['time'])>timestamp(row['time']):row['reasons'].append('CAUSAL_TIME_REVERSED')
            if parent['scope']!=row['scope']:row['reasons'].append('HANDOFF_SCOPE_ESCALATION')
            if parent['reasons'] or parent['declared_outcome']=='denied':row['reasons'].append('PARENT_DENIED')
            if parent['depth'] is not None:row['depth']=parent['depth']+1
            if row['depth'] is not None and row['depth']+1>p['max_delegation_hops']:row['reasons'].append('HANDOFF_DEPTH')
        visiting.discard(identifier);done.add(identifier)
    if len(rows)>500:raise Error('TRACE_LIMIT','Causal analysis supports at most 500 events per report')
    for row in rows:check(cancel_event);visit(row['id'])
    for row in rows:
        row['handoff_hops']=row['depth']+1 if row['depth'] is not None else None;row['reasons']=sorted(set(row['reasons']));row['decision']='DENY' if row['reasons'] else 'ALLOW'
    sessions=[]
    for session in sorted({r['session'] for r in rows}):
        selected=[r for r in rows if r['session']==session];sessions.append(dict(session=session,events=len(selected),denied=sum(r['decision']=='DENY' for r in selected),max_depth=max((r['depth'] for r in selected if r['depth'] is not None),default=None),max_handoff_hops=max((r['handoff_hops'] for r in selected if r['handoff_hops'] is not None),default=None)))
    return commit(app,'causal_trace',dict(base,filename=filename,source_sha256=source_digests(raw)['sha256'],source_blake3=source_digests(raw)['blake3'],events=rows,sessions=sessions,decision='BLOCK' if any(r['decision']=='DENY' for r in rows) else 'PASS',coverage='Audits actual supplied causal claims, local edge controls, scope continuity, chronology and parent denial. No live execution, authenticity of logs or semantic justification for scope changes is inferred.'),cancel_event)
