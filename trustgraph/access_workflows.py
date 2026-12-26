"""Actual batched access checks and evidence-derived least-privilege inventories."""
from . import model
from .common import Error,sha,timestamp
from .workflow_support import binding,bound,check,commit

def batch(app,snapshot,requests,policy=None,review=False,cancel_event=None,**ev):
    bound(requests);model.boolean(review)
    if not isinstance(requests,list) or not 1<=len(requests)<=64:raise Error('ACCESS_BATCH','Use 1–64 explicit access requests')
    stored,g,p,base=binding(app,snapshot,policy,**ev);seen=set();normalized=[]
    for row in requests:
        model.fields(row,{'id','source','target','scope'});model.ident(row['id'])
        if row['id'] in seen:raise Error('ACCESS_BATCH','Duplicate request ID')
        seen.add(row['id'])
        for key in ['source','target']:
            if model.ident(row[key]) not in g.nodes:raise Error('NODE','Unknown batch access endpoint')
        model.clean_text(row['scope'],'Requested scope',96)
        if row['scope']=='*':raise Error('SCOPE','Use concrete requested scopes')
        normalized.append(dict(row))
    analysis=app.analysis(snapshot,p,review=review,cancel_event=cancel_event,**base['evaluation']);graph_gate=analysis['payload']['gate_decision'];rows=[]
    for row in normalized:
        check(cancel_event);scope=row['scope'];source=row['source'];target=row['target'];reasons=[]
        if g.nodes[source]['kind'] not in model.ACTORS:reasons.append('SOURCE_KIND')
        if scope not in g.nodes[source]['scopes'] and '*' not in g.nodes[source]['scopes']:reasons.append('SOURCE_SCOPE')
        if scope not in g.nodes[target]['scopes'] and '*' not in g.nodes[target]['scopes']:reasons.append('TARGET_SCOPE')
        if scope in p['denied_scopes']:reasons.append('POLICY_SCOPE')
        path=g.shortest(source,target,scope=scope)
        if not path or path['hops']==0:reasons.append('NO_SCOPED_ROUTE')
        if graph_gate=='BLOCK':reasons.append('GRAPH_GATE')
        rows.append(dict(row,decision='DENY' if reasons else 'ALLOW',reasons=reasons,witness=path))
    return commit(app,'access_batch',dict(base,requests=rows,analysis=analysis['id'],request_sha256=sha(normalized),metrics=dict(requests=len(rows),allowed=sum(r['decision']=='ALLOW' for r in rows),denied=sum(r['decision']=='DENY' for r in rows)),decision='BLOCK' if any(r['decision']=='DENY' for r in rows) else 'PASS',coverage='One actual full graph/model gate shared across concrete scope checks at one exact evaluation context. No actions are executed and no reusable grant is issued.'),cancel_event)

def usage(app,snapshot,reports,cancel_event=None):
    if not isinstance(reports,list) or not 1<=len(reports)<=16 or len(set(reports))!=len(reports):raise Error('USAGE','Select 1–16 distinct trace/causal reports')
    stored=app.snapshot(snapshot);topology=stored['payload']['topology'];edges={e['id']:e for e in topology['edges']};counts={eid:dict(edge=eid,events=0,allowed=0,denied=0,reported_outcomes=dict(attempted=0,allowed=0,denied=0),observed_scopes=set(),observed_allowed_scopes=set(),first=None,last=None) for eid in edges};events={};times=[];disagreements=[];unmodeled=[]
    for identifier in reports:
        check(cancel_event);record=app.report(identifier)
        if record['kind'] not in {'trace','causal_trace'} or record['payload']['snapshot']!=snapshot:raise Error('USAGE','Evidence must be a trace for this exact snapshot')
        for row in record['payload']['events']:
            # A repeated event across imported logs is one observation, not repeated telemetry.
            key=row['id'];signature=sha({k:row.get(k) for k in ['time','edge','source','target','scope','declared_outcome','evaluation','session','caused_by','decision','reasons']})
            if key in events and events[key]!=signature:raise Error('USAGE','Conflicting evidence for the same event ID')
            if key in events:continue
            events[key]=signature;times.append(row['time'])
            outcome=row['declared_outcome']
            if outcome in {'allowed','denied'} and {'allowed':'ALLOW','denied':'DENY'}[outcome]!=row['decision']:
                disagreements.append(dict(event=key,edge=row['edge'],scope=row['scope'],declared_outcome=outcome,computed_decision=row['decision'],reasons=row['reasons']))
            if row['edge'] not in counts:
                unmodeled.append(dict(event=key,edge=row['edge']));continue
            value=counts[row['edge']];value['events']+=1;value['allowed']+=row['decision']=='ALLOW';value['denied']+=row['decision']=='DENY';value['observed_scopes'].add(row['scope'])
            value['reported_outcomes'][outcome]+=1
            if row['decision']=='ALLOW':value['observed_allowed_scopes'].add(row['scope'])
            value['first']=min(value['first'] or row['time'],row['time'],key=timestamp);value['last']=max(value['last'] or row['time'],row['time'],key=timestamp)
    rows=[]
    for eid in sorted(counts):
        row=counts[eid];row['observed_scopes']=sorted(row['observed_scopes']);row['observed_allowed_scopes']=sorted(row['observed_allowed_scopes']);declared=edges[eid]['scopes'];row['declared_scopes']=declared;row['unobserved_declared_scopes']=sorted(set(declared)-set(row['observed_scopes'])) if '*' not in declared else None;rows.append(row)
    return commit(app,'usage_inventory',dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],reports=reports,edges=rows,unique_events=len(events),outcome_disagreements=sorted(disagreements,key=lambda r:r['event']),unmodeled_events=sorted(unmodeled,key=lambda r:r['event']),unobserved_edges=[r['edge'] for r in rows if not r['events']],coverage_start=min(times,key=timestamp) if times else None,coverage_end=max(times,key=timestamp) if times else None,coverage='Inventory of supplied evidence only. allowed/denied and observed_allowed_scopes describe computed local checks, distinct from reported_outcomes. Outcome disagreements do not authenticate log claims or prove runtime bypass. Absence of observations is not proof of unused authority or permission to revoke it; no scopes or edges are changed.'),cancel_event)
