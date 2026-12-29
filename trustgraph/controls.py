"""Operator policy baseline; per-request policies may only tighten its constraints."""
from . import model
from .common import Error,parse_json,sha,canonical
from .graph import SEVERITY

def get(app):
    with app.store.lock:
        app.store.verify();revision=0;active=None
        for row in app.store.db.execute('SELECT body FROM audit ORDER BY seq'):
            event=parse_json(row['body'])
            if event['event']=='policy_activated':
                data=event['data']
                if data['revision']!=revision+1:raise Error('POLICY_CORRUPT','Operator policy revision sequence differs')
                record=app.store.get(data['record'],'policy_control')
                if sha(record['payload']['policy'])!=data['policy_sha256']:raise Error('POLICY_CORRUPT','Operator policy does not match its activation witness')
                active=record;revision=data['revision']
        policy=active['payload']['policy'] if active else model.policy()
        body=dict(revision=revision,policy=policy,record=active['id'] if active else None)
        return dict(body,sha256=sha(body))

def set_policy(app,policy,expected_revision):
    with app.lock:
        if type(expected_revision)is not int or expected_revision<0:raise Error('POLICY_REVISION','Use the exact current nonnegative operator policy revision')
        current=get(app)
        if current['revision']!=expected_revision:raise Error('STALE_POLICY','Operator policy changed; read it again')
        p=model.policy(policy);record=app.store.put('policy_control',dict(policy=p,previous_control_sha256=current['sha256']))
        app.store.append('policy_activated',dict(revision=expected_revision+1,record=record['id'],policy_sha256=sha(p)))
        return get(app)

def resolve(app,supplied=None):
    baseline=get(app)['policy']
    if supplied is None:return baseline
    requested=model.policy(supplied);result=dict(baseline)
    for key in ['max_delegation_hops','sensitive_threshold']:result[key]=min(baseline[key],requested[key])
    result['min_entry_tier']=max(baseline['min_entry_tier'],requested['min_entry_tier'])
    for key in ['forbidden_crossings','required_paths']:result[key]=[list(p) for p in sorted({tuple(p) for p in baseline[key]}|{tuple(p) for p in requested[key]})]
    result['denied_scopes']=sorted(set(baseline['denied_scopes'])|set(requested['denied_scopes']))
    result['block_severity']=min([baseline['block_severity'],requested['block_severity']],key=lambda s:SEVERITY[s]);result['require_gpu']=baseline['require_gpu'] or requested['require_gpu']
    for collection in ['route_rules','scope_combinations','capability_boundaries','edge_requirements','capability_combinations','trust_budgets']:
        if collection not in baseline and collection not in requested:continue
        combined={r['id']:r for r in baseline.get(collection,[])}
        for row in requested.get(collection,[]):
            if row['id'] in combined and canonical(combined[row['id']])!=canonical(row):raise Error('POLICY_CONFLICT','Per-request rules cannot alter an enforced operator rule ID')
            combined[row['id']]=row
        result[collection]=[combined[k] for k in sorted(combined)]
    return model.policy(result)
