"""Audited compare-and-swap snapshot names and explicit reviewed promotions."""
from . import model
from .common import Error,parse_json,sha
from .workflow_support import check,commit


def inventory(app):
    with app.store.lock:
        app.store.verify()
        ids=[r['id'] for r in app.store.db.execute("SELECT id FROM records WHERE kind='snapshot_reference' ORDER BY rowid")]
        expected={parse_json(row['body'])['data']['id'] for row in app.store.db.execute('SELECT body FROM audit') if parse_json(row['body']).get('event')=='record_created' and parse_json(row['body'])['data'].get('kind')=='snapshot_reference'}
        if expected!=set(ids):raise Error('REFERENCE_CORRUPT','Named-reference inventory differs from its creation witnesses')
        if len(ids)>2048:raise Error('REFERENCE_LIMIT','At most 2,048 named-reference revisions in this state')
        heads={};histories={}
        for identifier in ids:
            record=app.store.get(identifier,'snapshot_reference');p=record['payload'];model.ident(p['name']);previous=heads.get(p['name'])
            if p['revision']!=(previous['payload']['revision']+1 if previous else 1) or p['previous']!=(previous['id'] if previous else None) or p['previous_sha256']!=(previous['sha256'] if previous else None):raise Error('REFERENCE_CORRUPT','Named-reference revision chain differs')
            if p['state'] not in {'ACTIVE','RETIRED'} or p['state']=='RETIRED' and (not previous or previous['payload']['state']!='ACTIVE' or p['snapshot']!=previous['payload']['snapshot']):raise Error('REFERENCE_CORRUPT','Invalid named-reference transition')
            if app.snapshot(p['snapshot'])['sha256']!=p['snapshot_sha256']:raise Error('REFERENCE_CORRUPT','Named snapshot binding differs')
            if previous and record['receipt']['seq']<=previous['receipt']['seq']:raise Error('REFERENCE_CORRUPT','Reference creation order differs')
            heads[p['name']]=record;histories.setdefault(p['name'],[]).append(record)
        return heads,histories


def current(app,name,active=True):
    model.ident(name);heads,_=inventory(app);record=heads.get(name)
    if record is None:raise Error('REFERENCE_NOT_FOUND','No actual named reference exists; create one with expected revision 0')
    if active and record['payload']['state']!='ACTIVE':raise Error('REFERENCE_RETIRED','This name is retired; explicitly set it using its current revision to reactivate')
    return record


def change(app,name,snapshot,expected_revision,state='ACTIVE',reason=None,cancel_event=None,promotion_plan=None):
    model.ident(name);model.integer(expected_revision,0,2048,'Expected reference revision');heads,histories=inventory(app);old=heads.get(name)
    if expected_revision!=(old['payload']['revision'] if old else 0):raise Error('STALE_REFERENCE','Reference moved; inspect its current revision before retrying')
    if len(heads)>=100 and name not in heads or sum(len(h) for h in histories.values())>=2048:raise Error('REFERENCE_LIMIT','At most 100 names and 2,048 immutable reference revisions')
    if state=='RETIRED':
        if not old or old['payload']['state']!='ACTIVE':raise Error('REFERENCE_RETIRED','Only an active reference can be retired')
        model.clean_text(reason,'Retirement reason',1000);snapshot=old['payload']['snapshot']
    source=app.snapshot(snapshot)
    return commit(app,'snapshot_reference',dict(name=name,revision=expected_revision+1,state=state,snapshot=snapshot,snapshot_sha256=source['sha256'],
        previous=old['id'] if old else None,previous_sha256=old['sha256'] if old else None,reason=reason,promotion_plan=promotion_plan,
        coverage='Actual audited name assignment, not authorization or a security certification. Historical reports keep immutable snapshot IDs. Retirement does not delete topology or evidence.'),cancel_event)


def listing(app,include_retired=False,cancel_event=None):
    model.boolean(include_retired);check(cancel_event);heads,_=inventory(app)
    return dict(references=[heads[name] for name in sorted(heads) if include_retired or heads[name]['payload']['state']=='ACTIVE'],coverage='Actual current name heads; no topology is created or inferred.')


def history(app,name,cancel_event=None):
    model.ident(name);check(cancel_event);_,histories=inventory(app)
    if name not in histories:raise Error('REFERENCE_NOT_FOUND','No actual named reference exists')
    return dict(name=name,revisions=histories[name],coverage='Immutable actual name revisions, including retirement and explicit reactivation.')


def names(value):
    if not isinstance(value,list) or not 1<=len(value)<=8 or len(set(value))!=len(value):raise Error('REFERENCE_INPUT','Choose 1–8 distinct reference names')
    for name in value:model.ident(name)
    return value


def captured(app,selected):
    selected=names(selected);heads,_=inventory(app);rows=[]
    for name in selected:
        record=heads.get(name)
        if record is None or record['payload']['state']!='ACTIVE':raise Error('REFERENCE_NOT_ACTIVE','Every selected name must have an actual active head')
        rows.append(dict(name=name,reference=record['id'],reference_sha256=record['sha256'],revision=record['payload']['revision'],snapshot=record['payload']['snapshot'],snapshot_sha256=record['payload']['snapshot_sha256']))
    return rows


def compare(app,name,candidate,policy=None,review=False,cancel_event=None,**ev):
    from .runbooks import validate_engine
    model.boolean(review);validate_engine(app);head=current(app,name);source=app.snapshot(candidate);p=app.resolve_policy(policy)
    if review:p=dict(p,require_gpu=True)
    diff=app.diff(head['payload']['snapshot'],candidate,p,cancel_event=cancel_event,**ev);value=diff['payload']
    return commit(app,'reference_comparison',dict(snapshot=candidate,snapshot_sha256=source['sha256'],name=name,reference=head['id'],reference_sha256=head['sha256'],revision=head['payload']['revision'],
        baseline=head['payload']['snapshot'],candidate=candidate,source_report=diff['id'],source_report_sha256=diff['sha256'],policy=p,evaluation=value['evaluation'],
        operator_control_sha256=app.policy_control()['sha256'],engine_sha256=app.engine_sha256,review_requested=review,decision='PASS' if value['decision']=='PASS' and value['candidate_decision']=='PASS' else 'BLOCK',
        candidate_decision=value['candidate_decision'],coverage='Actual same-context regression and complete candidate gate against a captured named head. Explicit review is required, never replaced. PASS is not external action authorization.'),cancel_event)


def promotion_plan(app,name,candidate,expected_revision,policy=None,review=False,cancel_event=None,**ev):
    head=current(app,name)
    if type(expected_revision)is not int or expected_revision!=head['payload']['revision']:raise Error('STALE_REFERENCE','Use the exact current reference revision')
    compared=compare(app,name,candidate,policy,review,cancel_event,**ev);p=dict(compared['payload'],source_report=compared['id'],source_report_sha256=compared['sha256'],applicable=compared['payload']['decision']=='PASS')
    p['plan_sha256']=sha(p);return commit(app,'reference_promotion_plan',p,cancel_event)


def promotion_apply(app,plan,expected_sha256,cancel_event=None):
    from .runbooks import validate_engine
    validate_engine(app);record=app.report(plan,'reference_promotion_plan');p=record['payload'];head=current(app,p['name'])
    if p['plan_sha256']!=expected_sha256 or sha({k:v for k,v in p.items() if k!='plan_sha256'})!=expected_sha256:raise Error('STALE_PLAN','Exact promotion plan digest required')
    if not p['applicable']:raise Error('PROMOTION_BLOCKED','The actual candidate or regression gate did not pass')
    if head['id']!=p['reference'] or head['sha256']!=p['reference_sha256'] or app.policy_control()['sha256']!=p['operator_control_sha256'] or app.engine_sha256!=p['engine_sha256']:raise Error('STALE_PROMOTION','Reference, operator policy or engine changed; prepare a new plan')
    if app.snapshot(p['candidate'])['sha256']!=p['snapshot_sha256'] or app.report(p['source_report'])['sha256']!=p['source_report_sha256']:raise Error('STALE_PROMOTION','Promotion source evidence changed')
    return change(app,p['name'],p['candidate'],p['revision'],reason='Explicit reviewed promotion '+plan,cancel_event=cancel_event,promotion_plan=plan)


def assess(app,selected,policy=None,review=False,cancel_event=None,**ev):
    from .app import evaluation
    model.boolean(review);rows=captured(app,selected);p=app.resolve_policy(policy);context=evaluation(**ev)
    if review:p=dict(p,require_gpu=True)
    results=[]
    for row in rows:
        check(cancel_event);analysis=app.analysis(row['snapshot'],p,review=review,cancel_event=cancel_event,**context)
        results.append(dict(row,analysis=analysis['id'],analysis_sha256=analysis['sha256'],decision=analysis['payload']['gate_decision']))
    return commit(app,'reference_assessment',dict(heads=results,reports=[r['analysis'] for r in results]+[r['reference'] for r in rows],policy=p,evaluation=context,operator_control_sha256=app.policy_control()['sha256'],
        decision='PASS' if all(r['decision']=='PASS' for r in results) else 'BLOCK',coverage='Actual analyses of captured named snapshots at one evaluation context. Names may later move; historical results retain these exact IDs.'),cancel_event)


def capture(app,selected,cancel_event=None):
    rows=captured(app,selected)
    return commit(app,'reference_manifest',dict(heads=rows,reports=[r['reference'] for r in rows],operator_control_sha256=app.policy_control()['sha256'],engine_sha256=app.engine_sha256,
        coverage='Immutable inventory of selected actual names and snapshot bindings, not a release approval or publisher signature.'),cancel_event)


def drift(app,manifest,cancel_event=None):
    record=app.report(manifest,'reference_manifest');p=record['payload'];heads,_=inventory(app);rows=[]
    for row in p['heads']:
        check(cancel_event);head=heads.get(row['name']);state='MISSING' if head is None else 'RETIRED' if head['payload']['state']=='RETIRED' else 'UNCHANGED' if head['id']==row['reference'] and head['sha256']==row['reference_sha256'] else 'MOVED'
        rows.append(dict(name=row['name'],captured=row,current=head,state=state))
    control_changed=app.policy_control()['sha256']!=p['operator_control_sha256'];engine_changed=app.engine_sha256!=p['engine_sha256']
    return commit(app,'reference_drift',dict(source_report=manifest,source_report_sha256=record['sha256'],heads=rows,reports=[r['current']['id'] for r in rows if r['current']],operator_policy_changed=control_changed,engine_changed=engine_changed,
        decision='PASS' if not control_changed and not engine_changed and all(r['state']=='UNCHANGED' for r in rows) else 'BLOCK',coverage='Exact drift of the selected captured names and baseline/loaded-engine fingerprints. Unselected names are outside this manifest; no action is authorized.'),cancel_event)
