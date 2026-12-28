"""One-use, deadline-bound local authorization receipts for a trusted broker."""
from datetime import timedelta
from . import model
from .common import Error, now, sha, timestamp
from .workflow_support import check, commit
from .advanced_support import distinct_ids


def request(value):
    model.fields(value, {'id','source','target','scope'})
    for key in ['id','source','target']:model.ident(value[key])
    model.clean_text(value['scope'],'Requested concrete scope',96)
    if value['scope']=='*':raise Error('SCOPE','Use a concrete requested scope')
    return dict(value)


def fresh_authorization(app,snapshot,value,policy,review,approvals,context,cancel_event):
    from .app import evaluation
    at=now();ev=evaluation(at,approvals,context);source,graph,_=app.graph(snapshot,**ev)
    record=app.authorize(snapshot,value['source'],value['target'],value['scope'],policy,review=review,cancel_event=cancel_event,**ev)
    checked=now();current=evaluation(checked,approvals,context);_,latest,_=app.graph(snapshot,**current)
    unchanged=set(graph.edges)==set(latest.edges)
    boundaries=[timestamp(edge[key]) for edge in graph.topology['edges'] for key in ['not_before','expires_at'] if edge[key] is not None and timestamp(edge[key])>timestamp(checked)]
    return source,record,current,unchanged,min(boundaries).isoformat().replace('+00:00','Z') if boundaries else None


def reviewed(app,authorization,requested):
    return not requested or app.report(authorization['payload']['analysis'],'analysis')['payload']['review']['status']=='AVAILABLE'


def issue(app,snapshot,value,ttl_seconds=60,policy=None,review=False,approvals=None,context=None,cancel_event=None):
    model.boolean(review);model.integer(ttl_seconds,1,3600,'Permit lifetime');value=request(value)
    effective=app.resolve_policy(policy);control=app.policy_control()
    source,authorization,ev,unchanged,next_boundary=fresh_authorization(app,snapshot,value,effective,review,approvals,context,cancel_event)
    base=dict(snapshot=snapshot,snapshot_sha256=source['sha256'],request=value,authorization=authorization['id'],policy=effective,policy_sha256=sha(effective),operator_control_sha256=control['sha256'],evaluation=ev,review_requested=review)
    if authorization['payload']['decision']!='ALLOW' or not unchanged or not reviewed(app,authorization,review):
        return commit(app,'permit_denial',dict(base,stage='ISSUE',decision='DENY',reason='AUTHORIZATION_OR_REVIEW_DENIED' if unchanged else 'STATE_CHANGED_DURING_REVIEW'),cancel_event)
    issued=ev['at'];expires=(timestamp(issued)+timedelta(seconds=ttl_seconds)).isoformat().replace('+00:00','Z')
    return commit(app,'authorization_permit',dict(base,issued_at=issued,expires_at=expires,ttl_seconds=ttl_seconds,decision='ALLOW',
        coverage='Sealed one-use request for explicit fresh consumption, NOT an action grant or bearer token. Current approval/context assertions, graph/model gate, control revision and deadlines must be rechecked at consumption. No external action is executed.'),cancel_event)


def status(app,permit,cancel_event=None):
    check(cancel_event);record=app.report(permit,'authorization_permit');p=record['payload'];terminal=app.store.permit_terminal(permit);at=now()
    state=terminal['state'] if terminal else 'EXPIRED' if timestamp(at)>=timestamp(p['expires_at']) else 'STALE_POLICY' if app.policy_control()['sha256']!=p['operator_control_sha256'] else 'PENDING'
    return dict(permit=permit,permit_sha256=record['sha256'],state=state,checked_at=at,issued_at=p['issued_at'],expires_at=p['expires_at'],request=p['request'],terminal_record=terminal['record'] if terminal else None,eligible_for_recheck=state=='PENDING',coverage='Actual local receipt/ledger state; PENDING is not authorization to execute.')


def consume(app,permit,expected_sha256,value,review=False,approvals=None,context=None,cancel_event=None):
    from .app import evaluation
    model.boolean(review);value=request(value);record=app.report(permit,'authorization_permit');p=record['payload']
    if record['sha256']!=expected_sha256 or value!=p['request']:raise Error('PERMIT_BINDING','Exact permit digest and original request are required')
    current=status(app,permit,cancel_event)
    if current['state']!='PENDING':raise Error('PERMIT_CLOSED','Permit is '+current['state']+'; inspect its actual receipt instead of reusing it')
    ev=evaluation(now(),approvals,context)
    if any(ev[key]!=p['evaluation'][key] for key in ['approvals','context']):raise Error('PERMIT_CONTEXT','Supply the same trusted assertions; changed context requires a new permit')
    if timestamp(ev['at'])<timestamp(p['issued_at']):raise Error('CLOCK','Current clock precedes permit issuance')
    review=review or p.get('review_requested',False)
    source,authorization,checked,unchanged,boundary=fresh_authorization(app,p['snapshot'],value,p['policy'],review,approvals,context,cancel_event)
    base=dict(snapshot=p['snapshot'],snapshot_sha256=source['sha256'],permit=permit,permit_sha256=record['sha256'],request=value,authorization=authorization['id'],checked_at=checked['at'],evaluation=checked,operator_control_sha256=p['operator_control_sha256'])
    deadline=min([p['expires_at']]+([boundary] if boundary else []),key=timestamp)
    if not unchanged or authorization['payload']['decision']!='ALLOW' or not reviewed(app,authorization,review) or timestamp(now())>=timestamp(deadline):
        return commit(app,'permit_denial',dict(base,stage='CONSUME',decision='DENY',reason='AUTHORIZATION_OR_DEADLINE_CHECK_FAILED'),cancel_event)
    check(cancel_event)
    return app.store.settle_permit(permit,'permit_consumption',dict(base,valid_until=deadline,decision='ALLOW',coverage='Atomically consumes this local request exactly once. A trusted integrating broker must deduplicate by this receipt ID and check valid_until immediately before its actual action. This app executes no action and does not guarantee exactly-once external execution.'))


def revoke(app,permit,expected_sha256,reason,cancel_event=None):
    record=app.report(permit,'authorization_permit');model.clean_text(reason,'Revocation reason',1000)
    if record['sha256']!=expected_sha256:raise Error('PERMIT_BINDING','Exact permit digest required')
    check(cancel_event)
    return app.store.settle_permit(permit,'permit_revocation',dict(snapshot=record['payload']['snapshot'],permit=permit,permit_sha256=record['sha256'],reason=reason,decision='REVOKED',coverage='Revokes an unconsumed local permit; it cannot undo an already executed external action.'))


def audit(app,permits,cancel_event=None):
    distinct_ids(permits,maximum=32);integrity=app.store.integrity();rows=[status(app,identifier,cancel_event) for identifier in permits]
    return commit(app,'permit_audit',dict(permits=permits,reports=[row['terminal_record'] for row in rows if row['terminal_record']],states=rows,valid=True,store_audit_head=integrity['head'],coverage='Actual selected permit/terminal inventory and time/binding integrity. This is not a new authorization or proof that an external action occurred.'),cancel_event)
