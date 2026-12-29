"""Explicit, resumable check sequences with actual immutable stage checkpoints."""
import copy,inspect,hashlib
from . import model
from .common import Error, engine_digest, redact, sha, uid
from .workflow_support import bound, check, commit

STAGES={'analyze':'analysis','contract-run':'contract_run','access-batch':'access_batch','access-diff':'access_diff',
    'trace-gate':'trace_gate','scope-diff':'scope_diff','resilience-audit':'resilience_audit','failure-sweep':'failure_sweep',
    'boundary-audit':'boundary_audit','policy-lint':'policy_lint','analysis-verify':'analysis_verify','lineage-audit':'lineage_audit',
    'plan-verify':'plan_verify','trust-budget-audit':'trust_budget_audit','event-contract-run':'event_contract_run'}
CAPTURED={'policy','review','at','approvals','context','cancel_event','removed'}


def source_refs(app,inputs):
    snapshots,others={},{}
    for key in ['snapshot','baseline','candidate']:
        if key in inputs:
            record=app.snapshot(inputs[key]);snapshots[record['id']]=record['sha256']
    for key,kind in [('contract','graph_contract'),('report',None),('analysis','analysis'),('plan',None),('event_contract','event_contract')]:
        if key in inputs:
            record=app.report(inputs[key],kind);others[record['id']]=record['sha256']
    for identifier in inputs.get('reports',[]):
        record=app.report(identifier);others[record['id']]=record['sha256']
    return snapshots,others


def create(app,spec,title,policy=None,cancel_event=None):
    model.clean_text(title,'Runbook title',120);bound(spec);model.fields(spec,{'version','stages'})
    if type(spec['version'])is not int or spec['version']!=1 or not isinstance(spec['stages'],list) or not 1<=len(spec['stages'])<=16:
        raise Error('RUNBOOK','Use version 1 and 1–16 explicit stages')
    seen=set();snapshots={};reports={}
    for stage in spec['stages']:
        check(cancel_event);model.fields(stage,{'id','operation','input'});model.ident(stage['id'])
        if stage['id'] in seen or stage['operation'] not in STAGES or not isinstance(stage['input'],dict):raise Error('RUNBOOK','Duplicate stage or unsupported explicit operation/input')
        seen.add(stage['id']);inputs=stage['input']
        if set(inputs)&CAPTURED:raise Error('RUNBOOK','Policy, review and evaluation assertions are captured once per run, not supplied by a stage')
        signature=inspect.signature(getattr(app,STAGES[stage['operation']]))
        allowed={p.name for p in signature.parameters.values() if p.kind not in {p.VAR_KEYWORD,p.VAR_POSITIONAL}}-CAPTURED
        if set(inputs)-allowed:raise Error('RUNBOOK','Unknown stage argument')
        try:signature.bind(**inputs)
        except TypeError as error:raise Error('RUNBOOK',str(error)) from error
        a,b=source_refs(app,inputs);snapshots.update(a);reports.update(b)
    requested=model.policy(policy) if policy is not None else None
    return commit(app,'runbook',dict(title=title,spec=copy.deepcopy(spec),spec_sha256=sha(spec),request_policy=requested,
        sources=[dict(id=k,sha256=v) for k,v in sorted(snapshots.items())],reports=sorted(reports),report_digests=reports,
        coverage='Explicit check sequence, not expected AI answers or an executable script. Stages cannot publish topology, activate policy, consume permits or run arbitrary tools.'),cancel_event)


def validate_engine(app):
    if engine_digest()!=app.engine_sha256:raise Error('STALE_ENGINE','Application code changed on disk; restart the owning service before running or resuming checks')


def manifest_digest(app):
    from .common import read_file
    return hashlib.sha256(read_file(app.manifest)).hexdigest() if app.manifest.is_file() else None


def accepted(app,record,review):
    p=record['payload'];gate=p.get('gate_decision',p.get('decision'))
    passed=gate in {'PASS','ALLOW'} if gate is not None else record['kind']=='lineage_audit'
    if p.get('passed') is False or p.get('structurally_valid') is False:passed=False
    if review:
        analyses=[]
        if record['kind']=='analysis':analyses=[record]
        for key in ['analysis','baseline_analysis','candidate_analysis']:
            if p.get(key):analyses.append(app.report(p[key],'analysis'))
        if record['kind']=='trace_authorization':analyses.extend(app.report(row['analysis'],'analysis') for row in p['contexts'])
        if any(row['payload'].get('review',{}).get('status')!='AVAILABLE' for row in analyses):passed=False
    return passed


def definition(app,book):
    record=app.report(book,'runbook');p=record['payload']
    if sha(p['spec'])!=p['spec_sha256']:raise Error('RUNBOOK_CORRUPT','Definition differs from its stored specification digest')
    for identifier,digest in p['report_digests'].items():
        if app.report(identifier)['sha256']!=digest:raise Error('RUNBOOK_CORRUPT','A definition source report changed')
    return record


def run(app,book,review=False,cancel_event=None,**ev):
    from .app import evaluation
    model.boolean(review);validate_engine(app);record=definition(app,book);p=record['payload']
    policy=app.resolve_policy(p['request_policy']);control=app.policy_control()
    base=dict(book=book,book_sha256=record['sha256'],title=p['title'],run_id=uid(),policy=policy,policy_sha256=sha(policy),
        evaluation=evaluation(**ev),review=review,operator_control_sha256=control['sha256'],engine_sha256=app.engine_sha256,
        model_manifest_sha256=manifest_digest(app) if review or policy['require_gpu'] else None,sources=p['sources'],completed=[],next_stage=0)
    checkpoint=commit(app,'runbook_checkpoint',dict(base,status='READY'),cancel_event)
    return execute(app,record,checkpoint,cancel_event)


def resume(app,checkpoint,expected_sha256,cancel_event=None):
    validate_engine(app);saved=app.report(checkpoint,'runbook_checkpoint');p=saved['payload'];record=definition(app,p['book'])
    if saved['sha256']!=expected_sha256:raise Error('STALE_CHECKPOINT','Exact checkpoint digest required')
    if p['status']=='COMPLETE':raise Error('RUNBOOK_COMPLETE','This checkpoint already completed all checks')
    if record['sha256']!=p['book_sha256'] or p['engine_sha256']!=app.engine_sha256 or p['operator_control_sha256']!=app.policy_control()['sha256']:
        raise Error('STALE_CHECKPOINT','Source definition, engine or operator policy changed; start a fresh run')
    if app.resolve_policy(record['payload']['request_policy'])!=p['policy']:raise Error('STALE_CHECKPOINT','Effective policy changed')
    current_manifest=manifest_digest(app) if p['review'] or p['policy']['require_gpu'] else None
    if p.get('model_manifest_sha256') is not None and current_manifest!=p['model_manifest_sha256']:raise Error('STALE_CHECKPOINT','Pinned model configuration changed; start a fresh run')
    for index,row in enumerate(p['completed']):
        actual=app.report(row['result'])
        if index>=len(record['payload']['spec']['stages']) or row['stage']!=record['payload']['spec']['stages'][index]['id'] or actual['sha256']!=row['sha256'] or not accepted(app,actual,p['review']):
            raise Error('CHECKPOINT_CORRUPT','Completed prefix differs from actual accepted stage receipts')
    if p['next_stage']!=len(p['completed']):raise Error('CHECKPOINT_CORRUPT','Stage frontier differs from its verified prefix')
    branch=copy.deepcopy(p);branch.update(run_id=uid(),resumed_from=saved['id'],previous_checkpoint=saved['id'],status='READY',model_manifest_sha256=current_manifest)
    continued=commit(app,'runbook_checkpoint',branch,cancel_event)
    return execute(app,record,continued,cancel_event)


def execute(app,book,checkpoint,cancel_event):
    base=copy.deepcopy(checkpoint['payload']);base.pop('last_attempt',None);base.pop('previous_checkpoint',None);base.pop('status',None)
    stages=book['payload']['spec']['stages'];latest=checkpoint
    for index in range(base['next_stage'],len(stages)):
        check(cancel_event);stage=stages[index];method=getattr(app,STAGES[stage['operation']]);signature=inspect.signature(method)
        inputs=copy.deepcopy(stage['input'])
        if 'policy' in signature.parameters:inputs['policy']=base['policy']
        if 'review' in signature.parameters:inputs['review']=base['review']
        if any(p.kind==p.VAR_KEYWORD for p in signature.parameters.values()):inputs.update(base['evaluation'])
        inputs['cancel_event']=cancel_event
        try:
            result=method(**inputs);passed=accepted(app,result,base['review'])
            attempt=dict(stage=stage['id'],operation=stage['operation'],result=result['id'],sha256=result['sha256'],passed=passed)
        except Error as error:
            if getattr(error,'code','')=='CANCELLED':raise
            attempt=dict(stage=stage['id'],operation=stage['operation'],passed=False,error=dict(code=error.code,message=redact(error)))
            passed=False
        if passed:
            base['completed'].append(attempt);base['next_stage']=index+1
        data=dict(base,status='COMPLETE' if passed and index==len(stages)-1 else 'READY' if passed else 'BLOCKED',
            previous_checkpoint=latest['id'],last_attempt=attempt,reports=[row['result'] for row in base['completed']]+([attempt['result']] if not passed and 'result' in attempt else []))
        latest=commit(app,'runbook_checkpoint',data,cancel_event)
        if not passed:break
    complete=base['next_stage']==len(stages)
    return commit(app,'runbook_result',dict(book=book['id'],book_sha256=book['sha256'],checkpoint=latest['id'],checkpoint_sha256=latest['sha256'],
        title=base['title'],run_id=base['run_id'],completed=base['completed'],next_stage=base['next_stage'],reports=[row['result'] for row in base['completed']],
        decision='PASS' if complete else 'BLOCK',status='COMPLETE' if complete else 'BLOCKED',
        coverage='Actual selected check receipts and an explicit resumable frontier. Completed prefix results are reused only under the same definition, engine, policy and captured context. This is not authorization to execute an external action.'),cancel_event)


def status(app,checkpoint,cancel_event=None):
    check(cancel_event);saved=app.report(checkpoint,'runbook_checkpoint');p=saved['payload'];book=definition(app,p['book'])
    return dict(checkpoint=checkpoint,sha256=saved['sha256'],book=p['book'],recorded_status=p['status'],completed=p['completed'],
        next_stage=p['next_stage'],remaining=[s['id'] for s in book['payload']['spec']['stages'][p['next_stage']:]],
        policy_unchanged=p['operator_control_sha256']==app.policy_control()['sha256'],engine_unchanged=p['engine_sha256']==app.engine_sha256,
        coverage='Recorded checkpoint state, not a claim that a process is currently running. Explicit resume can branch from the selected verified frontier; it never runs automatically on restart.')
