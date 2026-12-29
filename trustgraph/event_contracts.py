"""Reusable assertions over supplied event evidence, never inferred execution."""
import bisect,copy
from . import model
from .common import Error,sha,timestamp
from .advanced_support import distinct_ids,event_evidence
from .workflow_support import bound,check,commit

BASES={'all','modeled_allowed','reported_allowed'}
KINDS={'count','require_approval','require_context','preceded_by'}
IDENTITY=['time','edge','source','target','scope','declared_outcome','evaluation','session','caused_by','decision','reasons']


def selector(value):
    model.fields(value,{'basis'},{'edge','source','target','scope','session'})
    if value['basis'] not in BASES:raise Error('EVENT_CONTRACT','Select an explicit evidence basis')
    for key in ['edge','source','target','session']:
        if key in value:model.ident(value[key])
    if 'scope' in value:
        model.clean_text(value['scope'],'Concrete event scope',96)
        if value['scope']=='*':raise Error('EVENT_CONTRACT','Use a concrete event scope')
    return dict(value)


def spec(value):
    bound(value);model.fields(value,{'version','rules'})
    if type(value['version'])is not int or value['version']!=1 or not isinstance(value['rules'],list) or not 1<=len(value['rules'])<=32:raise Error('EVENT_CONTRACT','Use version 1 and 1–32 explicit event rules')
    result=[];seen=set()
    for raw in value['rules']:
        if not isinstance(raw,dict) or raw.get('kind') not in KINDS:raise Error('EVENT_CONTRACT','Unknown event rule kind')
        kind=raw['kind'];extra={'count':{'minimum','maximum','group_by'},'require_approval':{'approval'},'require_context':{'context'},'preceded_by':{'prior','same_session','max_age_seconds'}}[kind]
        required={'id','kind','selector'}|({'approval'} if kind=='require_approval' else {'context'} if kind=='require_context' else {'prior','same_session'} if kind=='preceded_by' else set())
        model.fields(raw,required,(extra|{'min_matches'})-required);model.ident(raw['id'])
        if raw['id'] in seen:raise Error('EVENT_CONTRACT','Duplicate event rule ID')
        seen.add(raw['id']);row=copy.deepcopy(raw);row['selector']=selector(row['selector']);row['min_matches']=row.get('min_matches',0 if kind=='count' else 1);model.integer(row['min_matches'],0,8000,'Minimum matched evidence')
        if kind=='count':
            if not {'minimum','maximum'}&set(row):raise Error('EVENT_CONTRACT','Specify a minimum and/or maximum count')
            for key in ['minimum','maximum']:
                if key in row:model.integer(row[key],0,8000,'Event count')
            if row.get('minimum',0)>row.get('maximum',8000):raise Error('EVENT_CONTRACT','Count minimum exceeds maximum')
            row['group_by']=row.get('group_by','all')
            if row['group_by'] not in {'all','session','source','target','edge'}:raise Error('EVENT_CONTRACT','Unsupported count grouping')
        elif kind=='require_approval':model.ident(row['approval'])
        elif kind=='require_context':
            if not isinstance(row['context'],dict) or not 1<=len(row['context'])<=8:raise Error('EVENT_CONTRACT','Supply 1–8 explicit required context values')
            for key,item in row['context'].items():model.ident(key);model.clean_text(item,'Required event context',96)
        else:
            row['prior']=selector(row['prior']);model.boolean(row['same_session'])
            if 'max_age_seconds' in row:model.integer(row['max_age_seconds'],1,86400,'Maximum prior-event age')
        result.append(row)
    return dict(version=1,rules=result)


def create(app,value,title,cancel_event=None):
    model.clean_text(title,'Event-contract title',120);normalized=spec(value)
    return commit(app,'event_contract',dict(title=title,spec=normalized,spec_sha256=sha(normalized),coverage='Explicit requirements over supplied recorded evidence, not expected AI answers or proof that logs are complete/authentic.'),cancel_event)


def validate_selector(topology,value):
    nodes={n['id'] for n in topology['nodes']};edges={e['id'] for e in topology['edges']}
    if any(value[key] not in nodes for key in ['source','target'] if key in value) or 'edge' in value and value['edge'] not in edges:raise Error('EVENT_CONTRACT','Selector names an unknown topology object')


def matches(row,value):
    return all(row.get(key)==item for key,item in value.items() if key!='basis') and (value['basis']=='all' or value['basis']=='modeled_allowed' and row['decision']=='ALLOW' or value['basis']=='reported_allowed' and row.get('declared_outcome')=='allowed')


def run(app,snapshot,event_contract,reports,cancel_event=None):
    source=app.snapshot(snapshot);definition=app.report(event_contract,'event_contract');p=definition['payload'];normalized=spec(p['spec'])
    if sha(normalized)!=p['spec_sha256']:raise Error('EVENT_CONTRACT_CORRUPT','Definition differs from its stored normalized digest')
    events,origins=event_evidence(app,snapshot,reports,cancel_event);rows=[]
    for rule in normalized['rules']:
        check(cancel_event);validate_selector(source['payload']['topology'],rule['selector']);selected=[r for r in events.values() if matches(r,rule['selector'])];violations=[];total=0;groups=[]
        def violation(value):
            nonlocal total
            total+=1
            if len(violations)<32:violations.append(value)
        if len(selected)<rule['min_matches']:violation(dict(reason='INSUFFICIENT_MATCHES',actual=len(selected),required=rule['min_matches']))
        if rule['kind']=='count':
            grouped={}
            for row in selected:grouped.setdefault('all' if rule['group_by']=='all' else row.get(rule['group_by']),[]).append(row['id'])
            if not grouped:grouped[None if rule['group_by']!='all' else 'all']=[]
            if len(grouped)>512:raise Error('EVENT_GROUP_LIMIT','More than 512 actual count groups; narrow evidence or grouping')
            for key,ids in sorted(grouped.items(),key=lambda item:str(item[0])):
                passed=rule.get('minimum',0)<=len(ids)<=rule.get('maximum',8000);groups.append(dict(group=key,count=len(ids),passed=passed))
                if not passed:violation(dict(reason='COUNT_BOUND',group=key,count=len(ids)))
                if rule['group_by']=='session' and key is None and ids:violation(dict(reason='SESSION_UNKNOWN',events=len(ids)))
        elif rule['kind']=='require_approval':
            for row in selected:
                if rule['approval'] not in row['evaluation']['approvals']:violation(dict(reason='APPROVAL_ASSERTION_MISSING',event=row['id']))
        elif rule['kind']=='require_context':
            for row in selected:
                if any(row['evaluation']['context'].get(k)!=v for k,v in rule['context'].items()):violation(dict(reason='CONTEXT_ASSERTION_MISSING',event=row['id']))
        else:
            validate_selector(source['payload']['topology'],rule['prior']);index={}
            for row in events.values():
                if matches(row,rule['prior']):index.setdefault(row.get('session') if rule['same_session'] else 'all',[]).append((timestamp(row['time']),row['id']))
            for values in index.values():values.sort()
            for row in selected:
                check(cancel_event);group=row.get('session') if rule['same_session'] else 'all';at=timestamp(row['time']);values=index.get(group,[]);position=bisect.bisect_left(values,(at,''))-1
                if rule['same_session'] and group is None:violation(dict(reason='SESSION_UNKNOWN',event=row['id']))
                elif position<0:violation(dict(reason='NO_STRICTLY_PRIOR_EVENT',event=row['id']))
                elif 'max_age_seconds' in rule and (at-values[position][0]).total_seconds()>rule['max_age_seconds']:violation(dict(reason='PRIOR_EVENT_TOO_OLD',event=row['id'],prior=values[position][1]))
        rows.append(dict(rule=rule['id'],kind=rule['kind'],basis=rule['selector']['basis'],matched_events=len(selected),vacuous=not selected,groups=groups,passed=total==0,violation_count=total,violation_examples=violations,examples_truncated=total>len(violations)))
    return commit(app,'event_contract_run',dict(snapshot=snapshot,snapshot_sha256=source['sha256'],event_contract=event_contract,event_contract_sha256=definition['sha256'],spec_sha256=p['spec_sha256'],reports=reports,rules=rows,events=len(events),passed=all(r['passed'] for r in rows),decision='PASS' if all(r['passed'] for r in rows) else 'BLOCK',
        coverage='Assertions over actual supplied stored event claims and their original computed decisions. Reported allowance is not verified execution. Missing logging outside these reports is unknown; PASS is not current authorization. Examples are explicitly bounded, counts are exact.'),cancel_event)


def suite(app,event_contract,cases,cancel_event=None):
    bound(cases)
    if not isinstance(cases,list) or not 1<=len(cases)<=8:raise Error('EVENT_SUITE','Choose 1–8 explicit evidence cases')
    results=[];seen=set()
    for case in cases:
        model.fields(case,{'id','snapshot','reports'});model.ident(case['id'])
        if case['id'] in seen:raise Error('EVENT_SUITE','Duplicate case ID')
        seen.add(case['id']);check(cancel_event);result=run(app,case['snapshot'],event_contract,case['reports'],cancel_event)
        results.append(dict(id=case['id'],result=result['id'],sha256=result['sha256'],decision=result['payload']['decision']))
    return commit(app,'event_contract_suite',dict(event_contract=event_contract,cases=results,reports=[r['result'] for r in results],decision='PASS' if all(r['decision']=='PASS' for r in results) else 'BLOCK',coverage='Actual independent event-contract case receipts, not an inference that other sessions or omitted evidence comply.'),cancel_event)


def window(app,snapshot,reports,start,end,cancel_event=None):
    left,right=timestamp(start),timestamp(end)
    if left>=right:raise Error('EVENT_WINDOW','Use a strictly increasing evidence window')
    events,origins=event_evidence(app,snapshot,reports,cancel_event);selected=sorted([row for row in events.values() if left<=timestamp(row['time'])<right],key=lambda row:(timestamp(row['time']),row['id']))
    return commit(app,'event_window',dict(snapshot=snapshot,snapshot_sha256=app.snapshot(snapshot)['sha256'],reports=reports,start=left.isoformat(),end=right.isoformat(),events=selected,origins={row['id']:origins[row['id']] for row in selected},input_events=len(events),selected_events=len(selected),
        coverage='Exact inclusive-start/exclusive-end projection of supplied stored evidence. Original event claims and decisions are retained. The projection is not a new observation, native trace import or proof of complete logging.'),cancel_event)


def conflicts(app,snapshot,reports,cancel_event=None):
    distinct_ids(reports);app.snapshot(snapshot);events={}
    for identifier in reports:
        check(cancel_event);record=app.report(identifier)
        if record['kind'] not in {'trace','causal_trace','event_window'} or record['payload']['snapshot']!=snapshot:raise Error('EVENT_EVIDENCE','Choose actual trace, causal or window records for this snapshot')
        for row in record['payload']['events']:
            digest=sha({key:row.get(key) for key in IDENTITY});variant=events.setdefault(row['id'],{}).setdefault(digest,dict(event=row,reports=[]));variant['reports'].append(identifier)
        if len(events)>8000:raise Error('EVIDENCE_LIMIT','At most 8,000 unique supplied event IDs')
    found=[dict(event=key,variants=list(values.values())) for key,values in sorted(events.items()) if len(values)>1]
    return commit(app,'event_evidence_conflicts',dict(snapshot=snapshot,snapshot_sha256=app.snapshot(snapshot)['sha256'],reports=reports,unique_event_ids=len(events),conflicts=found,decision='BLOCK' if found else 'PASS',coverage='Actual contradictory same-ID claims across selected reports. No variant is selected as truth, silently merged or authenticated.'),cancel_event)


def timeline(app,snapshot,reports,group_by='session',cancel_event=None):
    if group_by not in {'session','source','target','edge'}:raise Error('EVENT_TIMELINE','Choose an explicit supported grouping')
    events,origins=event_evidence(app,snapshot,reports,cancel_event);groups={}
    for row in events.values():groups.setdefault(row.get(group_by),[]).append(row)
    if len(groups)>256:raise Error('EVENT_GROUP_LIMIT','More than 256 timeline groups; narrow evidence')
    rows=[]
    for group,values in sorted(groups.items(),key=lambda item:str(item[0])):
        check(cancel_event);values.sort(key=lambda row:(timestamp(row['time']),row['id']));previous=None;ordered=[]
        for row in values:
            at=timestamp(row['time']);gap=None if previous is None else (at-previous).total_seconds();ordered.append(dict(event=row['id'],time=row['time'],gap_seconds=gap,tied_with_previous=gap==0,reports=origins[row['id']]));previous=at
        rows.append(dict(group=group,session_unknown=group_by=='session' and group is None,events=ordered,recorded_span_seconds=(timestamp(values[-1]['time'])-timestamp(values[0]['time'])).total_seconds()))
    return commit(app,'event_timeline',dict(snapshot=snapshot,snapshot_sha256=app.snapshot(snapshot)['sha256'],reports=reports,group_by=group_by,groups=rows,events=len(events),coverage='Chronology of supplied event timestamps only. Same-time events are tied; ID sorting is display order, not causal order. Recorded spans are not measured runtime session boundaries or logging completeness.'),cancel_event)
