"""Explicit CLI inputs for actual versioning and recorded-evidence workflows."""
import base64
from pathlib import Path
from . import model
from .common import read_file


def load(path):return model.parse(read_file(path,32768),str(path))


def register(command,context,policy):
    for name in ['plan-access','plan-scenarios']:
        sub=command(name,'Evaluate actual access or explicit contexts on an unpublished plan');sub.add_argument('plan');sub.add_argument('file')
    sub=command('plan-contract','Check an actual reusable graph contract before publishing a plan');sub.add_argument('plan');sub.add_argument('contract')
    sub=command('plan-compare','Compare actual results of two unpublished topology plans');sub.add_argument('left_plan');sub.add_argument('right_plan')
    sub=command('reference-set','Assign or move an actual snapshot name using compare-and-swap');sub.add_argument('name');sub.add_argument('snapshot');sub.add_argument('--expected-revision',type=int,required=True)
    sub=command('reference-retire','Retire a name without deleting its immutable history');sub.add_argument('name');sub.add_argument('--expected-revision',type=int,required=True);sub.add_argument('--reason',required=True)
    for name in ['reference-show','reference-history']:
        sub=command(name,'Read actual named-snapshot state or immutable history');sub.add_argument('name')
    sub=command('reference-list','List actual current snapshot names');sub.add_argument('--include-retired',action='store_true')
    for name in ['reference-diff','promotion-plan']:
        sub=command(name,'Evaluate an actual candidate against a captured named head');sub.add_argument('name');sub.add_argument('candidate');sub.add_argument('--review',action='store_true');context(sub);policy(sub)
        if name=='promotion-plan':sub.add_argument('--expected-revision',type=int,required=True)
    sub=command('promotion-apply','Advance a name using its exact passing promotion plan');sub.add_argument('plan');sub.add_argument('--expected-sha256',required=True)
    sub=command('reference-assess','Analyze selected actual named snapshots at one captured context');sub.add_argument('names',nargs='+');sub.add_argument('--review',action='store_true');context(sub);policy(sub)
    sub=command('reference-capture','Capture an immutable inventory of selected actual names');sub.add_argument('names',nargs='+')
    sub=command('reference-drift','Compare actual current names with a captured manifest');sub.add_argument('manifest_record',metavar='manifest')
    sub=command('source-refresh-plan','Preview an actual replacement topology file and retain its exact bytes');sub.add_argument('snapshot');sub.add_argument('file');sub.add_argument('--required-file');context(sub);policy(sub)
    sub=command('event-contract-create','Store explicit requirements over supplied recorded evidence');sub.add_argument('file');sub.add_argument('--title',required=True)
    sub=command('event-contract-run','Check actual supplied events against an immutable event contract');sub.add_argument('snapshot');sub.add_argument('event_contract');sub.add_argument('reports',nargs='+')
    sub=command('event-contract-suite','Run an actual event contract over explicit evidence cases');sub.add_argument('event_contract');sub.add_argument('file')
    sub=command('trace-window','Retain an exact time-window projection of actual stored event claims');sub.add_argument('snapshot');sub.add_argument('start');sub.add_argument('end');sub.add_argument('reports',nargs='+')
    for name in ['evidence-conflicts','event-timeline']:
        sub=command(name,'Inspect actual conflicting claims or recorded chronology');sub.add_argument('snapshot');sub.add_argument('reports',nargs='+')
        if name=='event-timeline':sub.add_argument('--group-by',choices=['session','source','target','edge'],default='session')
    sub=command('node-containment-plan','Find an exact bounded minimum-cost node-isolation proposal');sub.add_argument('snapshot');sub.add_argument('file');context(sub);policy(sub)
    sub=command('plan-verify','Independently recompute stored topology-plan calculations');sub.add_argument('plan')
    sub=command('trust-budget-audit','Audit actual scoped terminal-target reachability budgets');sub.add_argument('snapshot');sub.add_argument('file');context(sub);policy(sub)


def prepare(args,data):
    name=args.command
    if name in {'plan-access','plan-scenarios'}:data.update(plan=args.plan,**{'requests' if name=='plan-access' else 'cases':load(args.file)})
    elif name=='plan-contract':data.update(plan=args.plan,contract=args.contract)
    elif name=='plan-compare':data.update(left_plan=args.left_plan,right_plan=args.right_plan)
    elif name in {'reference-set','reference-retire','reference-show','reference-history'}:
        data['name']=args.name
        if name in {'reference-set','reference-retire'}:data['expected_revision']=args.expected_revision
        if name=='reference-retire':data['reason']=args.reason
    elif name=='reference-list':data['include_retired']=args.include_retired
    elif name in {'reference-diff','promotion-plan'}:
        data.update(name=args.name,candidate=args.candidate,review=args.review)
        if name=='promotion-plan':data['expected_revision']=args.expected_revision
    elif name=='promotion-apply':data.update(plan=args.plan,expected_sha256=args.expected_sha256)
    elif name in {'reference-assess','reference-capture'}:
        data['names']=args.names
        if name=='reference-assess':data['review']=args.review
    elif name=='reference-drift':data['manifest']=args.manifest_record
    elif name=='source-refresh-plan':data.update(content_base64=base64.b64encode(read_file(args.file,1048576)).decode(),filename=Path(args.file).name,required=load(args.required_file) if args.required_file else None)
    elif name=='event-contract-create':data.update(spec=load(args.file),title=args.title)
    elif name=='event-contract-run':data.update(event_contract=args.event_contract,reports=args.reports)
    elif name=='event-contract-suite':data.update(event_contract=args.event_contract,cases=load(args.file))
    elif name=='trace-window':data.update(reports=args.reports,start=args.start,end=args.end)
    elif name in {'evidence-conflicts','event-timeline'}:
        data['reports']=args.reports
        if name=='event-timeline':data['group_by']=args.group_by
    elif name=='node-containment-plan':
        value=load(args.file);model.fields(value,{'routes','candidates'},{'max_nodes','protected','required'});data.update(value)
    elif name=='plan-verify':data['plan']=args.plan
    elif name=='trust-budget-audit':data['rules']=load(args.file)
    return data
