"""Named CLI contracts for core workflows; input files contain actual operator data."""
import base64
from . import model
from .common import Error,read_file

def register(command,context,policy):
    s=command('operator-plan','Preview a prospective operator baseline replacement');s.add_argument('snapshot');s.add_argument('file');context(s)
    s=command('operator-apply','Activate an exact bound operator replacement plan');s.add_argument('plan');s.add_argument('--expected-sha256',required=True)
    s=command('route-diagnose','Explain actual inactive/scope-blocked route frontiers');s.add_argument('snapshot');s.add_argument('source');s.add_argument('target');s.add_argument('--mode',choices=['authority','data','delegation'],default='authority');s.add_argument('--scope');context(s);policy(s)
    s=command('edge-impact','Measure each active edge failure against supplied routes');s.add_argument('snapshot');s.add_argument('file');context(s);policy(s)
    s=command('scope-diff','Gate newly reachable concrete capability scopes');s.add_argument('baseline');s.add_argument('candidate');s.add_argument('--scope',action='append');context(s);policy(s)
    s=command('evidence-bundle','Package actual source/report records and their creation-chain evidence');s.add_argument('records',nargs='+')
    s=command('bundle-check','Verify an actual stored evidence bundle');s.add_argument('bundle');s.add_argument('--expected-head')
    s=command('verify-bundle','Verify an exported JSON bundle offline without opening state');s.add_argument('file');s.add_argument('--expected-head')
    s=command('resilience-audit','Measure exact directed edge-failure connectivity');s.add_argument('snapshot');s.add_argument('file');s.add_argument('--minimum-paths',type=int,default=2);context(s);policy(s)
    s=command('temporal-sweep','Analyze every actual activation interval in a time window');s.add_argument('snapshot');s.add_argument('start');s.add_argument('end');context(s);policy(s)
    s=command('scenario-matrix','Evaluate explicit approval/context/time scenarios');s.add_argument('snapshot');s.add_argument('file');context(s);policy(s)
    s=command('contract-create','Store reusable graph reachability requirements');s.add_argument('snapshot');s.add_argument('file');s.add_argument('--title',required=True)
    s=command('contract-run','Evaluate stored requirements against actual graph paths');s.add_argument('snapshot');s.add_argument('contract');context(s);policy(s);s.add_argument('--review',action='store_true')
    s=command('policy-compare','Compare two policy files under the enforced baseline');s.add_argument('snapshot');s.add_argument('baseline_file');s.add_argument('candidate_file');context(s)
    for name in ['containment-plan','attenuation-plan']:
        s=command(name,'Plan verified multi-route containment or edge scope narrowing');s.add_argument('snapshot');s.add_argument('file');context(s);policy(s)
    for name in ['quarantine-plan','failure-impact']:
        s=command(name,'Plan graph node isolation or measure actual reachability loss');s.add_argument('snapshot');s.add_argument('--node',action='append',required=True);context(s);policy(s)
        if name=='quarantine-plan':s.add_argument('--required-file')
    s=command('composition-plan','Compose actual snapshots with explicit conflict resolutions');s.add_argument('snapshots',nargs='+');s.add_argument('--name',required=True);s.add_argument('--resolutions-file');context(s);policy(s)
    s=command('workflow-apply','Publish a complete bound workflow plan as a new snapshot');s.add_argument('plan');s.add_argument('--expected-sha256',required=True)
    s=command('access-batch','Check concrete access requests using one actual graph/AI gate');s.add_argument('snapshot');s.add_argument('file');context(s);policy(s);s.add_argument('--review',action='store_true')
    s=command('usage-inventory','Inventory supplied trace evidence without assuming unused scopes');s.add_argument('snapshot');s.add_argument('reports',nargs='+')
    s=command('causal-trace','Audit actual session and parent-linked handoff events');s.add_argument('snapshot');s.add_argument('file');policy(s)
    s=command('review-report','Ask the actual local GPU to interpret a verified source report');s.add_argument('report');s.add_argument('--question',required=True)
    from .advanced_cli import register as register_advanced
    register_advanced(command,context,policy)

def load(path):return model.parse(read_file(path,32768),str(path))

def prepare(args,data):
    c=args.command
    from .advanced import ADVANCED_OPERATIONS
    if c in ADVANCED_OPERATIONS:
        from .advanced_cli import prepare as prepare_advanced
        return prepare_advanced(args,data)
    if c=='operator-plan':data['candidate_policy']=load(args.file)
    elif c=='operator-apply':data.update(plan=args.plan,expected_sha256=args.expected_sha256)
    elif c=='route-diagnose':data.update(source=args.source,target=args.target,mode=args.mode,scope=args.scope)
    elif c=='edge-impact':data['routes']=load(args.file)
    elif c=='scope-diff':data.update(baseline=args.baseline,candidate=args.candidate,scopes=args.scope)
    elif c=='evidence-bundle':data['records']=args.records
    elif c=='bundle-check':data.update(bundle=args.bundle,expected_head=args.expected_head)
    elif c=='resilience-audit':data.update(routes=load(args.file),minimum_paths=args.minimum_paths)
    elif c=='temporal-sweep':
        if data.pop('at',None) is not None:raise Error('WINDOW','Use the explicit start/end positional timestamps for a sweep')
        data.update(start=args.start,end=args.end)
    elif c=='scenario-matrix':data['cases']=load(args.file)
    elif c=='contract-create':data.update(spec=load(args.file),title=args.title)
    elif c=='contract-run':data.update(contract=args.contract,review=args.review)
    elif c=='policy-compare':data.update(baseline_policy=load(args.baseline_file),candidate_policy=load(args.candidate_file))
    elif c in {'containment-plan','attenuation-plan'}:
        value=load(args.file);allowed={'routes','protected','required'} if c=='containment-plan' else {'changes','required'};required={'routes'} if c=='containment-plan' else {'changes'}
        model.fields(value,required,allowed-required);data.update(value)
    elif c in {'quarantine-plan','failure-impact'}:
        data['nodes']=args.node
        if c=='quarantine-plan':data['required']=load(args.required_file) if args.required_file else None
    elif c=='composition-plan':data.update(snapshots=args.snapshots,name=args.name,resolutions=load(args.resolutions_file) if args.resolutions_file else None)
    elif c=='workflow-apply':data.update(plan=args.plan,expected_sha256=args.expected_sha256)
    elif c=='access-batch':data.update(requests=load(args.file),review=args.review)
    elif c=='usage-inventory':data['reports']=args.reports
    elif c=='causal-trace':
        from pathlib import Path
        data.update(content_base64=base64.b64encode(read_file(args.file)).decode(),filename=Path(args.file).name)
    elif c=='review-report':data.update(report=args.report,question=args.question)
    return data
