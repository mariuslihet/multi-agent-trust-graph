"""Named operational CLI contracts. Files contain actual inputs, not scripts."""
import base64
from pathlib import Path
from . import model
from .common import Error,read_file


def load(path):return model.parse(read_file(path,16777216),str(path))


def register(command,context,policy):
    from .lifecycle_cli import register as register_lifecycle
    register_lifecycle(command,context,policy)
    sub=command('permit-issue','Prepare one-use authorization with an actual graph/model gate');sub.add_argument('snapshot');sub.add_argument('file');sub.add_argument('--ttl-seconds',type=int,default=60);sub.add_argument('--review',action='store_true');context(sub);policy(sub)
    sub=command('permit-consume','Freshly authorize and atomically consume one exact request');sub.add_argument('permit');sub.add_argument('file');sub.add_argument('--expected-sha256',required=True);sub.add_argument('--review',action='store_true');context(sub)
    sub=command('permit-revoke','Revoke an unconsumed local permit');sub.add_argument('permit');sub.add_argument('--expected-sha256',required=True);sub.add_argument('--reason',required=True)
    sub=command('permit-status','Inspect actual local permit lifecycle');sub.add_argument('permit')
    sub=command('permit-audit','Verify selected actual permit/terminal inventory');sub.add_argument('permits',nargs='+')
    sub=command('runbook-create','Store an explicit bounded check sequence');sub.add_argument('file');sub.add_argument('--title',required=True);policy(sub)
    sub=command('runbook-run','Run actual checks with resumable receipt checkpoints');sub.add_argument('book');sub.add_argument('--review',action='store_true');context(sub)
    sub=command('runbook-resume','Continue a verified captured check frontier');sub.add_argument('checkpoint');sub.add_argument('--expected-sha256',required=True)
    sub=command('runbook-status','Read actual recorded checkpoint progress');sub.add_argument('checkpoint')
    sub=command('bundle-intake','Verify and retain actual foreign evidence in a separate namespace');sub.add_argument('file');sub.add_argument('--expected-head')
    sub=command('bundle-snapshots','List actual foreign snapshot records');sub.add_argument('external_evidence')
    sub=command('bundle-adopt','Create a new native root from an explicit verified foreign snapshot');sub.add_argument('external_evidence');sub.add_argument('foreign_snapshot');sub.add_argument('--expected-sha256',required=True)
    sub=command('tables-export','Export actual typed topology CSV tables');sub.add_argument('snapshot')
    sub=command('tables-import','Import explicit lossless JSON-cell CSV tables');sub.add_argument('file')
    sub=command('subgraph-plan','Plan an actual induced graph subset');sub.add_argument('snapshot');sub.add_argument('--node',action='append',required=True);sub.add_argument('--hops',type=int,default=0);sub.add_argument('--mode',choices=['authority','data','delegation'],default='authority');sub.add_argument('--scope');sub.add_argument('--required-file');context(sub);policy(sub)
    for name in ['edge-requirements-audit','capability-audit']:
        sub=command(name,'Check explicit actual grant-control or target-capability constraints');sub.add_argument('snapshot');sub.add_argument('file');context(sub);policy(sub)
    sub=command('finding-impact','Measure actual finding changes for selected disappearances');sub.add_argument('analysis');sub.add_argument('file')
    sub=command('context-diff','Compare actual graph and access changes between explicit contexts');sub.add_argument('snapshot');sub.add_argument('file');policy(sub)
    sub=command('hardening-compose','Intersect compatible prepared monotone hardening plans');sub.add_argument('plans',nargs='+');sub.add_argument('--required-file')


def prepare(args,data):
    name=args.command
    from .lifecycle import LIFECYCLE_OPERATIONS
    if name in LIFECYCLE_OPERATIONS:
        from .lifecycle_cli import prepare as prepare_lifecycle
        return prepare_lifecycle(args,data)
    if name in {'permit-issue','permit-consume'}:
        if data.pop('at',None) is not None:raise Error('PERMIT_TIME','Permits use the actual current clock, not a supplied historical timestamp')
        data.update(request=load(args.file),review=args.review)
        if name=='permit-issue':data['ttl_seconds']=args.ttl_seconds
        else:data.update(permit=args.permit,expected_sha256=args.expected_sha256)
    elif name=='permit-revoke':data.update(permit=args.permit,expected_sha256=args.expected_sha256,reason=args.reason)
    elif name=='permit-status':data['permit']=args.permit
    elif name=='permit-audit':data['permits']=args.permits
    elif name=='runbook-create':data.update(spec=load(args.file),title=args.title)
    elif name=='runbook-run':data.update(book=args.book,review=args.review)
    elif name=='runbook-resume':data.update(checkpoint=args.checkpoint,expected_sha256=args.expected_sha256)
    elif name=='runbook-status':data['checkpoint']=args.checkpoint
    elif name=='bundle-intake':data.update(content_base64=base64.b64encode(read_file(args.file,20971520)).decode(),filename=Path(args.file).name,expected_head=args.expected_head)
    elif name=='bundle-snapshots':data['external_evidence']=args.external_evidence
    elif name=='bundle-adopt':data.update(external_evidence=args.external_evidence,foreign_snapshot=args.foreign_snapshot,expected_sha256=args.expected_sha256)
    elif name=='tables-import':data['tables']=load(args.file)
    elif name=='subgraph-plan':data.update(nodes=args.node,hops=args.hops,mode=args.mode,scope=args.scope,required=load(args.required_file) if args.required_file else None)
    elif name in {'edge-requirements-audit','capability-audit'}:data['rules']=load(args.file)
    elif name=='finding-impact':data.update(analysis=args.analysis,changes=load(args.file))
    elif name=='context-diff':
        value=load(args.file);model.fields(value,{'baseline','candidate'},{'requests'});data.update(value)
    elif name=='hardening-compose':data.update(plans=args.plans,required=load(args.required_file) if args.required_file else None)
    return data
