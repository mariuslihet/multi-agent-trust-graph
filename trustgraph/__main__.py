import argparse,json,sys
from pathlib import Path
from .app import App
from .client import Client
from .common import ROOT,Error,canonical,read_file,redact
from .jobs import dispatch
from . import model
from .extended import OPERATIONS

def parser():
    p=argparse.ArgumentParser(description='Local multi-agent trust analysis. Actual imported data; CUDA-only AI review.')
    p.add_argument('--data',help='Closed or separate state directory');p.add_argument('--manifest',help='Pinned local CUDA model manifest')
    commands=p.add_subparsers(dest='command',required=True)
    def command(name,help):
        sub=commands.add_parser(name,help=help);sub.add_argument('--port',type=int,help='Use the running app at this loopback port');return sub
    def context(sub):
        sub.add_argument('--at',help='Explicit ISO-8601 evaluation time');sub.add_argument('--approval',action='append',default=[],help='Assert a locally trusted approval ID');sub.add_argument('--context',action='append',default=[],help='Context key=value')
    def policy(sub):sub.add_argument('--policy',help='Actual JSON/YAML policy file')
    s=command('serve','Open the local app');s.add_argument('--listen-port',type=int,default=8791)
    from .schemas import SCHEMA_KINDS
    s=command('schema','Print the input data contract without creating state');s.add_argument('kind',choices=SCHEMA_KINDS)
    s=command('ingest','Import an actual topology JSON/YAML file');s.add_argument('file')
    s=command('trace','Audit actual JSONL handoff events against a snapshot');s.add_argument('snapshot');s.add_argument('file');policy(s)
    command('list','List imported snapshots')
    command('capabilities','Inspect the actual registered task methods and accepted public inputs')
    s=command('records','Find verified actual report headers, including completed composite subreports');s.add_argument('--kind');s.add_argument('--snapshot');s.add_argument('--after',type=int,default=0);s.add_argument('--limit',type=int,default=50);s.add_argument('--watermark',type=int)
    command('operator-policy','Read the enforced operator policy and revision')
    s=command('policy-set','Replace the enforced operator policy with revision checking');s.add_argument('file');s.add_argument('--expected-revision',type=int,required=True)
    s=command('show','Read a verified snapshot or report');s.add_argument('id')
    s=command('analyze','Analyze an actual snapshot');s.add_argument('snapshot');context(s);policy(s);s.add_argument('--review',action='store_true');s.add_argument('--question',default='Explain the actual dangerous paths and least-privilege remediation.');s.add_argument('--finding-key')
    s=command('path','Query exact reachability and bounded simple paths');s.add_argument('snapshot');s.add_argument('source');s.add_argument('target');s.add_argument('--mode',choices=['authority','data','delegation'],default='authority');s.add_argument('--scope');s.add_argument('--all-paths',action='store_true');s.add_argument('--hops',type=int,default=8);s.add_argument('--limit',type=int,default=100);context(s)
    s=command('cut','Find an exact minimum cost edge cut');s.add_argument('snapshot');s.add_argument('source');s.add_argument('target');s.add_argument('--mode',choices=['authority','data','delegation'],default='authority');s.add_argument('--protect',action='append',default=[]);context(s);policy(s)
    s=command('removal-plan','Verify proposed edge removals before publication');s.add_argument('snapshot');s.add_argument('--edge',action='append',required=True);context(s);policy(s)
    s=command('apply-removal','Publish a new pruned snapshot using a bound plan');s.add_argument('plan');s.add_argument('--expected-sha256',required=True)
    s=command('revision-plan','Plan atomic edits to declared topology nodes, edges or zones');s.add_argument('snapshot');s.add_argument('file');context(s);policy(s)
    s=command('apply-revision','Publish a revision without changing its original snapshot');s.add_argument('plan');s.add_argument('--expected-sha256',required=True)
    s=command('source-check','Detect byte-level or semantic drift in an actual source file');s.add_argument('snapshot');s.add_argument('file')
    for name in ['diff','gate']:
        s=command(name,'Compare snapshots at the same time and context; exit 2 on regression');s.add_argument('baseline');s.add_argument('candidate');context(s);policy(s)
    s=command('authorize','Fail-closed modeled scope authorization');s.add_argument('snapshot');s.add_argument('source');s.add_argument('target');s.add_argument('scope');context(s);policy(s);s.add_argument('--review',action='store_true')
    s=command('export','Export verified JSON, CSV or GraphML');s.add_argument('id');s.add_argument('--format',choices=['json','csv','graphml'],default='json');s.add_argument('--output')
    command('verify','Verify SQLite and JSONL audit witnesses');command('status','Show actual local app status');command('gpu-start','Verify pins and load all model layers on CUDA');command('gpu-stop','Unload this app GPU process');command('jobs','List actual durable jobs')
    s=command('job','Inspect an actual job');s.add_argument('id');s=command('cancel','Cancel a live queued/running job');s.add_argument('id')
    from .extended_cli import register
    register(command,context,policy)
    return p

def main(argv=None):
    args=parser().parse_args(argv);app=None;exitcode=0
    try:
        c=args.command;port=getattr(args,'port',None)
        if c=='schema':
            from .schemas import schema
            print(json.dumps(schema(args.kind),indent=2));return
        if c=='verify-bundle':
            if port is not None:raise Error('CLI_STATE','Offline verification reads an actual local JSON export; omit --port')
            from .evidence import verify
            from .common import parse_json
            result=verify(parse_json(read_file(args.file,33554432)),args.expected_head);print(json.dumps(result,indent=2));return
        if port is not None and (args.data is not None or args.manifest is not None):raise Error('CLI_STATE','Do not combine live --port with --data or --manifest')
        if c=='serve':
            if port is not None:raise Error('PORT','Use serve --listen-port to choose the listening port')
            from .web import make_server
            server=make_server(args.data,args.listen_port,args.manifest);print('Trust Graph: http://127.0.0.1:'+str(server.server_port),flush=True)
            try:server.serve_forever()
            except KeyboardInterrupt:pass
            finally:server.server_close()
            return
        client=Client(port) if port is not None else None
        if not client:app=App(args.data,args.manifest)
        if c=='ingest':
            raw=read_file(args.file);result=client.request('/api/ingest',dict(filename=Path(args.file).name,text=raw.decode('utf-8'))) if client else app.ingest(raw=raw,filename=Path(args.file).name)
        elif c=='trace':
            raw=read_file(args.file);p=model.parse(read_file(args.policy),args.policy) if args.policy else None
            result=client.request('/api/trace',dict(snapshot=args.snapshot,filename=Path(args.file).name,text=raw.decode('utf-8'),policy=p)) if client else app.trace(args.snapshot,raw,Path(args.file).name,p)
        elif c=='source-check':
            raw=read_file(args.file)
            result=client.request('/api/source-check',dict(snapshot=args.snapshot,filename=Path(args.file).name,text=raw.decode('utf-8'))) if client else app.source_check(args.snapshot,raw,Path(args.file).name)
        elif c=='list':result=client.get('snapshots') if client else dict(snapshots=app.snapshots())
        elif c=='capabilities':result=client.capabilities() if client else app.capabilities()
        elif c=='records':
            options=dict(kind=args.kind,snapshot=args.snapshot,after=args.after,limit=args.limit,watermark=args.watermark)
            result=client.records(**options) if client else app.records(**options)
        elif c=='bundle-intake':
            import base64
            raw=read_file(args.file,20971520)
            result=client.bundle_intake(raw,Path(args.file).name,args.expected_head) if client else app.bundle_intake(base64.b64encode(raw).decode(),Path(args.file).name,args.expected_head)
        elif c=='operator-policy':result=client.get('operator-policy') if client else app.policy_control()
        elif c=='policy-set':
            p=model.parse(read_file(args.file,65536),args.file)
            result=client.request('/api/policy-set',dict(policy=p,expected_revision=args.expected_revision)) if client else app.set_policy(p,args.expected_revision)
        elif c=='show':result=client.get('report',id=args.id) if client else app.report(args.id)
        elif c=='verify':result=client.get('verify') if client else app.store.integrity()
        elif c=='status':result=client.get('status') if client else app.status()
        elif c=='jobs':result=client.get('jobs') if client else dict(jobs=app.store.jobs())
        elif c=='job':result=client.get('job',id=args.id) if client else app.store.job(args.id)
        elif c=='cancel':
            if not client:raise Error('CLI_STATE','Cancel the owning live app with --port')
            result=client.request('/api/cancel',dict(id=args.id))
        elif c=='export':
            if client:
                from urllib.parse import urlencode
                import urllib.request
                req=urllib.request.Request(client.base+'/api/export?'+urlencode(dict(id=args.id,format=args.format)),headers={'X-Trust-Token':client.token})
                with client.opener.open(req,timeout=60) as response:raw=response.read(33554433)
                if len(raw)>33554432:raise Error('EXPORT','Export exceeds client bound')
            else:raw,_=app.export(args.id,args.format)
            if args.output:
                with Path(args.output).open('xb') as f:f.write(raw)
                result=dict(output=str(Path(args.output).resolve()),bytes=len(raw))
            else:sys.stdout.buffer.write(raw);return
        else:
            data={}
            if hasattr(args,'snapshot'):data['snapshot']=args.snapshot
            if hasattr(args,'at'):
                context={}
                for item in args.context:
                    if '=' not in item:raise Error('CONTEXT','Use --context key=value')
                    k,v=item.split('=',1)
                    if k in context:raise Error('CONTEXT','Duplicate context key')
                    context[k]=v
                data.update(at=args.at,approvals=args.approval,context=context)
            if hasattr(args,'policy'):data['policy']=model.parse(read_file(args.policy),args.policy) if args.policy else None
            if c in OPERATIONS:
                from .extended_cli import prepare
                data=prepare(args,data)
            elif c=='analyze':data.update(review=args.review,question=args.question,finding_key=args.finding_key)
            elif c=='path':data.update(source=args.source,target=args.target,mode=args.mode,scope=args.scope,all_paths=args.all_paths,hops=args.hops,limit=args.limit)
            elif c=='cut':data.update(source=args.source,target=args.target,mode=args.mode,protected=args.protect)
            elif c=='removal-plan':data['edges']=args.edge
            elif c in {'apply-removal','apply-revision'}:data.update(plan=args.plan,expected_sha256=args.expected_sha256)
            elif c=='revision-plan':data['operations']=model.parse(read_file(args.file,65536),args.file)
            elif c in {'diff','gate'}:data.update(baseline=args.baseline,candidate=args.candidate)
            elif c=='authorize':data.update(source=args.source,target=args.target,scope=args.scope,review=args.review)
            operation='diff' if c=='gate' else c
            result=client.task(operation,**data) if client else dispatch(app,operation,data)
        payload=result.get('payload',result)
        if c in {'analyze','diff','gate','authorize','trace','source-check'}|set(OPERATIONS) and (payload.get('gate_decision',payload.get('decision')) in {'BLOCK','DENY'} or payload.get('applicable') is False):exitcode=2
        print(json.dumps(result,indent=2,ensure_ascii=True))
    except (Error,ValueError,TypeError,KeyError,OSError) as error:
        print(json.dumps(dict(code=getattr(error,'code','ERROR'),error=redact(error))));exitcode=2
    finally:
        if app:app.close()
    raise SystemExit(exitcode)

if __name__=='__main__':main()
