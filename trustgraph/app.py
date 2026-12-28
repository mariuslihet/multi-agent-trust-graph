"""Local application services. Graph decisions never come from a language model."""
import copy,csv,hashlib,io,json,threading,time
from collections import deque
from pathlib import Path
from xml.etree import ElementTree as ET
from blake3 import blake3
from . import model
from .common import ROOT,Error,canonical,clean_text,now,parse_json,read_file,redact,sha,uid,source_digests
from .graph import Graph,SEVERITY,analyze,chokepoints,minimum_cut,preserving_cut
from .store import Store
from .gpu import GPU
from .extended import ExtendedWorkflows
from functools import wraps

def serialized(method):
    @wraps(method)
    def call(self,*args,**kwargs):
        with self.lock:return method(self,*args,**kwargs)
    return call

def evaluation(at=None,approvals=None,context=None):
    at=now() if at is None else at;from .common import timestamp
    at=timestamp(at).isoformat().replace('+00:00','Z')
    approvals=model.strings([] if approvals is None else approvals,64)
    for a in approvals:model.ident(a)
    context={} if context is None else context
    if not isinstance(context,dict) or len(context)>8:raise Error('CONTEXT','At most eight context labels are supported')
    context={model.ident(k):clean_text(v,'Context value',96) for k,v in context.items()}
    return dict(at=at,approvals=approvals,context=context)

class App(ExtendedWorkflows):
    def __init__(self,directory=None,manifest=None):
        self.store=Store(directory or ROOT/'data');self.lock=threading.RLock();self._gpu=None;self.manifest=Path(manifest or ROOT/'local-gpu.json');self.closed=False
        from .common import engine_digest
        self.engine_sha256=engine_digest()
    def close(self):
        if self.closed:return
        self.closed=True
        if self._gpu:self._gpu.close()
        self.store.close()
    @property
    def gpu(self):
        if self._gpu is None:self._gpu=GPU(self.manifest,self.store.directory/'gpu')
        return self._gpu
    def gpu_start(self,cancel_event=None):
        self.gpu.start(cancel_event);self.store.append('gpu_started',dict(provenance=self.gpu.meta));return dict(self.gpu.meta)
    def gpu_stop(self):
        if self._gpu:self._gpu.close()
        self.store.append('gpu_stopped',{});return dict(state='not loaded')
    def status(self):
        jobs=[]
        for job in self.store.jobs():
            value={k:v for k,v in job.items() if k!='result'};result=job.get('result')
            value['result']=dict(id=result['id'],kind=result['kind']) if isinstance(result,dict) and 'id' in result and 'kind' in result else None;jobs.append(value)
        return dict(audit=self.store.verify(),gpu=dict(self._gpu.meta) if self._gpu else dict(state='not loaded'),snapshots=self.store.count('snapshot'),analyses=self.store.count('analysis'),operator_policy=self.policy_control(),jobs=jobs,jobs_list_limit=100,limits=dict(nodes=128,edges=512,file_bytes=1048576),state_directory=str(self.store.directory))
    def capabilities(self):
        import inspect
        from .jobs import operation_mapping
        operations=[]
        for name,method in sorted(operation_mapping(self).items()):
            signature=inspect.signature(method);parameters=[];evaluation_context=False
            for parameter in signature.parameters.values():
                if parameter.kind==inspect.Parameter.VAR_KEYWORD:evaluation_context=True;continue
                if parameter.name=='cancel_event':continue
                field=dict(name=parameter.name,required=parameter.default is inspect.Parameter.empty)
                if parameter.default is not inspect.Parameter.empty:field['default']=parameter.default
                parameters.append(field)
            operations.append(dict(operation=name,parameters=parameters,evaluation_context=['at','approvals','context'] if evaluation_context else []))
        return dict(protocol='trustgraph-local-v1',operations=operations,operation_count=len(operations),coverage='Derived from the actual registered task methods. Internal cancellation parameters and what-if removal filters are not public evaluation inputs.')
    def ingest(self,path=None,raw=None,filename=None):
        if path is not None:
            raw=read_file(path);filename=Path(path).name
        if not isinstance(raw,bytes) or not isinstance(filename,str):raise Error('INPUT','Provide an actual topology file')
        graph=model.topology(model.parse(raw,filename));source=dict(filename=clean_text(filename,'Filename',160),bytes=len(raw),**source_digests(raw))
        return self.store.put('snapshot',dict(topology=graph,source=source,origin='file'),raw)
    def snapshot(self,identifier):
        result=self.store.get(identifier,'snapshot');p=result['payload'];parent=p.get('parent')
        for key,kind in [('external_evidence','external_evidence'),('input_record','topology_table_input')]:
            if p.get(key) and self.store.get(p[key],kind)['sha256']!=p[key+'_sha256']:raise Error('REFERENCE','Snapshot import provenance differs')
        if parent:
            source=self.store.get(parent,'snapshot');plan=self.store.get(p['plan'])
            if plan['payload']['snapshot']!=parent or plan['payload']['snapshot_sha256']!=source['sha256']:raise Error('LINEAGE','Derived snapshot does not match its actual source plan')
        return result
    def snapshots(self):
        return [dict(id=r['id'],name=r['payload']['topology']['name'],created=r['created'],nodes=len(r['payload']['topology']['nodes']),edges=len(r['payload']['topology']['edges']),sha256=r['sha256'],origin=r['payload']['origin']) for r in self.store.list('snapshot')]
    @serialized
    def records(self,kind=None,snapshot=None,after=0,limit=50,watermark=None):
        model.integer(after,0,9223372036854775807,'Record cursor');model.integer(limit,1,100,'Page size')
        if kind is not None:model.ident(kind)
        if snapshot is not None:self.snapshot(snapshot)
        with self.store.lock:
            self.store.verify()
            maximum=self.store.db.execute('SELECT COALESCE(MAX(rowid),0) FROM records').fetchone()[0]
            watermark=maximum if watermark is None else model.integer(watermark,0,maximum,'Captured record watermark')
            if after>watermark:raise Error('CURSOR','Cursor exceeds the captured record watermark')
            clauses=['rowid>?','rowid<=?'];parameters=[after,watermark]
            if kind is not None:clauses.append('kind=?');parameters.append(kind)
            if snapshot is not None:clauses.append("json_extract(body,'$.payload.snapshot')=?");parameters.append(snapshot)
            parameters.append(limit+1)
            selected=self.store.db.execute('SELECT rowid AS cursor,id FROM records WHERE '+' AND '.join(clauses)+' ORDER BY rowid LIMIT ?',parameters).fetchall()
            rows=[]
            for entry in selected[:limit]:
                record=self.store.get(entry['id']);payload=record['payload']
                rows.append(dict(cursor=entry['cursor'],id=record['id'],kind=record['kind'],created=record['created'],sha256=record['sha256'],receipt=record['receipt'],snapshot=payload.get('snapshot'),decision=payload.get('gate_decision',payload.get('decision')),title=payload.get('title')))
            return dict(records=rows,after=after,next_after=rows[-1]['cursor'] if rows else after,watermark=watermark,has_more=len(selected)>limit,limit=limit,kind=kind,snapshot=snapshot,
                coverage='Verified actual stored record headers in creation order, bounded to a captured append-only watermark. Snapshot filtering matches direct payload.snapshot bindings; it is not transitive ancestry search. No report body or generated summary is substituted.')
    @serialized
    def trace(self,snapshot,raw,filename,policy=None):
        from .traces import inspect
        return inspect(self,snapshot,raw,filename,policy)
    @serialized
    def revision_plan(self,snapshot,operations,policy=None,**ev):
        from .revisions import plan
        return plan(self,snapshot,operations,policy,**ev)
    def apply_revision(self,plan,expected_sha256):
        from .revisions import apply
        return apply(self,plan,expected_sha256)
    def source_check(self,snapshot,raw,filename):
        from .revisions import source_check
        return source_check(self,snapshot,raw,filename)
    def policy_control(self):
        from .controls import get
        return get(self)
    def set_policy(self,policy,expected_revision):
        from .controls import set_policy
        return set_policy(self,policy,expected_revision)
    def resolve_policy(self,supplied=None):
        from .controls import resolve
        return resolve(self,supplied)
    def graph(self,identifier,at=None,approvals=None,context=None,**extra):
        if extra:raise Error('EVALUATION','Only at, approvals and context are public evaluation inputs; use an explicit bound plan for what-if edge removals')
        ev=evaluation(at,approvals,context);snapshot=self.snapshot(identifier)
        return snapshot,Graph(snapshot['payload']['topology'],**ev),ev
    def query(self,snapshot,source,target,mode='authority',scope=None,all_paths=False,hops=8,limit=100,**ev):
        model.boolean(all_paths)
        _,graph,context=self.graph(snapshot,**ev)
        if scope is not None:clean_text(scope,'Scope',96)
        result=graph.paths(source,target,mode,hops,limit,scope=scope) if all_paths else dict(path=graph.shortest(source,target,mode,scope))
        return dict(result,snapshot=snapshot,evaluation=context,dominators=chokepoints(graph,source,target,mode,scope))
    def _review(self,snapshot,result,question,finding_key=None,cancel_event=None):
        if not isinstance(question,str):raise Error('QUESTION','Enter an actual question')
        clean_text(question.replace('\r',' ').replace('\n',' ').replace('\t',' '),'Question',2000)
        findings=result['findings']
        if finding_key:
            findings=[f for f in findings if f['key']==finding_key]
            if not findings:raise Error('FINDING','Unknown finding key')
            used=set(findings[0]['witness']['nodes']) if findings[0]['witness'] else set()
            edges=set(findings[0]['witness']['edges']) if findings[0]['witness'] else set()
            topology=snapshot['payload']['topology']
            selected=dict(name=topology['name'],nodes=[n for n in topology['nodes'] if n['id'] in used],edges=[e for e in topology['edges'] if e['id'] in edges],zones=topology['zones'])
        else:selected=snapshot['payload']['topology']
        evidence=dict(topology=selected,findings=findings,deterministic_decision=result['decision'],evaluation=result.get('evaluation'),coverage=result['coverage'])
        return self.gpu.review(evidence,question,cancel_event)
    @serialized
    def analysis(self,snapshot,policy=None,review=False,question='Explain the actual dangerous paths and the least-privilege ways to remove them.',finding_key=None,cancel_event=None,**ev):
        model.boolean(review)
        started=time.perf_counter();control=self.policy_control();p=self.resolve_policy(policy);stored,g,context=self.graph(snapshot,**ev);result=analyze(g,p)
        result.update(snapshot=snapshot,snapshot_sha256=stored['sha256'],policy=p,policy_sha256=sha(p),operator_control=control,evaluation=context,algorithm_ms=round((time.perf_counter()-started)*1000,3))
        for f in result['findings']:f['id']=uid()
        if review or p['require_gpu']:
            result.update(question=question,finding_key=finding_key);result['review']=self._review(stored,result,question,finding_key,cancel_event)
        review_result=result.get('review',{})
        result['gate_decision']='BLOCK' if result['decision']=='BLOCK' or review_result.get('answer',{}).get('recommendation')=='BLOCK' or p['require_gpu'] and review_result.get('status')!='AVAILABLE' else 'PASS'
        result['total_ms']=round((time.perf_counter()-started)*1000,3)
        if cancel_event is not None and cancel_event.is_set():raise Error('CANCELLED','Analysis cancelled; no report was committed')
        return self.store.put('analysis',result)
    def report(self,identifier,kind=None):
        record=self.store.get(identifier,kind);p=record['payload']
        for key in ['snapshot','baseline','candidate']:
            if key in p:self.snapshot(p[key])
        for key in ['analysis','baseline_analysis','candidate_analysis']:
            if p.get(key):self.store.get(p[key],'analysis')
        for key in ['contract','source_report']:
            if p.get(key):
                dependency=self.store.get(p[key])
                if key=='contract' and dependency['kind']!='graph_contract':raise Error('REFERENCE','Contract reference has an invalid record type')
                if p.get(key+'_sha256') and dependency['sha256']!=p[key+'_sha256']:raise Error('REFERENCE','Source report digest differs')
                if dependency['payload'].get('snapshot'):self.snapshot(dependency['payload']['snapshot'])
        for source in p.get('sources',[]):
            if self.snapshot(source['id'])['sha256']!=source['sha256']:raise Error('REFERENCE','Composition source digest differs')
        for reference in p.get('reports',[]):
            source=self.store.get(reference)
            if source['payload'].get('snapshot'):self.snapshot(source['payload']['snapshot'])
        return record
    @serialized
    def cut(self,snapshot,source,target,mode='authority',protected=None,policy=None,**ev):
        stored,g,context=self.graph(snapshot,**ev);p=self.resolve_policy(policy)
        solution=preserving_cut(g,source,target,mode,p['required_paths'],protected or []) if p['required_paths'] else minimum_cut(g,source,target,mode,protected or [])
        result=dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],source=source,target=target,mode=mode,evaluation=context,policy=p,solution=solution)
        if solution['feasible']:
            remaining=Graph(g.topology,**context,removed=solution['edges']);broken=[]
            for a,b in p['required_paths']:
                if a not in g.nodes or b not in g.nodes or remaining.shortest(a,b) is None:broken.append([a,b])
            result.update(required_paths_preserved=not broken,broken_required_paths=broken,applicable=not broken and solution.get('complete',True))
        else:result['applicable']=False
        return self.store.put('cut',result)
    @serialized
    def removal_plan(self,snapshot,edges,policy=None,**ev):
        if not isinstance(edges,list) or len(edges)>64 or len(set(edges))!=len(edges):raise Error('PLAN','Choose at most 64 distinct edge IDs')
        stored,g,context=self.graph(snapshot,**ev);p=self.resolve_policy(policy)
        unknown=set(edges)-set(g.edges)
        if unknown or any(not g.edges[e]['revocable'] for e in edges):raise Error('PLAN','Only active revocable edges may be removed')
        before=analyze(g,p);after_graph=Graph(g.topology,**context,removed=edges);after=analyze(after_graph,p)
        broken=[[a,b] for a,b in p['required_paths'] if a not in after_graph.nodes or b not in after_graph.nodes or after_graph.shortest(a,b) is None]
        result=dict(snapshot=snapshot,snapshot_sha256=stored['sha256'],edges=sorted(edges),policy=p,operator_control_sha256=self.policy_control()['sha256'],evaluation=context,before=before,after=after,eliminated=sorted({f['key'] for f in before['findings']}-{f['key'] for f in after['findings']}),introduced=sorted({f['key'] for f in after['findings']}-{f['key'] for f in before['findings']}),broken_required_paths=broken,applicable=not broken)
        result['plan_sha256']=sha(result)
        return self.store.put('removal_plan',result)
    def apply_removal(self,plan,expected_sha256):
        with self.lock:
            record=self.report(plan,'removal_plan');p=record['payload']
            if p['plan_sha256']!=expected_sha256:raise Error('STALE_PLAN','Removal plan digest differs')
            if p['operator_control_sha256']!=self.policy_control()['sha256']:raise Error('STALE_POLICY','Operator policy changed after this removal plan')
            if not p['applicable']:raise Error('REQUIRED_PATH','Removal would break a required operational path')
            stored=self.snapshot(p['snapshot'])
            if stored['sha256']!=p['snapshot_sha256']:raise Error('STALE_PLAN','Plan snapshot changed')
            topology=copy.deepcopy(stored['payload']['topology']);topology['edges']=[e for e in topology['edges'] if e['id'] not in p['edges']]
            return self.store.put('snapshot',dict(topology=model.topology(topology),source=None,origin='edge_removal',parent=p['snapshot'],plan=plan,removed=p['edges']))
    @serialized
    def diff(self,baseline,candidate,policy=None,cancel_event=None,**ev):
        p=self.resolve_policy(policy);context=evaluation(**ev);a=self.snapshot(baseline);b=self.snapshot(candidate)
        ar=self.analysis(baseline,p,cancel_event=cancel_event,**context);br=self.analysis(candidate,p,cancel_event=cancel_event,**context);old=ar['payload'];new=br['payload'];changes={}
        for key in ['zones','nodes','edges']:
            left={x['id']:x for x in a['payload']['topology'][key]};right={x['id']:x for x in b['payload']['topology'][key]}
            changes[key]=dict(added=sorted(right.keys()-left.keys()),removed=sorted(left.keys()-right.keys()),changed=sorted(k for k in left.keys()&right.keys() if left[k]!=right[k]))
        old_findings={f['key']:f for f in old['findings']};new_findings={f['key']:f for f in new['findings']}
        regressions=[f for key,f in new_findings.items() if key not in old_findings or SEVERITY[f['severity']]>SEVERITY[old_findings[key]['severity']]]
        # Also identify newly introduced routes for an already-dangerous source/sink pair.
        g=Graph(b['payload']['topology'],**context);introduced=set(changes['edges']['added']+changes['edges']['changed']);routes=[]
        old_active={e['id'] for e in Graph(a['payload']['topology'],**context).edges.values()};introduced|=set(g.edges)-old_active
        for f in new['findings']:
            w=f['witness']
            if not w or not introduced:continue
            path=new_route(g,w['nodes'][0],w['nodes'][-1],w['mode'],introduced)
            if path:routes.append(dict(finding_key=f['key'],severity=f['severity'],witness=path))
        block=any(SEVERITY[f['severity']]>=SEVERITY[p['block_severity']] for f in regressions+routes)
        result=dict(baseline=baseline,candidate=candidate,baseline_analysis=ar['id'],candidate_analysis=br['id'],evaluation=context,policy=p,changes=changes,new_findings=regressions,resolved_findings=sorted(old_findings.keys()-new_findings.keys()),new_routes=routes,decision='BLOCK' if block else 'PASS',candidate_decision=new['gate_decision'],coverage='Compares exact active reachability risk keys and new-edge witness walks at the SAME evaluation context; not exhaustive enumeration of all simple paths.')
        if p['require_gpu'] and (old['gate_decision']=='BLOCK' or new['gate_decision']=='BLOCK') and (old.get('review',{}).get('status')!='AVAILABLE' or new.get('review',{}).get('status')!='AVAILABLE'):result['decision']='BLOCK'
        return self.store.put('diff',result)
    @serialized
    def authorize(self,snapshot,source,target,scope,policy=None,review=False,cancel_event=None,**ev):
        clean_text(scope,'Requested scope',96)
        if scope=='*':raise Error('SCOPE','Request one concrete scope, not a wildcard')
        stored,g,context=self.graph(snapshot,**ev);p=self.resolve_policy(policy)
        if source not in g.nodes or target not in g.nodes:raise Error('NODE','Unknown identity or target')
        report=self.analysis(snapshot,p,review=review,cancel_event=cancel_event,**context);result=report['payload'];reasons=[]
        if g.nodes[source]['kind'] not in model.ACTORS:reasons.append('Source is not an agent, identity or role')
        if scope not in g.nodes[source]['scopes'] and '*' not in g.nodes[source]['scopes']:reasons.append('Source does not declare the requested scope')
        if scope not in g.nodes[target]['scopes'] and '*' not in g.nodes[target]['scopes']:reasons.append('Target does not declare the requested scope')
        if scope in p['denied_scopes']:reasons.append('Policy denies the requested scope')
        path=g.shortest(source,target,scope=scope)
        if not path or path['hops']==0:reasons.append('No active scope-carrying authority route')
        if result['gate_decision']=='BLOCK':reasons.append('Graph or required GPU review gate blocks this topology')
        value=dict(snapshot=snapshot,analysis=report['id'],source=source,target=target,scope=scope,evaluation=context,decision='DENY' if reasons else 'ALLOW',reasons=reasons,witness=path,coverage='A local modeled-graph authorization check. ALLOW is not remote tool execution or a reusable authorization token; call the gate again before every integrated action.')
        return self.store.put('authorization',value)
    def export(self,identifier,format='json'):
        r=self.report(identifier);p=r['payload']
        if format=='json':return ((canonical(r) if r['kind']=='evidence_bundle' else json.dumps(r,indent=2,ensure_ascii=True))+'\n').encode(),'application/json'
        if format=='csv':
            rows=p.get('findings',[]);out=io.StringIO(newline='');writer=csv.writer(out);writer.writerow(['key','kind','severity','source','target','hops','edge_ids'])
            def cell(v):
                v=str(v);return "'"+v if v.startswith(('=','+','-','@','\t','\r')) else v
            for f in rows:
                w=f.get('witness') or {};nodes=w.get('nodes',[]);writer.writerow([cell(x) for x in [f['key'],f['kind'],f['severity'],nodes[0] if nodes else '',nodes[-1] if nodes else '',w.get('hops',''),';'.join(w.get('edges',[]))]])
            return out.getvalue().encode(),'text/csv'
        if format=='graphml':
            if r['kind']!='snapshot':raise Error('EXPORT','GraphML requires a snapshot')
            ns='http://graphml.graphdrawing.org/xmlns';ET.register_namespace('',ns);root=ET.Element('{'+ns+'}graphml')
            for k,domain in [('kind','all'),('zone','node'),('label','node'),('scopes','all')]:ET.SubElement(root,'{'+ns+'}key',{'id':k,'for':domain,'attr.name':k,'attr.type':'string'})
            for k,domain in [('node-properties','node'),('edge-properties','edge'),('graph-metadata','graph')]:ET.SubElement(root,'{'+ns+'}key',{'id':k,'for':domain,'attr.name':k,'attr.type':'string'})
            graph=ET.SubElement(root,'{'+ns+'}graph',{'id':r['id'],'edgedefault':'directed'})
            ET.SubElement(graph,'{'+ns+'}data',{'key':'graph-metadata'}).text=canonical({k:v for k,v in p['topology'].items() if k not in {'nodes','edges'}})
            for n in p['topology']['nodes']:
                element=ET.SubElement(graph,'{'+ns+'}node',{'id':'n.'+n['id']})
                for k in ['kind','zone','label','scopes']:ET.SubElement(element,'{'+ns+'}data',{'key':k}).text=canonical(n[k]) if isinstance(n[k],list) else n[k]
                ET.SubElement(element,'{'+ns+'}data',{'key':'node-properties'}).text=canonical(n)
            for e in p['topology']['edges']:
                element=ET.SubElement(graph,'{'+ns+'}edge',dict(id='e.'+e['id'],source='n.'+e['source'],target='n.'+e['target']))
                for k in ['kind','scopes']:ET.SubElement(element,'{'+ns+'}data',{'key':k}).text=canonical(e[k]) if isinstance(e[k],list) else e[k]
                ET.SubElement(element,'{'+ns+'}data',{'key':'edge-properties'}).text=canonical(e)
            return ET.tostring(root,encoding='utf-8',xml_declaration=True),'application/graphml+xml'
        raise Error('EXPORT','Choose json, csv or graphml')

def new_route(graph,source,target,mode,introduced):
    adjacency=graph.adjacency(mode);start=(source,False);todo=deque([start]);previous={start:None};end=None
    while todo:
        state=todo.popleft();node,changed=state
        if node==target and changed:end=state;break
        for arc in adjacency[node]:
            dest=(arc['target'],changed or arc['edge'] in introduced)
            if dest not in previous:previous[dest]=(state,arc);todo.append(dest)
    if end is None:return None
    arcs=[]
    while previous[end] is not None:
        end,arc=previous[end];arcs.append(arc)
    return graph.witness(source,list(reversed(arcs)),mode)
