import json,time,urllib.request,urllib.error
from urllib.parse import urlencode
from .common import Error,canonical

class Client:
    def __init__(self,port=8791,timeout=300):
        if type(port)is not int or not 1<=port<=65535:raise Error('PORT','Invalid local port')
        self.base='http://127.0.0.1:'+str(port);self.timeout=timeout;self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));self.token='';self.token=self.request('/api/session')['token']
    def request(self,path,data=None):
        if not path.startswith('/api/'):raise Error('PATH','Only local app API routes are allowed')
        req=urllib.request.Request(self.base+path,data=canonical(data).encode() if data is not None else None,headers={'Content-Type':'application/json','X-Trust-Token':self.token})
        try:
            with self.opener.open(req,timeout=self.timeout) as response:return json.load(response)
        except urllib.error.HTTPError as error:
            body=json.loads(error.read(65536));raise Error(body.get('code','HTTP'),body.get('error','Request failed')) from error
    def get(self,route,**query):return self.request('/api/'+route+('?' + urlencode(query) if query else ''))
    def capabilities(self):return self.get('capabilities')
    def records(self,**filters):return self.get('records',**{key:value for key,value in filters.items() if value is not None})
    def task(self,operation,**data):
        if operation=='gpu-stop':return self.request('/api/gpu-stop',data)
        return self.wait_job(self.request('/api/task',dict(operation=operation,input=data)))
    def wait_job(self,job):
        end=time.monotonic()+self.timeout
        while time.monotonic()<end:
            job=self.get('job',id=job['id'])
            if job['status']=='DONE':return job['result']
            if job['status'] in {'FAILED','CANCELLED','INTERRUPTED'}:raise Error(job['error']['code'],job['error'].get('message','Task failed'))
            time.sleep(.2)
        raise Error('WAIT_TIMEOUT','Inspect actual job '+job['id']+' before submitting it again')
    def permit_issue(self,snapshot,request,**options):return self.task('permit-issue',snapshot=snapshot,request=request,**options)
    def permit_consume(self,permit,expected_sha256,request,**options):return self.task('permit-consume',permit=permit,expected_sha256=expected_sha256,request=request,**options)
    def permit_revoke(self,permit,expected_sha256,reason):return self.task('permit-revoke',permit=permit,expected_sha256=expected_sha256,reason=reason)
    def permit_status(self,permit):return self.task('permit-status',permit=permit)
    def permit_audit(self,permits):return self.task('permit-audit',permits=permits)
    def runbook_create(self,spec,title,**options):return self.task('runbook-create',spec=spec,title=title,**options)
    def runbook_run(self,book,**options):return self.task('runbook-run',book=book,**options)
    def runbook_resume(self,checkpoint,expected_sha256):return self.task('runbook-resume',checkpoint=checkpoint,expected_sha256=expected_sha256)
    def runbook_status(self,checkpoint):return self.task('runbook-status',checkpoint=checkpoint)
    def bundle_intake(self,raw,filename,expected_head=None):
        import base64
        return self.wait_job(self.request('/api/bundle-intake',dict(content_base64=base64.b64encode(raw).decode(),filename=filename,expected_head=expected_head)))
    def bundle_snapshots(self,external_evidence):return self.task('bundle-snapshots',external_evidence=external_evidence)
    def bundle_adopt(self,external_evidence,foreign_snapshot,expected_sha256):return self.task('bundle-adopt',external_evidence=external_evidence,foreign_snapshot=foreign_snapshot,expected_sha256=expected_sha256)
    def tables_export(self,snapshot):return self.task('tables-export',snapshot=snapshot)
    def tables_import(self,tables):return self.task('tables-import',tables=tables)
    def subgraph_plan(self,snapshot,nodes,**options):return self.task('subgraph-plan',snapshot=snapshot,nodes=nodes,**options)
    def edge_requirements_audit(self,snapshot,rules,**options):return self.task('edge-requirements-audit',snapshot=snapshot,rules=rules,**options)
    def capability_audit(self,snapshot,rules,**options):return self.task('capability-audit',snapshot=snapshot,rules=rules,**options)
    def finding_impact(self,analysis,changes):return self.task('finding-impact',analysis=analysis,changes=changes)
    def context_diff(self,snapshot,baseline,candidate,**options):return self.task('context-diff',snapshot=snapshot,baseline=baseline,candidate=candidate,**options)
    def hardening_compose(self,plans,**options):return self.task('hardening-compose',plans=plans,**options)
    def temporal_sweep(self,snapshot,start,end,**options):return self.task('temporal-sweep',snapshot=snapshot,start=start,end=end,**options)
    def scenario_matrix(self,snapshot,cases,**options):return self.task('scenario-matrix',snapshot=snapshot,cases=cases,**options)
    def contract_create(self,snapshot,spec,title):return self.task('contract-create',snapshot=snapshot,spec=spec,title=title)
    def contract_run(self,snapshot,contract,**options):return self.task('contract-run',snapshot=snapshot,contract=contract,**options)
    def containment_plan(self,snapshot,routes,**options):return self.task('containment-plan',snapshot=snapshot,routes=routes,**options)
    def attenuation_plan(self,snapshot,changes,**options):return self.task('attenuation-plan',snapshot=snapshot,changes=changes,**options)
    def quarantine_plan(self,snapshot,nodes,**options):return self.task('quarantine-plan',snapshot=snapshot,nodes=nodes,**options)
    def failure_impact(self,snapshot,nodes,**options):return self.task('failure-impact',snapshot=snapshot,nodes=nodes,**options)
    def composition_plan(self,snapshots,name,**options):return self.task('composition-plan',snapshots=snapshots,name=name,**options)
    def workflow_apply(self,plan,expected_sha256):return self.task('workflow-apply',plan=plan,expected_sha256=expected_sha256)
    def access_batch(self,snapshot,requests,**options):return self.task('access-batch',snapshot=snapshot,requests=requests,**options)
    def usage_inventory(self,snapshot,reports):return self.task('usage-inventory',snapshot=snapshot,reports=reports)
    def causal_trace(self,snapshot,raw,filename,**options):
        import base64
        return self.task('causal-trace',snapshot=snapshot,content_base64=base64.b64encode(raw).decode(),filename=filename,**options)
    def policy_compare(self,snapshot,baseline_policy,candidate_policy,**options):return self.task('policy-compare',snapshot=snapshot,baseline_policy=baseline_policy,candidate_policy=candidate_policy,**options)
    def review_report(self,report,question):return self.task('review-report',report=report,question=question)
    def evidence_bundle(self,records):return self.task('evidence-bundle',records=records)
    def bundle_check(self,bundle,expected_head=None):return self.task('bundle-check',bundle=bundle,expected_head=expected_head)
    def resilience_audit(self,snapshot,routes,**options):return self.task('resilience-audit',snapshot=snapshot,routes=routes,**options)
    def route_diagnose(self,snapshot,source,target,**options):return self.task('route-diagnose',snapshot=snapshot,source=source,target=target,**options)
    def edge_impact(self,snapshot,routes,**options):return self.task('edge-impact',snapshot=snapshot,routes=routes,**options)
    def scope_diff(self,baseline,candidate,**options):return self.task('scope-diff',baseline=baseline,candidate=candidate,**options)
    def operator_plan(self,snapshot,candidate_policy,**options):return self.task('operator-plan',snapshot=snapshot,candidate_policy=candidate_policy,**options)
    def operator_apply(self,plan,expected_sha256):return self.task('operator-apply',plan=plan,expected_sha256=expected_sha256)
    def merge_plan(self,base_snapshot,left,right,name,**options):return self.task('merge-plan',base_snapshot=base_snapshot,left=left,right=right,name=name,**options)
    def lifetime_plan(self,snapshot,changes,**options):return self.task('lifetime-plan',snapshot=snapshot,changes=changes,**options)
    def access_diff(self,baseline,candidate,requests,**options):return self.task('access-diff',baseline=baseline,candidate=candidate,requests=requests,**options)
    def access_windows(self,snapshot,requests,start,end,**options):return self.task('access-windows',snapshot=snapshot,requests=requests,start=start,end=end,**options)
    def contract_suite(self,snapshots,contract,cases,**options):return self.task('contract-suite',snapshots=snapshots,contract=contract,cases=cases,**options)
    def finding_history(self,snapshots,**options):return self.task('finding-history',snapshots=snapshots,**options)
    def scc_audit(self,snapshot,**options):return self.task('scc-audit',snapshot=snapshot,**options)
    def zone_audit(self,snapshot,**options):return self.task('zone-audit',snapshot=snapshot,**options)
    def coalition_audit(self,snapshot,actors,scopes,**options):return self.task('coalition-audit',snapshot=snapshot,actors=actors,scopes=scopes,**options)
    def policy_lint(self,snapshot,**options):return self.task('policy-lint',snapshot=snapshot,**options)
    def policy_ablation(self,snapshot,controls,**options):return self.task('policy-ablation',snapshot=snapshot,controls=controls,**options)
    def boundary_audit(self,snapshot,boundaries,**options):return self.task('boundary-audit',snapshot=snapshot,boundaries=boundaries,**options)
    def trace_replay(self,report,candidate,**options):return self.task('trace-replay',report=report,candidate=candidate,**options)
    def trace_diff(self,baseline_report,candidate_report):return self.task('trace-diff',baseline_report=baseline_report,candidate_report=candidate_report)
    def session_audit(self,snapshot,reports,**options):return self.task('session-audit',snapshot=snapshot,reports=reports,**options)
    def lineage_audit(self,snapshot):return self.task('lineage-audit',snapshot=snapshot)
    def control_plan(self,snapshot,changes,**options):return self.task('control-plan',snapshot=snapshot,changes=changes,**options)
    def control_impact(self,snapshot,controls,**options):return self.task('control-impact',snapshot=snapshot,controls=controls,**options)
    def failure_sweep(self,snapshot,routes,failures,**options):return self.task('failure-sweep',snapshot=snapshot,routes=routes,failures=failures,**options)
    def analysis_verify(self,analysis):return self.task('analysis-verify',analysis=analysis)
    def trace_gate(self,report,**options):return self.task('trace-gate',report=report,**options)
