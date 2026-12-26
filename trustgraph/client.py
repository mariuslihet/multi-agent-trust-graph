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
    def task(self,operation,**data):
        if operation=='gpu-stop':return self.request('/api/gpu-stop',data)
        job=self.request('/api/task',dict(operation=operation,input=data));end=time.monotonic()+self.timeout
        while time.monotonic()<end:
            job=self.get('job',id=job['id'])
            if job['status']=='DONE':return job['result']
            if job['status'] in {'FAILED','CANCELLED','INTERRUPTED'}:raise Error(job['error']['code'],job['error'].get('message','Task failed'))
            time.sleep(.2)
        raise Error('WAIT_TIMEOUT','Inspect actual job '+job['id']+' before submitting it again')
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
