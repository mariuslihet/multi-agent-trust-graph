"""Core workflow action surface. No dashboard state or generated business data."""
import base64
from functools import wraps
from . import assessments,containment,access_workflows,causal,evidence,resilience,investigation
from .common import Error,sha
from .workflow_support import apply_snapshot,binding,check,commit,source_blocks_review,report_findings
from .graph import analyze
from .advanced import AdvancedWorkflows,ADVANCED_OPERATIONS

OPERATIONS={
    'temporal-sweep':'temporal_sweep','scenario-matrix':'scenario_matrix',
    'contract-create':'contract_create','contract-run':'contract_run','policy-compare':'policy_compare',
    'containment-plan':'containment_plan','attenuation-plan':'attenuation_plan','quarantine-plan':'quarantine_plan',
    'failure-impact':'failure_impact','composition-plan':'composition_plan','workflow-apply':'workflow_apply',
    'access-batch':'access_batch','usage-inventory':'usage_inventory','causal-trace':'causal_trace','review-report':'review_report',
    'evidence-bundle':'evidence_bundle','bundle-check':'bundle_check','resilience-audit':'resilience_audit',
    'route-diagnose':'route_diagnose','edge-impact':'edge_impact','scope-diff':'scope_diff',
    'operator-plan':'operator_plan','operator-apply':'operator_apply',
}
OPERATIONS.update(ADVANCED_OPERATIONS)
PLAN_KINDS={'containment_plan','attenuation_plan','quarantine_plan','composition_plan','merge_plan','lifetime_plan','control_plan','subgraph_plan','hardening_plan','source_refresh_plan','node_containment_plan'}

def locked(fn):
    @wraps(fn)
    def run(self,*args,**kwargs):
        with self.lock:
            check(kwargs.get('cancel_event'));return fn(self,*args,**kwargs)
    return run

class ExtendedWorkflows(AdvancedWorkflows):
    @locked
    def operator_plan(self,snapshot,candidate_policy,cancel_event=None,**ev):return assessments.operator_plan(self,snapshot,candidate_policy,cancel_event,**ev)
    @locked
    def operator_apply(self,plan,expected_sha256,cancel_event=None):
        record=self.report(plan,'operator_policy_plan');p=record['payload'];control=self.policy_control()
        if p['plan_sha256']!=expected_sha256:raise Error('STALE_PLAN','Exact policy replacement plan digest is required')
        if control['sha256']!=p['operator_control_sha256'] or self.snapshot(p['snapshot'])['sha256']!=p['snapshot_sha256']:raise Error('STALE_POLICY','Operator policy or source changed after planning')
        check(cancel_event);return self.set_policy(p['candidate_policy'],p['expected_revision'])
    @locked
    def route_diagnose(self,snapshot,source,target,mode='authority',scope=None,policy=None,cancel_event=None,**ev):return investigation.diagnose(self,snapshot,source,target,mode,scope,policy,cancel_event,**ev)
    @locked
    def edge_impact(self,snapshot,routes,policy=None,cancel_event=None,**ev):return investigation.edge_impact(self,snapshot,routes,policy,cancel_event,**ev)
    @locked
    def scope_diff(self,baseline,candidate,scopes=None,policy=None,cancel_event=None,**ev):return investigation.scope_diff(self,baseline,candidate,scopes,policy,cancel_event,**ev)
    @locked
    def evidence_bundle(self,records,cancel_event=None):return evidence.create(self,records,cancel_event)
    @locked
    def bundle_check(self,bundle,expected_head=None,cancel_event=None):
        check(cancel_event);return evidence.verify(self.report(bundle,'evidence_bundle'),expected_head)
    @locked
    def resilience_audit(self,snapshot,routes,minimum_paths=2,policy=None,cancel_event=None,**ev):return resilience.audit(self,snapshot,routes,minimum_paths,policy,cancel_event,**ev)
    @locked
    def temporal_sweep(self,snapshot,start,end,approvals=None,context=None,policy=None,cancel_event=None):return assessments.sweep(self,snapshot,start,end,approvals,context,policy,cancel_event)
    @locked
    def scenario_matrix(self,snapshot,cases,policy=None,cancel_event=None,**ev):return assessments.scenarios(self,snapshot,cases,policy,cancel_event,**ev)
    @locked
    def contract_create(self,snapshot,spec,title,cancel_event=None):
        check(cancel_event);return assessments.create_contract(self,snapshot,spec,title)
    @locked
    def contract_run(self,snapshot,contract,policy=None,review=False,cancel_event=None,**ev):return assessments.run_contract(self,snapshot,contract,policy,review,cancel_event,**ev)
    @locked
    def policy_compare(self,snapshot,baseline_policy,candidate_policy,cancel_event=None,**ev):return assessments.compare_policies(self,snapshot,baseline_policy,candidate_policy,cancel_event,**ev)
    @locked
    def containment_plan(self,snapshot,routes,protected=None,required=None,policy=None,cancel_event=None,**ev):return containment.plan(self,snapshot,routes,protected,required,policy,cancel_event,**ev)
    @locked
    def attenuation_plan(self,snapshot,changes,required=None,policy=None,cancel_event=None,**ev):return containment.attenuation(self,snapshot,changes,required,policy,cancel_event,**ev)
    @locked
    def quarantine_plan(self,snapshot,nodes,required=None,policy=None,cancel_event=None,**ev):return containment.quarantine(self,snapshot,nodes,required,policy,cancel_event,**ev)
    @locked
    def failure_impact(self,snapshot,nodes,policy=None,cancel_event=None,**ev):return containment.impact(self,snapshot,nodes,policy,cancel_event,**ev)
    @locked
    def composition_plan(self,snapshots,name,resolutions=None,policy=None,cancel_event=None,**ev):return containment.compose(self,snapshots,name,resolutions,policy,cancel_event,**ev)
    @locked
    def workflow_apply(self,plan,expected_sha256,cancel_event=None):
        record=self.report(plan)
        if record['kind'] not in PLAN_KINDS:raise Error('PLAN','This is not a publishable core workflow plan')
        check(cancel_event);return apply_snapshot(self,plan,expected_sha256,record['kind'])
    @locked
    def access_batch(self,snapshot,requests,policy=None,review=False,cancel_event=None,**ev):return access_workflows.batch(self,snapshot,requests,policy,review,cancel_event,**ev)
    @locked
    def usage_inventory(self,snapshot,reports,cancel_event=None):return access_workflows.usage(self,snapshot,reports,cancel_event)
    @locked
    def causal_trace(self,snapshot,content_base64,filename,policy=None,cancel_event=None):
        if not isinstance(content_base64,str) or len(content_base64)>1398110:raise Error('TRACE','Provide up to 1 MiB of base64-encoded actual file bytes')
        try:raw=base64.b64decode(content_base64,validate=True)
        except ValueError:raise Error('TRACE','Invalid file byte encoding')
        return causal.inspect(self,snapshot,raw,filename,policy,cancel_event)
    @locked
    def review_report(self,report,question,cancel_event=None):
        record=self.report(report);p=record['payload']
        if 'snapshot' not in p:raise Error('REVIEW','Report does not bind an actual source snapshot')
        stored,g,policy,base=binding(self,p['snapshot'],p.get('policy'),**p.get('evaluation',{}));observed=analyze(g,policy)
        from .common import clean_text
        if not isinstance(question,str):raise Error('QUESTION','Enter an actual bounded question')
        clean_text(question.replace('\n',' ').replace('\r',' ').replace('\t',' '),'Question',2000)
        findings={f['key']:f for f in [*observed['findings'],*report_findings(p)]}
        evidence=dict(topology=stored['payload']['topology'],findings=[findings[k] for k in sorted(findings)],actual_report=record,deterministic_decision=observed['decision'],coverage='Verified source-report observations plus exact current-context graph observations. Source before/after fields retain their own meaning; no action authorization may be inferred.')
        review=self.gpu.review(evidence,question,cancel_event);blocked=source_blocks_review(p) or observed['decision']=='BLOCK' or review.get('answer',{}).get('recommendation')=='BLOCK' or review['status']!='AVAILABLE'
        return commit(self,'workflow_review',dict(base,source_report=report,source_report_sha256=record['sha256'],question=question,review=review,decision='BLOCK' if blocked else 'PASS',coverage='Actual local GPU interpretation; cannot relax source-report failures or graph policy. Missing review is explicit and blocked.'),cancel_event)
