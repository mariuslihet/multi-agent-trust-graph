"""Named core actions for versioning, event requirements and exact containment."""
from functools import wraps
from . import references,event_contracts,revision_workflows,trust_budgets,plan_checks
from .workflow_support import check

LIFECYCLE_OPERATIONS={
    'reference-set':'reference_set','reference-retire':'reference_retire','reference-show':'reference_show','reference-list':'reference_list','reference-history':'reference_history',
    'reference-diff':'reference_diff','promotion-plan':'promotion_plan','promotion-apply':'promotion_apply','reference-assess':'reference_assess','reference-capture':'reference_capture','reference-drift':'reference_drift',
    'source-refresh-plan':'source_refresh_plan','event-contract-create':'event_contract_create','event-contract-run':'event_contract_run','event-contract-suite':'event_contract_suite',
    'trace-window':'trace_window','evidence-conflicts':'evidence_conflicts','event-timeline':'event_timeline','node-containment-plan':'node_containment_plan','plan-verify':'plan_verify','trust-budget-audit':'trust_budget_audit',
    'plan-access':'plan_access','plan-contract':'plan_contract','plan-scenarios':'plan_scenarios','plan-compare':'plan_compare',
}


def locked(method):
    @wraps(method)
    def run(self,*args,**kwargs):
        with self.lock:check(kwargs.get('cancel_event'));return method(self,*args,**kwargs)
    return run


class LifecycleWorkflows:
    @locked
    def plan_access(self,plan,requests,cancel_event=None):return plan_checks.access(self,plan,requests,cancel_event)
    @locked
    def plan_contract(self,plan,contract,cancel_event=None):return plan_checks.contract(self,plan,contract,cancel_event)
    @locked
    def plan_scenarios(self,plan,cases,cancel_event=None):return plan_checks.scenarios(self,plan,cases,cancel_event)
    @locked
    def plan_compare(self,left_plan,right_plan,cancel_event=None):return plan_checks.compare(self,left_plan,right_plan,cancel_event)
    @locked
    def reference_set(self,name,snapshot,expected_revision,cancel_event=None):return references.change(self,name,snapshot,expected_revision,cancel_event=cancel_event)
    @locked
    def reference_retire(self,name,expected_revision,reason,cancel_event=None):return references.change(self,name,None,expected_revision,'RETIRED',reason,cancel_event)
    @locked
    def reference_show(self,name,cancel_event=None):return references.current(self,name,False)
    @locked
    def reference_list(self,include_retired=False,cancel_event=None):return references.listing(self,include_retired,cancel_event)
    @locked
    def reference_history(self,name,cancel_event=None):return references.history(self,name,cancel_event)
    @locked
    def reference_diff(self,name,candidate,policy=None,review=False,cancel_event=None,**ev):return references.compare(self,name,candidate,policy,review,cancel_event,**ev)
    @locked
    def promotion_plan(self,name,candidate,expected_revision,policy=None,review=False,cancel_event=None,**ev):return references.promotion_plan(self,name,candidate,expected_revision,policy,review,cancel_event,**ev)
    @locked
    def promotion_apply(self,plan,expected_sha256,cancel_event=None):return references.promotion_apply(self,plan,expected_sha256,cancel_event)
    @locked
    def reference_assess(self,names,policy=None,review=False,cancel_event=None,**ev):return references.assess(self,names,policy,review,cancel_event,**ev)
    @locked
    def reference_capture(self,names,cancel_event=None):return references.capture(self,names,cancel_event)
    @locked
    def reference_drift(self,manifest,cancel_event=None):return references.drift(self,manifest,cancel_event)
    @locked
    def source_refresh_plan(self,snapshot,content_base64,filename,required=None,policy=None,cancel_event=None,**ev):return revision_workflows.refresh(self,snapshot,content_base64,filename,required,policy,cancel_event,**ev)
    @locked
    def event_contract_create(self,spec,title,cancel_event=None):return event_contracts.create(self,spec,title,cancel_event)
    @locked
    def event_contract_run(self,snapshot,event_contract,reports,cancel_event=None):return event_contracts.run(self,snapshot,event_contract,reports,cancel_event)
    @locked
    def event_contract_suite(self,event_contract,cases,cancel_event=None):return event_contracts.suite(self,event_contract,cases,cancel_event)
    @locked
    def trace_window(self,snapshot,reports,start,end,cancel_event=None):return event_contracts.window(self,snapshot,reports,start,end,cancel_event)
    @locked
    def evidence_conflicts(self,snapshot,reports,cancel_event=None):return event_contracts.conflicts(self,snapshot,reports,cancel_event)
    @locked
    def event_timeline(self,snapshot,reports,group_by='session',cancel_event=None):return event_contracts.timeline(self,snapshot,reports,group_by,cancel_event)
    @locked
    def node_containment_plan(self,snapshot,routes,candidates,max_nodes=4,protected=None,required=None,policy=None,cancel_event=None,**ev):return revision_workflows.node_containment(self,snapshot,routes,candidates,max_nodes,protected,required,policy,cancel_event,**ev)
    @locked
    def plan_verify(self,plan,cancel_event=None):return revision_workflows.verify_plan(self,plan,cancel_event)
    @locked
    def trust_budget_audit(self,snapshot,rules,policy=None,cancel_event=None,**ev):return trust_budgets.audit(self,snapshot,rules,policy,cancel_event,**ev)
