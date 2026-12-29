"""Operational engine actions: one-use receipts, resumable checks and real interchange."""
from functools import wraps
from . import permits as permit_workflows
from . import runbooks,interchange,governance,hardening
from .workflow_support import check
from .lifecycle import LifecycleWorkflows,LIFECYCLE_OPERATIONS

EXECUTION_OPERATIONS={
    'permit-issue':'permit_issue','permit-consume':'permit_consume','permit-revoke':'permit_revoke','permit-status':'permit_status','permit-audit':'permit_audit',
    'runbook-create':'runbook_create','runbook-run':'runbook_run','runbook-resume':'runbook_resume','runbook-status':'runbook_status',
    'bundle-intake':'bundle_intake','bundle-snapshots':'bundle_snapshots','bundle-adopt':'bundle_adopt',
    'tables-export':'tables_export','tables-import':'tables_import','subgraph-plan':'subgraph_plan',
    'edge-requirements-audit':'edge_requirements_audit','capability-audit':'capability_audit',
    'finding-impact':'finding_impact','context-diff':'context_diff','hardening-compose':'hardening_compose',
}
EXECUTION_OPERATIONS.update(LIFECYCLE_OPERATIONS)


def locked(method):
    @wraps(method)
    def call(self,*args,**kwargs):
        with self.lock:
            check(kwargs.get('cancel_event'));return method(self,*args,**kwargs)
    return call


class ExecutionWorkflows(LifecycleWorkflows):
    @locked
    def permit_issue(self,snapshot,request,ttl_seconds=60,policy=None,review=False,approvals=None,context=None,cancel_event=None):
        return permit_workflows.issue(self,snapshot,request,ttl_seconds,policy,review,approvals,context,cancel_event)
    @locked
    def permit_consume(self,permit,expected_sha256,request,review=False,approvals=None,context=None,cancel_event=None):
        return permit_workflows.consume(self,permit,expected_sha256,request,review,approvals,context,cancel_event)
    @locked
    def permit_revoke(self,permit,expected_sha256,reason,cancel_event=None):return permit_workflows.revoke(self,permit,expected_sha256,reason,cancel_event)
    @locked
    def permit_status(self,permit,cancel_event=None):return permit_workflows.status(self,permit,cancel_event)
    @locked
    def permit_audit(self,permits,cancel_event=None):return permit_workflows.audit(self,permits,cancel_event)
    @locked
    def runbook_create(self,spec,title,policy=None,cancel_event=None):return runbooks.create(self,spec,title,policy,cancel_event)
    @locked
    def runbook_run(self,book,review=False,cancel_event=None,**ev):return runbooks.run(self,book,review,cancel_event,**ev)
    @locked
    def runbook_resume(self,checkpoint,expected_sha256,cancel_event=None):return runbooks.resume(self,checkpoint,expected_sha256,cancel_event)
    @locked
    def runbook_status(self,checkpoint,cancel_event=None):return runbooks.status(self,checkpoint,cancel_event)
    @locked
    def bundle_intake(self,content_base64,filename,expected_head=None,cancel_event=None):return interchange.intake(self,content_base64,filename,expected_head,cancel_event)
    @locked
    def bundle_snapshots(self,external_evidence,cancel_event=None):return interchange.snapshots(self,external_evidence,cancel_event)
    @locked
    def bundle_adopt(self,external_evidence,foreign_snapshot,expected_sha256,cancel_event=None):return interchange.adopt(self,external_evidence,foreign_snapshot,expected_sha256,cancel_event)
    @locked
    def tables_export(self,snapshot,cancel_event=None):return interchange.export_tables(self,snapshot,cancel_event)
    @locked
    def tables_import(self,tables,cancel_event=None):return interchange.import_tables(self,tables,cancel_event)
    @locked
    def subgraph_plan(self,snapshot,nodes,hops=0,mode='authority',scope=None,required=None,policy=None,cancel_event=None,**ev):return hardening.subgraph(self,snapshot,nodes,hops,mode,scope,required,policy,cancel_event,**ev)
    @locked
    def edge_requirements_audit(self,snapshot,rules,policy=None,cancel_event=None,**ev):return governance.audit(self,snapshot,rules,'edge_requirements',policy,cancel_event,**ev)
    @locked
    def capability_audit(self,snapshot,rules,policy=None,cancel_event=None,**ev):return governance.audit(self,snapshot,rules,'capability_combinations',policy,cancel_event,**ev)
    @locked
    def finding_impact(self,analysis,changes,cancel_event=None):return hardening.finding_impact(self,analysis,changes,cancel_event)
    @locked
    def context_diff(self,snapshot,baseline,candidate,requests=None,policy=None,cancel_event=None):return hardening.context_diff(self,snapshot,baseline,candidate,requests,policy,cancel_event)
    @locked
    def hardening_compose(self,plans,required=None,cancel_event=None):return hardening.compose(self,plans,required,cancel_event)
