"""Explicit advanced core actions, all exposed through the durable task surface."""
from functools import wraps
from . import merge_workflows, structural_workflows, temporal_access, trace_investigation, policy_workflows, lineage, control_workflows
from .workflow_support import check
from . import trace_authorization
from .execution import ExecutionWorkflows,EXECUTION_OPERATIONS

ADVANCED_OPERATIONS = {
    'merge-plan': 'merge_plan', 'lifetime-plan': 'lifetime_plan',
    'access-diff': 'access_diff', 'access-windows': 'access_windows',
    'contract-suite': 'contract_suite', 'finding-history': 'finding_history',
    'scc-audit': 'scc_audit', 'zone-audit': 'zone_audit', 'coalition-audit': 'coalition_audit',
    'policy-lint': 'policy_lint', 'policy-ablation': 'policy_ablation', 'boundary-audit': 'boundary_audit',
    'trace-replay': 'trace_replay', 'trace-diff': 'trace_diff', 'session-audit': 'session_audit', 'lineage-audit': 'lineage_audit',
    'control-plan': 'control_plan', 'control-impact': 'control_impact', 'failure-sweep': 'failure_sweep', 'analysis-verify': 'analysis_verify',
    'trace-gate': 'trace_gate',
}
ADVANCED_OPERATIONS.update(EXECUTION_OPERATIONS)


def locked(method):
    @wraps(method)
    def run(self, *args, **kwargs):
        with self.lock:
            check(kwargs.get('cancel_event'))
            return method(self, *args, **kwargs)
    return run


class AdvancedWorkflows(ExecutionWorkflows):
    @locked
    def trace_gate(self, report, policy=None, review=False, cancel_event=None):
        return trace_authorization.audit(self, report, policy, review, cancel_event)
    @locked
    def control_plan(self, snapshot, changes, required=None, policy=None, cancel_event=None, **ev):
        return control_workflows.control_plan(self, snapshot, changes, required, policy, cancel_event, **ev)
    @locked
    def control_impact(self, snapshot, controls, policy=None, cancel_event=None, **ev):
        return control_workflows.control_impact(self, snapshot, controls, policy, cancel_event, **ev)
    @locked
    def failure_sweep(self, snapshot, routes, failures, max_failures=2, policy=None, cancel_event=None, **ev):
        return control_workflows.failure_sweep(self, snapshot, routes, failures, max_failures, policy, cancel_event, **ev)
    @locked
    def analysis_verify(self, analysis, cancel_event=None):
        return control_workflows.analysis_verify(self, analysis, cancel_event)
    @locked
    def merge_plan(self, base_snapshot, left, right, name, resolutions=None, policy=None, cancel_event=None, **ev):
        return merge_workflows.merge(self, base_snapshot, left, right, name, resolutions, policy, cancel_event, **ev)
    @locked
    def lifetime_plan(self, snapshot, changes, required=None, policy=None, cancel_event=None, **ev):
        return merge_workflows.lifetime(self, snapshot, changes, required, policy, cancel_event, **ev)
    @locked
    def access_diff(self, baseline, candidate, requests, policy=None, review=False, cancel_event=None, **ev):
        return temporal_access.access_diff(self, baseline, candidate, requests, policy, review, cancel_event, **ev)
    @locked
    def access_windows(self, snapshot, requests, start, end, approvals=None, context=None, policy=None, cancel_event=None):
        return temporal_access.access_windows(self, snapshot, requests, start, end, approvals, context, policy, cancel_event)
    @locked
    def contract_suite(self, snapshots, contract, cases, policy=None, review=False, cancel_event=None, **ev):
        return temporal_access.contract_suite(self, snapshots, contract, cases, policy, review, cancel_event, **ev)
    @locked
    def finding_history(self, snapshots, policy=None, cancel_event=None, **ev):
        return temporal_access.finding_history(self, snapshots, policy, cancel_event, **ev)
    @locked
    def scc_audit(self, snapshot, mode='authority', scope=None, policy=None, cancel_event=None, **ev):
        return structural_workflows.components(self, snapshot, mode, scope, policy, cancel_event, **ev)
    @locked
    def zone_audit(self, snapshot, mode='data', scope=None, policy=None, cancel_event=None, **ev):
        return structural_workflows.zones(self, snapshot, mode, scope, policy, cancel_event, **ev)
    @locked
    def coalition_audit(self, snapshot, actors, scopes, targets=None, max_members=4, policy=None, cancel_event=None, **ev):
        return structural_workflows.coalition(self, snapshot, actors, scopes, targets, max_members, policy, cancel_event, **ev)
    @locked
    def policy_lint(self, snapshot, policy=None, cancel_event=None, **ev):
        return policy_workflows.lint(self, snapshot, policy, cancel_event, **ev)
    @locked
    def policy_ablation(self, snapshot, controls, policy=None, cancel_event=None, **ev):
        return policy_workflows.ablation(self, snapshot, controls, policy, cancel_event, **ev)
    @locked
    def boundary_audit(self, snapshot, boundaries, policy=None, cancel_event=None, **ev):
        return policy_workflows.boundary_audit(self, snapshot, boundaries, policy, cancel_event, **ev)
    @locked
    def trace_replay(self, report, candidate, policy=None, cancel_event=None):
        return trace_investigation.replay(self, report, candidate, policy, cancel_event)
    @locked
    def trace_diff(self, baseline_report, candidate_report, cancel_event=None):
        return trace_investigation.trace_diff(self, baseline_report, candidate_report, cancel_event)
    @locked
    def session_audit(self, snapshot, reports, policy=None, cancel_event=None, **ev):
        return trace_investigation.sessions(self, snapshot, reports, policy, cancel_event, **ev)
    @locked
    def lineage_audit(self, snapshot, cancel_event=None):
        return lineage.audit(self, snapshot, cancel_event)
