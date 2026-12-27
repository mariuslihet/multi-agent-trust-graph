"""Full graph/model policy gating of actual stored handoff observations."""
from . import model
from .common import Error, sha
from .graph import Graph
from .temporal_access import access_rows
from .trace_investigation import replay
from .workflow_support import check, commit


def audit(app, report, policy=None, review=False, cancel_event=None):
    model.boolean(review)
    source = app.report(report)
    if source['kind'] not in {'trace', 'causal_trace'}:
        raise Error('TRACE_GATE', 'Choose an actual trace or causal trace report')
    snapshot = app.snapshot(source['payload']['snapshot'])
    effective = app.resolve_policy(policy); control = app.policy_control()
    contexts = {}
    for event in source['payload']['events']:
        contexts.setdefault(sha(event['evaluation']), event['evaluation'])
    if len(contexts) > 16:
        raise Error('TRACE_GATE_LIMIT', 'Full-policy gating supports at most 16 distinct exact event contexts; select a smaller actual trace')
    # Recheck original local edge/causal controls against the same effective policy.
    materialized = replay(app, report, snapshot['id'], effective, cancel_event)
    local = app.report(materialized['payload']['replayed_report'])
    analyses, graphs, context_rows = {}, {}, []
    for key, context in contexts.items():
        check(cancel_event)
        analysis = app.analysis(snapshot['id'], effective, review=review, cancel_event=cancel_event, **context)
        analyses[key] = analysis
        graphs[key] = Graph(snapshot['payload']['topology'], **context)
        context_rows.append(dict(evaluation=context, analysis=analysis['id'], analysis_sha256=analysis['sha256'], graph_gate=analysis['payload']['gate_decision']))
    rows, indexed, witness_arcs = [], {}, 0
    for event in local['payload']['events']:
        check(cancel_event); key = sha(event['evaluation'])
        request = {name: event[name] for name in ['id', 'source', 'target', 'scope']}
        if event['scope'] == '*':
            decision = dict(request, decision='DENY', reasons=['CONCRETE_SCOPE'], witness=None)
        else:
            decision = access_rows(graphs[key], effective, analyses[key]['payload']['gate_decision'], [request])[0]
        witness_arcs += decision['witness']['hops'] if decision['witness'] else 0
        if witness_arcs > 50000:
            raise Error('TRACE_GATE_LIMIT', 'Full-policy event witnesses exceed 50,000 arcs')
        if event['decision'] == 'DENY':
            decision['decision'] = 'DENY'; decision['reasons'].append('LOCAL_TRACE_DENIAL')
        decision.update(time=event['time'], evaluation=event['evaluation'], edge=event['edge'], local_decision=event['decision'],
            local_reasons=event['reasons'], declared_outcome=event['declared_outcome'], analysis=analyses[key]['id'],
            session=event.get('session'), caused_by=event.get('caused_by'))
        rows.append(decision); indexed[event['id']] = decision
    done, visiting = set(), set()
    def propagate(identifier):
        check(cancel_event)
        if identifier in done:
            return
        row = indexed[identifier]
        if identifier in visiting:
            row['decision'] = 'DENY'; row['reasons'].append('CAUSAL_GATE_CYCLE'); return
        visiting.add(identifier); parent = indexed.get(row['caused_by'])
        if parent is not None:
            propagate(parent['id'])
            if parent['decision'] == 'DENY':
                row['decision'] = 'DENY'; row['reasons'].append('CAUSAL_PARENT_GATE')
        visiting.remove(identifier); done.add(identifier)
    if source['kind'] == 'causal_trace':
        for row in rows:
            propagate(row['id'])
    for row in rows:
        row['reasons'] = sorted(set(row['reasons']))
    return commit(app, 'trace_authorization', dict(snapshot=snapshot['id'], snapshot_sha256=snapshot['sha256'],
        source_report=report, source_report_sha256=source['sha256'], policy=effective, policy_sha256=sha(effective), operator_control_sha256=control['sha256'],
        reports=[materialized['id'], *[record['id'] for record in analyses.values()]], contexts=context_rows, events=rows,
        newly_blocked=[row['id'] for row in rows if row['local_decision'] == 'ALLOW' and row['decision'] == 'DENY'],
        decision='BLOCK' if any(row['decision'] == 'DENY' for row in rows) else 'PASS',
        coverage='Full effective graph/AI and concrete scoped-authorization checks at each exact recorded context, plus freshly checked local edge/causal conditions. Denied causal parents propagate across contexts. At most 16 distinct contexts and 50,000 witness arcs. This is retrospective modeled authorization, not authenticated execution, live interception or a reusable grant.'), cancel_event)
