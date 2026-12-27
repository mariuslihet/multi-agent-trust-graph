"""Verified recorded-event comparison, explicit replay and cross-session evidence."""
import base64
from .common import Error, canonical, sha, source_digests
from .workflow_support import binding, check, commit
from .advanced_support import event_evidence


def trace_diff(app, baseline_report, candidate_report, cancel_event=None):
    before, after = app.report(baseline_report), app.report(candidate_report)
    if before['kind'] not in {'trace', 'causal_trace'} or after['kind'] not in {'trace', 'causal_trace'}:
        raise Error('TRACE_DIFF', 'Choose two actual trace/causal reports')
    if before['kind'] != after['kind']:
        raise Error('TRACE_DIFF', 'Compare reports of the same trace type')
    left = {r['id']: r for r in before['payload']['events']}
    right = {r['id']: r for r in after['payload']['events']}
    fields = ['time', 'edge', 'source', 'target', 'scope', 'evaluation', 'session', 'caused_by', 'declared_outcome', 'decision', 'reasons']
    changes = []
    for key in sorted(left.keys() & right.keys()):
        check(cancel_event)
        changed = [name for name in fields if left[key].get(name) != right[key].get(name)]
        if changed:
            changes.append(dict(event=key, fields=changed, before={k: left[key].get(k) for k in changed}, after={k: right[key].get(k) for k in changed}))
    return commit(app, 'trace_comparison', dict(snapshot=before['payload']['snapshot'], baseline_report=baseline_report, candidate_report=candidate_report,
        reports=[baseline_report, candidate_report], baseline_snapshot=before['payload']['snapshot'], candidate_snapshot=after['payload']['snapshot'],
        added=sorted(right.keys() - left.keys()), removed=sorted(left.keys() - right.keys()), changed=changes,
        policy_changed=before['payload']['policy'] != after['payload']['policy'],
        coverage='Exact supplied event-ID comparison, including context, policy decisions and reported outcomes. Missing events mean absent observations only; log order and filename changes do not invent event changes.'), cancel_event)


def replay(app, report, candidate, policy=None, cancel_event=None):
    source = app.report(report)
    if source['kind'] not in {'trace', 'causal_trace'}:
        raise Error('TRACE_REPLAY', 'Choose an actual trace or causal trace report')
    original = app.snapshot(source['payload']['snapshot']); target = app.snapshot(candidate)
    effective = app.resolve_policy(policy)
    rows = []
    for event in source['payload']['events']:
        check(cancel_event)
        row = {key: event[key] for key in ['id', 'time', 'edge', 'source', 'target', 'scope']}
        row.update(approvals=event['evaluation']['approvals'], context=event['evaluation']['context'], outcome=event['declared_outcome'])
        if source['kind'] == 'causal_trace':
            row.update(session=event['session'], caused_by=event['caused_by'])
        rows.append(row)
    raw = ('\n'.join(canonical(row) for row in rows) + '\n').encode()
    if len(raw) > 1048576:
        raise Error('TRACE_REPLAY_LIMIT', 'Materialized event projection exceeds the 1 MiB replay bound')
    if source['kind'] == 'trace':
        replayed = app.trace(candidate, raw, 'derived-replay.jsonl', effective)
    else:
        replayed = app.causal_trace(candidate, base64.b64encode(raw).decode(), 'derived-causal-replay.jsonl', effective, cancel_event)
    check(cancel_event)
    old = {r['id']: r for r in source['payload']['events']}; changed = []
    for event in replayed['payload']['events']:
        previous = old[event['id']]
        if event['decision'] != previous['decision'] or event['reasons'] != previous['reasons']:
            changed.append(dict(event=event['id'], before=previous['decision'], after=event['decision'], before_reasons=previous['reasons'], after_reasons=event['reasons']))
    return commit(app, 'trace_replay', dict(snapshot=candidate, snapshot_sha256=target['sha256'], source_report=report, source_report_sha256=source['sha256'],
        original_snapshot=original['id'], reports=[report, replayed['id']], policy=effective, operator_control_sha256=app.policy_control()['sha256'],
        materialized_events_sha256=sha(rows), materialized_source_sha256=source_digests(raw)['sha256'],
        original_policy_sha256=sha(source['payload']['policy']), policy_changed=source['payload']['policy']!=effective,
        replayed_report=replayed['id'], changed=changed, decision=replayed['payload']['decision'],
        coverage='Explicit what-if re-evaluation of verified stored event observations on the selected topology and effective current baseline, preserving original event times/approvals/context/outcomes. Derived replay bytes are NOT original uploaded log bytes. No action is executed or replayed against external systems.'), cancel_event)


def sessions(app, snapshot, reports, policy=None, cancel_event=None, **ev):
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    events, origins = event_evidence(app, snapshot, reports, cancel_event)
    if any(not row.get('session') for row in events.values()):
        raise Error('SESSION', 'Session analysis requires causal traces with explicit session IDs')
    actors, shared, session_rows = {}, {}, {}
    for identifier, event in sorted(events.items()):
        check(cancel_event); session = event['session']
        row = session_rows.setdefault(session, dict(session=session, events=0, computed_denied=0, actors=set(), resources=set()))
        row['events'] += 1; row['computed_denied'] += event['decision'] == 'DENY'
        for node in [event['source'], event['target']]:
            if node not in graph.nodes:
                continue
            kind = graph.nodes[node]['kind']
            if kind in {'agent', 'identity', 'role'}:
                actors.setdefault(node, {}).setdefault(session, []).append(identifier); row['actors'].add(node)
            elif kind == 'resource':
                shared.setdefault(node, {}).setdefault(session, []).append(identifier); row['resources'].add(node)
    for row in session_rows.values():
        row['actors'] = sorted(row['actors']); row['resources'] = sorted(row['resources'])
    source_checks=[dict(report=identifier,sha256=app.report(identifier)['sha256'],policy_sha256=sha(app.report(identifier)['payload']['policy'])) for identifier in reports]
    def reuse(indexed):
        return [dict(node=node, sessions=sorted(values), observations=[dict(session=s, events=sorted(set(values[s]))) for s in sorted(values)]) for node, values in sorted(indexed.items()) if len(values) > 1]
    return commit(app, 'session_audit', dict(base, reports=reports, unique_events=len(events), sessions=[session_rows[key] for key in sorted(session_rows)],
        source_checks=source_checks,event_sources=[dict(event=key,reports=sorted(set(origins[key]))) for key in sorted(origins)],
        reused_actors=reuse(actors), shared_resources=reuse(shared),
        coverage='Actual supplied session IDs and observed actor/resource reuse, including denied attempts. Computed decisions retain the referenced source policy checks, not the collection context or a fresh authorization. Shared configuration or observations do not prove cross-session information flow, retained memory, concurrent use or a runtime isolation failure.'), cancel_event)
