"""Concrete permission regression, lifetime availability and repeated real contracts."""
from . import model
from .common import Error, sha, timestamp
from .graph import Graph, analyze
from .workflow_support import binding, bound, check, commit, summary
from .advanced_support import distinct_ids, intervals, requests


def access_rows(graph, policy, gate, values):
    rows = []
    for request in values:
        source, target, scope = request['source'], request['target'], request['scope']
        reasons, path = [], None
        if source not in graph.nodes or target not in graph.nodes:
            reasons.append('UNKNOWN_ENDPOINT')
        else:
            if graph.nodes[source]['kind'] not in model.ACTORS:
                reasons.append('SOURCE_KIND')
            for key, code in [(source, 'SOURCE_SCOPE'), (target, 'TARGET_SCOPE')]:
                if scope not in graph.nodes[key]['scopes'] and '*' not in graph.nodes[key]['scopes']:
                    reasons.append(code)
            path = graph.shortest(source, target, scope=scope)
            if path is None or path['hops'] == 0:
                reasons.append('NO_SCOPED_ROUTE')
        if scope in policy['denied_scopes']:
            reasons.append('POLICY_SCOPE')
        if gate == 'BLOCK':
            reasons.append('GRAPH_GATE')
        rows.append(dict(request, decision='DENY' if reasons else 'ALLOW', reasons=reasons, witness=path))
    return rows


def access_diff(app, baseline, candidate, values, policy=None, review=False, cancel_event=None, **ev):
    model.boolean(review)
    stored, left, effective, base = binding(app, baseline, policy, **ev)
    candidate_source = app.snapshot(candidate)
    right = Graph(candidate_source['payload']['topology'], **base['evaluation'])
    values = requests(left, values)
    old = app.analysis(baseline, effective, review=review, cancel_event=cancel_event, **base['evaluation'])
    check(cancel_event)
    new = app.analysis(candidate, effective, review=review, cancel_event=cancel_event, **base['evaluation'])
    before = access_rows(left, effective, old['payload']['gate_decision'], values)
    after = access_rows(right, effective, new['payload']['gate_decision'], values)
    changes = [dict(id=a['id'], before=a, after=b) for a, b in zip(before, after)]
    gained = [row['id'] for row in changes if row['before']['decision'] == 'DENY' and row['after']['decision'] == 'ALLOW']
    lost = [row['id'] for row in changes if row['before']['decision'] == 'ALLOW' and row['after']['decision'] == 'DENY']
    return commit(app, 'access_regression', dict(base, baseline=baseline, candidate=candidate,
        candidate_sha256=candidate_source['sha256'], baseline_analysis=old['id'], candidate_analysis=new['id'],
        requests=changes, newly_allowed=gained, newly_denied=lost, request_sha256=sha(values),
        decision='BLOCK' if gained or new['payload']['gate_decision'] == 'BLOCK' else 'PASS',
        coverage='Actual concrete requested-scope decisions under one captured context and effective policy. Missing candidate endpoints deny. Newly allowed access blocks this regression gate; lost access is reported separately. PASS is not a reusable grant.'), cancel_event)


def access_windows(app, snapshot, values, start, end, approvals=None, context=None, policy=None, cancel_event=None):
    stored, graph, effective, base = binding(app, snapshot, policy, at=start, approvals=approvals, context=context)
    values = requests(graph, values)
    windows, totals, arcs = [], {row['id']: dict(allowed_microseconds=0, denied_microseconds=0) for row in values}, 0
    transitions, previous = [], {}
    for left, right in intervals(graph.topology, start, end):
        check(cancel_event)
        active = Graph(graph.topology, **dict(base['evaluation'], at=left))
        result = analyze(active, effective)
        gate = summary(result, effective)
        rows = access_rows(active, effective, gate['decision'], values)
        elapsed = timestamp(right) - timestamp(left)
        micros = (elapsed.days * 86400 + elapsed.seconds) * 1000000 + elapsed.microseconds
        for row in rows:
            arcs += row['witness']['hops'] if row['witness'] else 0
            if arcs > 50000:
                raise Error('ACCESS_WINDOW_LIMIT', 'Access-window witnesses exceed 50,000 arcs; narrow requests or time range')
            totals[row['id']]['allowed_microseconds' if row['decision'] == 'ALLOW' else 'denied_microseconds'] += micros
            if previous.get(row['id']) != row['decision']:
                transitions.append(dict(at=left, request=row['id'], before=previous.get(row['id']), after=row['decision']))
            previous[row['id']] = row['decision']
        windows.append(dict(start=left, end=right, duration_microseconds=micros, requests=rows, graph_gate=gate))
    return commit(app, 'access_windows', dict(base, start=start, end=end, intervals=windows, transitions=transitions,
        request_totals=[dict(id=key, **totals[key]) for key in totals],
        decision='BLOCK' if any(row['denied_microseconds'] for row in totals.values()) else 'PASS',
        review_status='NOT_PERFORMED', coverage='Exact half-open configured activation intervals with fixed approval/context assertions. Full deterministic policy is checked in every interval; required unperformed AI review blocks. Durations describe modeled permission, not runtime uptime or execution.'), cancel_event)


def contract_suite(app, snapshots, contract, cases, policy=None, review=False, cancel_event=None, **ev):
    distinct_ids(snapshots, maximum=8); model.boolean(review); bound(cases)
    if not isinstance(cases, list) or not cases or len(cases) * len(snapshots) > 16:
        raise Error('CONTRACT_SUITE', 'Choose 1–16 snapshot/context combinations')
    stored, graph, effective, base = binding(app, snapshots[0], policy, **ev)
    app.report(contract, 'graph_contract')
    sources = [app.snapshot(identifier) for identifier in snapshots]
    normalized, names = [], set()
    from .app import evaluation
    for case in cases:
        model.fields(case, {'id'}, {'at', 'approvals', 'context'}); name = model.ident(case['id'])
        if name in names:
            raise Error('CONTRACT_SUITE', 'Duplicate context ID')
        names.add(name)
        normalized.append((name, evaluation(**{key: case.get(key, base['evaluation'][key]) for key in ['at', 'approvals', 'context']})))
    rows, reports = [], []
    for source in sources:
        for name, context in normalized:
            check(cancel_event)
            record = app.contract_run(source['id'], contract, effective, review=review, cancel_event=cancel_event, **context)
            reports.append(record['id'])
            rows.append(dict(snapshot=source['id'], case=name, evaluation=context, report=record['id'], passed=record['payload']['passed'], decision=record['payload']['decision']))
    return commit(app, 'contract_suite', dict(base, contract=contract, sources=[dict(id=s['id'], sha256=s['sha256']) for s in sources],
        cases=rows, reports=reports, passed=all(row['passed'] for row in rows), decision='PASS' if all(row['decision'] == 'PASS' for row in rows) else 'BLOCK',
        coverage='Every explicit snapshot/context pair runs the real contract and full effective graph/AI gate. Completed subreports remain auditable after cancellation; no missing case or model answer is filled in.'), cancel_event)


def finding_history(app, snapshots, policy=None, cancel_event=None, **ev):
    distinct_ids(snapshots, minimum=2)
    stored, graph, effective, base = binding(app, snapshots[0], policy, **ev)
    sources, rows, history, previous = [], [], {}, set()
    for position, identifier in enumerate(snapshots):
        check(cancel_event)
        source = app.snapshot(identifier)
        active = Graph(source['payload']['topology'], **base['evaluation'])
        result = analyze(active, effective); keys = {row['key'] for row in result['findings']}
        rows.append(dict(snapshot=identifier, **summary(result, effective), introduced=sorted(keys - previous), resolved=sorted(previous - keys)))
        for finding in result['findings']:
            item = history.setdefault(finding['key'], dict(key=finding['key'], kind=finding['kind'], severity=finding['severity'], snapshot_positions=[]))
            item['snapshot_positions'].append(position)
        sources.append(dict(id=identifier, sha256=source['sha256'])); previous = keys
    return commit(app, 'finding_history', dict(base, sources=sources, snapshots=rows, findings=[history[key] for key in sorted(history)],
        decision='BLOCK' if any(row['decision'] == 'BLOCK' for row in rows) else 'PASS', review_status='NOT_PERFORMED',
        coverage='Actual finding-key lifecycle across explicitly ordered snapshots at the SAME captured time/context and policy. Order is operator supplied, not inferred chronology or runtime telemetry.'), cancel_event)
