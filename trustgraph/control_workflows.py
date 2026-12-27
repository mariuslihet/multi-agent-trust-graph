"""Monotone control hardening, actual assertion withdrawal and correlated failures."""
import copy
import itertools
from . import model
from .common import Error, sha
from .graph import Graph, analyze
from .containment import threats
from .workflow_support import binding, bound, check, commit, finish_plan, pairs, summary


def control_plan(app, snapshot, changes, required=None, policy=None, cancel_event=None, **ev):
    bound(changes)
    if not isinstance(changes, list) or not 1 <= len(changes) <= 32:
        raise Error('CONTROL_PLAN', 'Choose 1–32 explicit edge control restrictions')
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    topology = copy.deepcopy(graph.topology); indexed = {edge['id']: edge for edge in topology['edges']}
    seen, observations = set(), []
    for row in changes:
        check(cancel_event); model.fields(row, {'edge'}, {'approval', 'context'})
        identifier = model.ident(row['edge'])
        if identifier in seen or identifier not in indexed or len(row) == 1:
            raise Error('CONTROL_PLAN', 'Choose unique existing edges and at least one control')
        seen.add(identifier); edge = indexed[identifier]
        if not edge['revocable']:
            raise Error('CONTROL_PLAN', 'Irrevocable relationships cannot be altered')
        before = dict(approval=edge['approval'], context=copy.deepcopy(edge['context']))
        if 'approval' in row:
            approval = model.ident(row['approval'])
            if edge['approval'] is not None and edge['approval'] != approval:
                raise Error('CONTROL_PLAN', 'Existing approval requirements cannot be removed or replaced')
            edge['approval'] = approval
        if 'context' in row:
            context = row['context']
            if not isinstance(context, dict) or not context:
                raise Error('CONTROL_PLAN', 'Supply nonempty additional context conditions')
            for key, value in context.items():
                model.ident(key); model.clean_text(value, 'Context condition', 96)
                if key in edge['context'] and edge['context'][key] != value:
                    raise Error('CONTROL_PLAN', 'Existing context requirements cannot be replaced')
            edge['context'].update(context)
        observations.append(dict(edge=identifier, before=before, after=dict(approval=edge['approval'], context=copy.deepcopy(edge['context']))))
    return finish_plan(app, 'control_plan', base, topology, pairs(graph, [] if required is None else required),
        extra=dict(changes=observations, coverage='Adds approval/context conditions or retains identical existing conditions; never removes or replaces them. Publication changes only declared local controls. Evaluation assertions are supplied by the trusted operator, not granted by this plan.'), cancel_event=cancel_event)


def control_impact(app, snapshot, controls, policy=None, cancel_event=None, **ev):
    bound(controls)
    if not isinstance(controls, list) or not 1 <= len(controls) <= 32:
        raise Error('CONTROL_IMPACT', 'Choose 1–32 currently asserted approvals/context keys')
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    before = analyze(graph, effective); previous = {row['key'] for row in before['findings']}
    rows, seen = [], set()
    for row in controls:
        check(cancel_event); model.fields(row, {'kind', 'id'})
        identifier = model.ident(row['id'])
        if row['kind'] not in {'approval', 'context'} or (row['kind'], identifier) in seen:
            raise Error('CONTROL_IMPACT', 'Unknown or duplicate assertion selector')
        seen.add((row['kind'], identifier)); context = copy.deepcopy(base['evaluation'])
        if row['kind'] == 'approval':
            if identifier not in context['approvals']:
                raise Error('CONTROL_IMPACT', 'Selected approval is not currently asserted')
            context['approvals'].remove(identifier)
        else:
            if identifier not in context['context']:
                raise Error('CONTROL_IMPACT', 'Selected context key is not currently asserted')
            del context['context'][identifier]
        candidate = Graph(graph.topology, **context); result = analyze(candidate, effective)
        keys = {finding['key'] for finding in result['findings']}
        rows.append(dict(control=row, evaluation=context, deactivated_edges=sorted(set(graph.edges) - set(candidate.edges)),
            introduced_finding_keys=sorted(keys - previous), resolved_finding_keys=sorted(previous - keys), **summary(result, effective)))
    return commit(app, 'control_impact', dict(base, baseline_result=summary(before, effective), withdrawals=rows,
        coverage='Exact one-at-a-time withdrawal of supplied trusted assertions with all other conditions held fixed. No approval or context grant is fabricated, and no operator setting or topology is changed.'), cancel_event)


def failure_sweep(app, snapshot, routes, failures, max_failures=2, policy=None, cancel_event=None, **ev):
    model.integer(max_failures, 1, 3, 'Maximum correlated failures'); bound(failures)
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    routes = threats(graph, routes)
    if not isinstance(failures, list) or not 1 <= len(failures) <= 16:
        raise Error('FAILURE_SWEEP', 'Choose 1–16 distinct declared node/edge failure candidates')
    declared = {edge['id']: edge for edge in graph.topology['edges']}; seen = set()
    for row in failures:
        model.fields(row, {'kind', 'id'}); model.ident(row['id'])
        if row['kind'] not in {'edge', 'node'} or (row['kind'], row['id']) in seen:
            raise Error('FAILURE_SWEEP', 'Unknown or duplicate failure selector')
        if row['id'] not in (declared if row['kind'] == 'edge' else graph.nodes):
            raise Error('FAILURE_SWEEP', 'Failure selector does not name a declared object')
        seen.add((row['kind'], row['id']))
    baseline = [graph.shortest(row['source'], row['target'], row['mode'], row.get('scope')) for row in routes]
    results, minimal = [], []
    for size in range(1, min(max_failures, len(failures)) + 1):
        for selected in itertools.combinations(range(len(failures)), size):
            check(cancel_event)
            failed_nodes = {failures[i]['id'] for i in selected if failures[i]['kind'] == 'node'}
            removed = {failures[i]['id'] for i in selected if failures[i]['kind'] == 'edge'}
            removed.update(edge['id'] for edge in declared.values() if edge['source'] in failed_nodes or edge['target'] in failed_nodes)
            candidate = Graph(graph.topology, **base['evaluation'], removed=removed)
            broken = [i for i, row in enumerate(routes) if baseline[i] is not None and candidate.shortest(row['source'], row['target'], row['mode'], row.get('scope')) is None]
            results.append(dict(failure_indexes=list(selected), removed_edges=sorted(removed), broken_route_indexes=broken))
            for route in broken:
                if not any(item['route_index'] == route and set(item['failure_indexes']) <= set(selected) for item in minimal):
                    minimal.append(dict(route_index=route, failure_indexes=list(selected)))
    missing = [i for i, path in enumerate(baseline) if path is None]
    passed = not missing and not any(row['broken_route_indexes'] for row in results)
    return commit(app, 'failure_sweep', dict(base, routes=[dict(row, baseline_witness=path) for row, path in zip(routes, baseline)], failures=failures,
        max_failures=max_failures, cases=results, minimal_breaking_sets=minimal, already_missing_route_indexes=missing,
        passed=passed, decision='PASS' if passed and not effective['require_gpu'] else 'BLOCK', review_status='NOT_PERFORMED',
        coverage='Exhaustive selected original-node/edge failure combinations up to the chosen cardinality, at most 696 cases. Irrevocable permissions can fail physically. Supersets are not reported as minimal when a smaller selected failure already breaks that route. No failure probability or runtime outage is inferred.'), cancel_event)


def analysis_verify(app, analysis, cancel_event=None):
    record = app.report(analysis, 'analysis'); payload = record['payload']
    source,graph,evaluation = app.graph(payload['snapshot'], **payload['evaluation']); policy = model.policy(payload['policy'])
    check(cancel_event)
    result = analyze(graph, policy)
    differences = []
    bindings=dict(snapshot_sha256=source['sha256'],policy_sha256=sha(policy),evaluation=evaluation)
    for key,expected in bindings.items():
        if payload.get(key)!=expected:
            differences.append(dict(field=key,stored_sha256=sha(payload.get(key)),recomputed_sha256=sha(expected)))
    for key, expected in result.items():
        actual = payload.get(key)
        if key == 'findings':
            actual = [{name: value for name, value in finding.items() if name != 'id'} for finding in actual]
        if actual != expected:
            differences.append(dict(field=key, stored_sha256=sha(actual), recomputed_sha256=sha(expected)))
    return commit(app, 'analysis_verification', dict(snapshot=source['id'], snapshot_sha256=source['sha256'], source_report=analysis,
        source_report_sha256=record['sha256'], evaluation=evaluation, policy=policy, compared_fields=sorted(set(result)|set(bindings)), differences=differences,
        passed=not differences, decision='BLOCK' if differences else 'PASS',
        coverage='Re-executes the current deterministic analyzer on the verified original snapshot, exact stored effective policy and context. Generated UUIDs/timings and AI text are not re-created or compared. It checks historical calculation consistency, not current authorization or model explanation truth.'), cancel_event)
