"""Enforced capability destination boundaries and auditable policy diagnostics."""
import copy
from . import model
from .common import Error, sha
from .graph import analyze
from .workflow_support import binding, bound, check, commit, summary


def boundary_findings(graph, policy):
    from .graph import finding
    count = 0
    for rule in policy.get('capability_boundaries', []):
        for actor in rule['actors']:
            if actor not in graph.nodes or graph.nodes[actor]['kind'] not in model.ACTORS:
                raise Error('POLICY', 'Capability boundary names an unknown or non-actor node')
        for target in rule['targets']:
            if target not in graph.nodes or graph.nodes[target]['kind'] not in {'tool', 'resource', 'sink'}:
                raise Error('POLICY', 'Capability boundary names an unknown or non-terminal target')
        for actor in rule['actors']:
            for scope in rule['scopes']:
                reachable = graph.tree(actor, scope=scope)
                for target in sorted(reachable):
                    node = graph.nodes[target]
                    if target in rule['targets'] or node['kind'] not in {'tool', 'resource', 'sink'}:
                        continue
                    if scope not in node['scopes'] and '*' not in node['scopes']:
                        continue
                    count += 1
                    if count > 4096:
                        raise Error('BOUNDARY_LIMIT', 'More than 4,096 capability-boundary violations; narrow the selected actors/scopes')
                    yield finding('CAPABILITY_BOUNDARY_ESCAPE', rule['severity'],
                        'An actor reaches a target outside its policy boundary for a selected concrete scope',
                        graph.shortest(actor, target, scope=scope), dict(rule=rule['id'], actor=actor, target=target, scope=scope))


def boundary_audit(app, snapshot, boundaries, policy=None, cancel_event=None, **ev):
    bound(boundaries)
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    if not isinstance(boundaries, list) or not boundaries:
        raise Error('BOUNDARY', 'Provide explicit capability-boundary constraints')
    requested=model.policy(dict(version=1,capability_boundaries=boundaries))['capability_boundaries']
    merged={row['id']:row for row in effective.get('capability_boundaries',[])}
    for row in requested:
        if row['id'] in merged and merged[row['id']]!=row:
            raise Error('POLICY_CONFLICT','An audit cannot alter an existing effective capability-boundary ID')
        merged[row['id']]=row
    combined = model.policy(dict(effective, capability_boundaries=[merged[key] for key in sorted(merged)]))
    result = analyze(graph, combined)
    selected = [row for row in result['findings'] if row['kind'] == 'CAPABILITY_BOUNDARY_ESCAPE']
    base.update(policy=combined, policy_sha256=sha(combined))
    assessment=summary(result, combined)
    if selected:assessment['decision']='BLOCK'
    return commit(app, 'boundary_audit', dict(base, findings=selected, **assessment,
        passed=not selected, coverage='Actual potential scoped authority escaping explicit terminal-target allowlists, with full deterministic policy summary. It does not assert live permission possession; scopes absent from a boundary are unconstrained by that boundary.'), cancel_event)


def lint(app, snapshot, policy=None, cancel_event=None, **ev):
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    issues, rules = [], []
    def issue(code, collection, identifier, **details):
        issues.append(dict(code=code, collection=collection, rule=identifier, **details))
    for row in effective.get('route_rules', []):
        check(cancel_event); identifier = row['id']
        missing = sorted({n for n in [row['source'], row['target'], *row.get('via', [])] if n not in graph.nodes})
        if missing:
            issue('UNKNOWN_NODE', 'route_rules', identifier, nodes=missing); continue
        path = graph.shortest(row['source'], row['target'], row['mode'], row.get('scope'))
        rules.append(dict(collection='route_rules', id=identifier, active_route=path is not None))
        if path is None:
            issue('VACUOUS_CURRENT_ROUTE', 'route_rules', identifier)
    for collection in ['scope_combinations', 'capability_boundaries']:
        for row in effective.get(collection, []):
            check(cancel_event)
            actors = row.get('actors', [])
            invalid = [a for a in actors if a not in graph.nodes or graph.nodes[a]['kind'] not in model.ACTORS]
            if invalid:
                issue('UNKNOWN_OR_NON_ACTOR', collection, row['id'], nodes=invalid)
            if collection == 'capability_boundaries':
                invalid_targets = [n for n in row['targets'] if n not in graph.nodes or graph.nodes[n]['kind'] not in {'tool', 'resource', 'sink'}]
                if invalid_targets:
                    issue('UNKNOWN_OR_NON_TERMINAL', collection, row['id'], nodes=invalid_targets)
            for scope in row['scopes']:
                if not any(n['kind'] in {'tool', 'resource', 'sink'} and (scope in n['scopes'] or '*' in n['scopes']) for n in graph.nodes.values()):
                    issue('NO_DECLARED_CAPABILITY_TARGET', collection, row['id'], scope=scope)
    for source, target in effective['required_paths']:
        if source not in graph.nodes or target not in graph.nodes:
            issue('UNKNOWN_NODE', 'required_paths', source + ':' + target)
        elif graph.shortest(source, target) is None:
            issue('REQUIRED_ROUTE_ABSENT', 'required_paths', source + ':' + target)
    for a, b in effective['forbidden_crossings']:
        if a not in graph.zones or b not in graph.zones:
            issue('UNKNOWN_ZONE', 'forbidden_crossings', a + ':' + b)
    from .governance import lint as lint_governance
    issues.extend(lint_governance(graph,effective))
    from .trust_budgets import lint as lint_budgets
    issues.extend(lint_budgets(graph,effective))
    invalid = any(row['code'] in {'UNKNOWN_NODE', 'UNKNOWN_ZONE', 'UNKNOWN_OR_NON_ACTOR', 'UNKNOWN_OR_NON_TERMINAL'} for row in issues)
    return commit(app, 'policy_lint', dict(base, structurally_valid=not invalid, decision='BLOCK' if invalid else 'PASS', issues=issues, route_rules=rules,
        coverage='Actual topology-specific reference, capability vocabulary and current vacuity diagnostics. An inactive/vacuous rule can still be intentional protection for future contexts; lint does not remove rules, prove policy completeness or authorize actions.'), cancel_event)


def ablation(app, snapshot, controls, policy=None, cancel_event=None, **ev):
    bound(controls)
    if not isinstance(controls, list) or not 1 <= len(controls) <= 32:
        raise Error('ABLATION', 'Choose 1–32 explicit policy constraint removals for investigation')
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    original = analyze(graph, effective); original_keys = {row['key'] for row in original['findings']}
    rows, seen = [], set()
    for control in controls:
        check(cancel_event)
        model.fields(control, {'collection', 'id'})
        collection, identifier = control['collection'], model.clean_text(control['id'], 'Constraint ID or denied scope', 96)
        if collection not in {'route_rules', 'scope_combinations', 'capability_boundaries', 'denied_scopes','edge_requirements','capability_combinations','trust_budgets'} or (collection, identifier) in seen:
            raise Error('ABLATION', 'Unknown or duplicate selected constraint')
        seen.add((collection, identifier)); candidate = copy.deepcopy(effective)
        selected = candidate.get(collection, [])
        if collection == 'denied_scopes':
            if identifier not in selected:
                raise Error('ABLATION', 'Selected denied scope does not exist')
            candidate[collection] = [value for value in selected if value != identifier]
        else:
            if not any(rule['id'] == identifier for rule in selected):
                raise Error('ABLATION', 'Selected rule does not exist')
            candidate[collection] = [rule for rule in selected if rule['id'] != identifier]
        result = analyze(graph, model.policy(candidate)); keys = {row['key'] for row in result['findings']}
        rows.append(dict(control=control, counterfactual_policy_sha256=sha(candidate), result=summary(result, candidate),
            removed_finding_keys=sorted(original_keys - keys), introduced_finding_keys=sorted(keys - original_keys)))
    return commit(app, 'policy_ablation', dict(base, baseline_result=summary(original, effective), controls=rows,
        coverage='One-at-a-time counterfactual removal from the captured effective policy, bypassing baseline merging ONLY inside this read-only diagnostic calculation. No candidate policy is activated or published, and reduced finding count is not evidence that access is safer.'), cancel_event)
