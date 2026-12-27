"""Exact directed components, real cross-zone routes and bounded coalition cover."""
import itertools
from . import model
from .common import Error
from .workflow_support import binding, check, commit
from .advanced_support import selected_nodes


def components(app, snapshot, mode='authority', scope=None, policy=None, cancel_event=None, **ev):
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    if scope is not None:
        model.clean_text(scope, 'Scope', 96)
    adjacency = graph.adjacency(mode, scope)
    index, low, stack, active, groups = {}, {}, [], set(), []
    def visit(node):
        check(cancel_event)
        index[node] = low[node] = len(index)
        stack.append(node); active.add(node)
        for arc in adjacency[node]:
            target = arc['target']
            if target not in index:
                visit(target); low[node] = min(low[node], low[target])
            elif target in active:
                low[node] = min(low[node], index[target])
        if low[node] == index[node]:
            members = []
            while True:
                value = stack.pop(); active.remove(value); members.append(value)
                if value == node:
                    break
            groups.append(sorted(members))
    for node in sorted(graph.nodes):
        if node not in index:
            visit(node)
    groups.sort(key=lambda values: values[0])
    membership = {node: number for number, values in enumerate(groups) for node in values}
    condensed, rows = set(), []
    arcs = [arc for values in adjacency.values() for arc in values]
    for number, members in enumerate(groups):
        internal = [a for a in arcs if membership[a['source']] == membership[a['target']] == number]
        rows.append(dict(component=number, nodes=members, cyclic=len(members) > 1 or any(a['source'] == a['target'] for a in internal), internal_edges=sorted({a['edge'] for a in internal}), zones=sorted({graph.nodes[n]['zone'] for n in members}), entry_nodes=[n for n in members if graph.nodes[n]['entry']], sensitive_nodes=[n for n in members if graph.nodes[n]['sensitivity'] >= effective['sensitive_threshold']]))
    for arc in arcs:
        a, b = membership[arc['source']], membership[arc['target']]
        if a != b:
            condensed.add((a, b))
    return commit(app, 'component_audit', dict(base, mode=mode, scope=scope, components=rows, condensation_edges=[list(pair) for pair in sorted(condensed)], coverage='Exact strongly connected components of the active scoped projection. Condensation edges preserve actual component reachability; cyclic membership is not proof of compromise.'), cancel_event)


def zones(app, snapshot, mode='data', scope=None, policy=None, cancel_event=None, **ev):
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    if scope is not None:
        model.clean_text(scope, 'Scope', 96)
    arcs = graph.arcs(mode)
    if scope is not None:
        arcs = [a for a in arcs if '*' in graph.edges[a['edge']]['scopes'] or scope in graph.edges[a['edge']]['scopes']]
    direct, routes, witness_arcs = {}, {}, 0
    for arc in arcs:
        a, b = graph.nodes[arc['source']]['zone'], graph.nodes[arc['target']]['zone']
        if a != b:
            direct.setdefault((a, b), []).append(arc)
    for source in sorted(graph.nodes):
        check(cancel_event)
        reachable = graph.tree(source, mode, scope)
        for target in sorted(reachable):
            a, b = graph.nodes[source]['zone'], graph.nodes[target]['zone']
            if a == b:
                continue
            key = (a, b)
            row = routes.setdefault(key, dict(source_zone=a, target_zone=b, reachable_node_pairs=0, witness=None))
            row['reachable_node_pairs'] += 1
            if row['witness'] is None:
                path = graph.shortest(source, target, mode, scope)
                witness_arcs += path['hops']
                if witness_arcs > 50000:
                    raise Error('ZONE_LIMIT', 'Zone witness output exceeds 50,000 arcs')
                row['witness'] = path
    return commit(app, 'zone_audit', dict(base, mode=mode, scope=scope,
        direct_crossings=[dict(source_zone=a, target_zone=b, arcs=values) for (a, b), values in sorted(direct.items())],
        reachable_zone_pairs=[routes[key] for key in sorted(routes)],
        coverage='Direct projected boundary arcs and actual node-to-node reachability grouped by zone. Zone quotient edges are never concatenated to invent a route between disconnected nodes.'), cancel_event)


def coalition(app, snapshot, actors, scopes, targets=None, max_members=4, policy=None, cancel_event=None, **ev):
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    actors = selected_nodes(graph, actors, model.ACTORS, maximum=20)
    scopes = model.strings(scopes, 8)
    if not scopes or '*' in scopes:
        raise Error('COALITION', 'Choose 1–8 concrete capabilities')
    model.integer(max_members, 1, 8, 'Maximum coalition members')
    targets = sorted(n for n, value in graph.nodes.items() if value['kind'] in {'tool', 'resource', 'sink'}) if targets is None else selected_nodes(graph, targets, {'tool', 'resource', 'sink'}, maximum=64)
    capabilities, masks = {}, {}
    for actor in actors:
        observed = []
        for scope in scopes:
            check(cancel_event)
            paths = [graph.shortest(actor, target, scope=scope) for target in targets if scope in graph.nodes[target]['scopes'] or '*' in graph.nodes[target]['scopes']]
            paths = [path for path in paths if path is not None]
            if paths:
                observed.append(dict(scope=scope, witness=min(paths, key=lambda p: (p['hops'], p['nodes'], p['edges']))))
        capabilities[actor] = observed
        masks[actor] = sum(1 << scopes.index(row['scope']) for row in observed)
    full = (1 << len(scopes)) - 1
    found, examined, complete = [], 0, True
    for size in range(1, min(max_members, len(actors)) + 1):
        for members in itertools.combinations(actors, size):
            check(cancel_event); examined += 1
            if examined > 50000:
                complete = False; break
            mask = 0
            for actor in members:
                mask |= masks[actor]
            if mask == full:
                found.append(list(members))
                if len(found) >= 128:
                    complete = False; break
        if found or not complete:
            break
    return commit(app, 'coalition_audit', dict(base, actors=actors, scopes=scopes, targets=targets, max_members=max_members,
        actor_capabilities=[dict(actor=a, capabilities=capabilities[a]) for a in actors], coalitions=found,
        minimum_members=len(found[0]) if found else None, search_complete=complete, combinations_examined=min(examined, 50000),
        coverage='Exact potential capability union of the selected actors, with actual scoped witnesses. First successful cardinality is minimal within selected actors; enumeration is bounded at 50,000 combinations/128 coalitions. No collusion, live credential possession or runtime sharing is inferred.'), cancel_event)
