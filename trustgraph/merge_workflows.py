"""Explicit three-way object merging and lifetime-only attenuation plans."""
import copy
from . import model
from .common import Error, canonical, timestamp
from .workflow_support import binding, bound, check, finish_plan, pairs


def merge(app, base_snapshot, left, right, name, resolutions=None, policy=None, cancel_event=None, **ev):
    model.clean_text(name, 'Merged topology name', 120)
    if len({base_snapshot, left, right}) != 3:
        raise Error('MERGE', 'Choose three distinct base/left/right snapshots')
    stored, graph, effective, base = binding(app, base_snapshot, policy, **ev)
    sources = [stored, app.snapshot(left), app.snapshot(right)]
    resolutions = [] if resolutions is None else resolutions
    bound(resolutions)
    if not isinstance(resolutions, list):
        raise Error('MERGE', 'Conflict resolutions must be a list')
    choices, used, changes, conflicts = {}, set(), [], []
    for row in resolutions:
        model.fields(row, {'kind', 'id', 'take'})
        key = (row['kind'], model.ident(row['id']))
        if row['kind'] not in {'zones', 'nodes', 'edges'} or row['take'] not in {'base', 'left', 'right', 'delete'} or key in choices:
            raise Error('MERGE', 'Invalid or duplicate explicit merge resolution')
        choices[key] = row['take']
    topology = dict(version=1, name=name)
    for collection in ['zones', 'nodes', 'edges']:
        indexed = [{row['id']: row for row in source['payload']['topology'][collection]} for source in sources]
        result = []
        for identifier in sorted(set().union(*(set(values) for values in indexed))):
            check(cancel_event)
            original, a, b = [values.get(identifier) for values in indexed]
            key = (collection, identifier)
            if a == b:
                selected, reason = a, 'branches_agree'
            elif a == original:
                selected, reason = b, 'right_only_change'
            elif b == original:
                selected, reason = a, 'left_only_change'
            else:
                if key not in choices:
                    raise Error('MERGE_CONFLICT', 'Explicit resolution required for ' + collection + ':' + identifier)
                take = choices[key]
                selected = {'base': original, 'left': a, 'right': b, 'delete': None}[take]
                reason = 'explicit_' + take
                used.add(key)
                conflicts.append(dict(kind=collection, id=identifier, take=take))
            if selected is not None:
                result.append(copy.deepcopy(selected))
            if selected != original:
                changes.append(dict(kind=collection, id=identifier, action='delete' if selected is None else 'add' if original is None else 'replace', resolution=reason))
        topology[collection] = result
    if set(choices) != used:
        raise Error('MERGE', 'A supplied choice does not resolve a real divergent-object conflict')
    return finish_plan(app, 'merge_plan', base, topology, extra=dict(
        merge_base=base_snapshot, left=left, right=right,
        sources=[dict(id=s['id'], sha256=s['sha256']) for s in sources], changes=changes, conflicts=conflicts,
        coverage='Exact three-way whole-object merge with an explicitly selected base, not proof of common historical ancestry. Independent object changes coalesce; divergent edits and delete/edit conflicts require explicit choices. Complete topology validation and policy preservation precede publication; no identity or field-level merge is inferred.'), cancel_event=cancel_event)


def lifetime(app, snapshot, changes, required=None, policy=None, cancel_event=None, **ev):
    bound(changes)
    if not isinstance(changes, list) or not 1 <= len(changes) <= 32:
        raise Error('LIFETIME', 'Use 1–32 explicit edge lifetime restrictions')
    stored, graph, effective, base = binding(app, snapshot, policy, **ev)
    topology = copy.deepcopy(graph.topology)
    indexed = {edge['id']: edge for edge in topology['edges']}
    observations, seen = [], set()
    for row in changes:
        check(cancel_event)
        model.fields(row, {'edge'}, {'not_before', 'expires_at'})
        identifier = model.ident(row['edge'])
        if len(row) == 1 or identifier not in indexed or identifier in seen:
            raise Error('LIFETIME', 'Choose unique existing edges and at least one time bound')
        seen.add(identifier)
        edge = indexed[identifier]
        if not edge['revocable']:
            raise Error('LIFETIME', 'Irrevocable relationships cannot be narrowed')
        before = {key: edge[key] for key in ['not_before', 'expires_at']}
        for key in ['not_before', 'expires_at']:
            if key not in row:
                continue
            value = row[key]
            if value is None:
                raise Error('LIFETIME', 'A restriction cannot remove a time bound')
            instant = timestamp(value)
            if edge[key] is not None:
                old = timestamp(edge[key])
                if key == 'not_before' and instant < old or key == 'expires_at' and instant > old:
                    raise Error('LIFETIME', 'Lifetime restriction cannot widen the original activation interval')
            edge[key] = instant.isoformat().replace('+00:00', 'Z')
        observations.append(dict(edge=identifier, before=before, after={key: edge[key] for key in before}))
    return finish_plan(app, 'lifetime_plan', base, topology, pairs(graph, [] if required is None else required),
        extra=dict(changes=observations, coverage='Explicit activation-window narrowing only. Required routes are checked at the recorded evaluation context, not guaranteed throughout a future window. No permission is extended and no runtime credential is revoked.'), cancel_event=cancel_event)
