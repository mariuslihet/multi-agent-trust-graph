"""Bounded inputs and verified evidence shared by advanced core operations."""
from . import model
from .common import Error, sha, timestamp
from .workflow_support import bound, check


def distinct_ids(values, minimum=1, maximum=16):
    if not isinstance(values, list) or not minimum <= len(values) <= maximum:
        raise Error('INPUT', f'Choose {minimum}–{maximum} distinct actual record IDs')
    for value in values:
        if not isinstance(value, str) or len(value) != 32 or any(c not in '0123456789abcdef' for c in value):
            raise Error('ID', 'Use actual record UUIDs')
    if len(set(values)) != len(values):
        raise Error('INPUT', 'Duplicate record ID')
    return values


def selected_nodes(graph, values, kinds=None, maximum=32):
    if not isinstance(values, list) or not 1 <= len(values) <= maximum:
        raise Error('INPUT', f'Choose 1–{maximum} distinct actual nodes')
    for value in values:
        model.ident(value)
        if value not in graph.nodes or kinds and graph.nodes[value]['kind'] not in kinds:
            raise Error('NODE', 'Unknown node or unsupported node kind')
    if len(set(values)) != len(values):
        raise Error('NODE', 'Duplicate selected node')
    return sorted(values)


def intervals(topology, start, end):
    left, right = timestamp(start), timestamp(end)
    if left >= right:
        raise Error('WINDOW', 'Use a strictly increasing time window')
    points = {left, right}
    for edge in topology['edges']:
        for field in ['not_before', 'expires_at']:
            if edge[field] is not None:
                value = timestamp(edge[field])
                if left < value < right:
                    points.add(value)
    points = sorted(points)
    if len(points) > 65:
        raise Error('WINDOW_LIMIT', 'At most 64 exact constant-activation intervals')
    return [(a.isoformat().replace('+00:00', 'Z'), b.isoformat().replace('+00:00', 'Z')) for a, b in zip(points, points[1:])]


def event_evidence(app, snapshot, reports, cancel_event=None):
    distinct_ids(reports)
    app.snapshot(snapshot)
    events, origins = {}, {}
    identity_fields = ['time', 'edge', 'source', 'target', 'scope', 'declared_outcome', 'evaluation', 'session', 'caused_by', 'decision', 'reasons']
    for identifier in reports:
        check(cancel_event)
        record = app.report(identifier)
        if record['kind'] not in {'trace', 'causal_trace','event_window'} or record['payload']['snapshot'] != snapshot:
            raise Error('EVIDENCE', 'Choose actual trace/causal reports for this exact snapshot')
        for row in record['payload']['events']:
            key = row['id']
            if key in events and sha({k: events[key].get(k) for k in identity_fields}) != sha({k: row.get(k) for k in identity_fields}):
                raise Error('EVIDENCE_CONFLICT', 'Conflicting observations for event ' + key)
            events[key] = row
            origins.setdefault(key, []).append(identifier)
    if len(events) > 8000:
        raise Error('EVIDENCE_LIMIT', 'At most 8,000 unique supplied events per investigation')
    return events, origins


def requests(graph, values):
    bound(values)
    if not isinstance(values, list) or not 1 <= len(values) <= 64:
        raise Error('ACCESS', 'Use 1–64 concrete access requests')
    seen = set()
    for row in values:
        model.fields(row, {'id', 'source', 'target', 'scope'})
        model.ident(row['id'])
        if row['id'] in seen:
            raise Error('ACCESS', 'Duplicate request ID')
        seen.add(row['id'])
        for key in ['source', 'target']:
            if model.ident(row[key]) not in graph.nodes:
                raise Error('NODE', 'Unknown access endpoint')
        model.clean_text(row['scope'], 'Concrete scope', 96)
        if row['scope'] == '*':
            raise Error('SCOPE', 'Use concrete requested scopes')
    return values
