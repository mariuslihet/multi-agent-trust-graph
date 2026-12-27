"""Transitive verified snapshot provenance, including all merge/composition sources."""
import copy
from . import model
from .common import Error, sha
from .workflow_support import check, commit


def audit(app, snapshot, cancel_event=None):
    root = app.snapshot(snapshot)
    nodes, links, sources, visiting, completed = {}, [], [], set(), set()
    def visit(identifier):
        check(cancel_event)
        if identifier in visiting:
            raise Error('LINEAGE_CYCLE', 'Snapshot ancestry contains a cycle')
        if identifier in completed:
            return
        if len(nodes) >= 128:
            raise Error('LINEAGE_LIMIT', 'Lineage exceeds 128 snapshots')
        record = app.snapshot(identifier); payload = record['payload']
        nodes[identifier] = dict(id=identifier, sha256=record['sha256'], created=record['created'], origin=payload.get('origin'), source=payload.get('source'))
        visiting.add(identifier)
        dependencies = []
        if payload.get('parent'):
            plan = app.report(payload['plan'])
            if plan['payload'].get('applicable') is not True or sha({key:value for key,value in plan['payload'].items() if key!='plan_sha256'})!=plan['payload'].get('plan_sha256'):
                raise Error('LINEAGE', 'Publication plan is blocked or differs from its bound digest')
            if plan['kind']=='removal_plan':
                expected=copy.deepcopy(app.snapshot(payload['parent'])['payload']['topology'])
                expected['edges']=[edge for edge in expected['edges'] if edge['id'] not in plan['payload']['edges']]
                expected_sha256=sha(model.topology(expected))
            else:
                expected_sha256=plan['payload'].get('result_topology_sha256')
                if sha(plan['payload'].get('result_topology'))!=expected_sha256:
                    raise Error('LINEAGE', 'Plan result topology differs from its recorded digest')
            if expected_sha256 != sha(payload['topology']):
                raise Error('LINEAGE', 'Published topology differs from its source plan')
            for source in plan['payload'].get('sources', []):
                if app.snapshot(source['id'])['sha256']!=source['sha256']:
                    raise Error('LINEAGE', 'A source dependency differs from the plan receipt')
            dependencies = [payload['parent'], *[row['id'] for row in plan['payload'].get('sources', [])]]
            sources.append(plan['id'])
            for dependency in sorted(set(dependencies)):
                links.append(dict(snapshot=identifier, ancestor=dependency, plan=plan['id']))
                visit(dependency)
        visiting.remove(identifier); completed.add(identifier)
    visit(snapshot)
    return commit(app, 'lineage_audit', dict(snapshot=snapshot, snapshot_sha256=root['sha256'],
        sources=[dict(id=node['id'], sha256=node['sha256']) for node in nodes.values()], reports=sorted(set(sources)),
        ancestors=[nodes[key] for key in sorted(nodes)], links=links,
        roots=sorted(key for key in nodes if not any(link['snapshot'] == key for link in links)),
        coverage='Transitive verification of actual immutable snapshot/plan ancestry and all declared merge/composition dependencies. It establishes local recorded lineage, not external publisher identity or authentic runtime configuration.'), cancel_event)
