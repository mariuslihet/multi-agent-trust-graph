"""Exact directed edge-failure connectivity using actual declared relationships."""
import copy
from .graph import Graph,minimum_cut,chokepoints
from .model import integer
from .workflow_support import binding,check,commit,summary
from .containment import threats

def audit(app,snapshot,routes,minimum_paths=2,policy=None,cancel_event=None,**ev):
    integer(minimum_paths,1,16,'Minimum independent routes');stored,g,p,base=binding(app,snapshot,policy,**ev);routes=threats(g,routes);rows=[]
    for route in routes:
        check(cancel_event);t=copy.deepcopy(g.topology)
        # A non-revocable permission can still fail: revocability is not physical redundancy.
        for edge in t['edges']:edge.update(cost=1,revocable=True)
        if route.get('scope') is not None:t['edges']=[e for e in t['edges'] if '*' in e['scopes'] or route['scope'] in e['scopes']]
        active=Graph(t,**base['evaluation']);cut=minimum_cut(active,route['source'],route['target'],route['mode']);mandatory=[]
        for node in sorted(active.nodes):
            if node in {route['source'],route['target']}:continue
            if active.shortest(route['source'],route['target'],route['mode'],exclude_node=node) is None and active.shortest(route['source'],route['target'],route['mode']) is not None:mandatory.append(node)
        count=cut['cost'];rows.append(dict(route=route,minimum_independent_edge_routes=count,failure_cut_edges=cut['edges'],required_minimum=minimum_paths,passed=count>=minimum_paths,mandatory_interior_nodes=mandatory,witness=active.shortest(route['source'],route['target'],route['mode'])))
    passed=all(r['passed'] for r in rows)
    return commit(app,'resilience_audit',dict(base,routes=rows,passed=passed,decision='PASS' if passed and not p['require_gpu'] else 'BLOCK',gpu_review_required=p['require_gpu'],review_status='NOT_PERFORMED',coverage='Exact original-edge-disjoint directed connectivity by integral unit min-cut, including shared reverse data-edge gates. This is failure resilience, not a weighted revocation plan or runtime availability measurement.'),cancel_event)
