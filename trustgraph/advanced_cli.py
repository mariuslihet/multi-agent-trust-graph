"""Named command contracts for advanced core workflows."""
from . import model
from .common import Error, read_file


def load(path):
    return model.parse(read_file(path, 32768), str(path))


def register(command, context, policy):
    from .execution_cli import register as register_execution
    register_execution(command,context,policy)
    sub = command('trace-gate', 'Check full graph/model authorization at actual recorded event contexts')
    sub.add_argument('report'); sub.add_argument('--review',action='store_true'); policy(sub)
    sub = command('control-plan', 'Only add approval/context restrictions to declared relationships')
    sub.add_argument('snapshot'); sub.add_argument('file'); context(sub); policy(sub)
    sub = command('control-impact', 'Measure withdrawal of actual supplied approvals/context assertions')
    sub.add_argument('snapshot'); sub.add_argument('file'); context(sub); policy(sub)
    sub = command('failure-sweep', 'Enumerate correlated selected node and edge failures')
    sub.add_argument('snapshot'); sub.add_argument('file'); sub.add_argument('--max-failures', type=int, default=2); context(sub); policy(sub)
    sub = command('analysis-verify', 'Re-execute deterministic calculations for a verified stored analysis')
    sub.add_argument('analysis')
    sub = command('merge-plan', 'Three-way merge actual snapshots with explicit conflicts')
    for name in ['base_snapshot', 'left', 'right']: sub.add_argument(name)
    sub.add_argument('--name', required=True); sub.add_argument('--resolutions-file'); context(sub); policy(sub)
    sub = command('lifetime-plan', 'Narrow actual edge activation intervals without extending grants')
    sub.add_argument('snapshot'); sub.add_argument('file'); context(sub); policy(sub)
    sub = command('access-diff', 'Compare concrete requested permissions on two actual snapshots')
    sub.add_argument('baseline'); sub.add_argument('candidate'); sub.add_argument('file'); sub.add_argument('--review', action='store_true'); context(sub); policy(sub)
    sub = command('access-windows', 'Compute exact configured permission windows for actual requests')
    for name in ['snapshot', 'file', 'start', 'end']: sub.add_argument(name)
    context(sub); policy(sub)
    sub = command('contract-suite', 'Run one actual contract across explicit snapshot/context pairs')
    sub.add_argument('contract'); sub.add_argument('file'); sub.add_argument('snapshots', nargs='+'); sub.add_argument('--review', action='store_true'); context(sub); policy(sub)
    sub = command('finding-history', 'Track actual finding keys across explicitly ordered snapshots')
    sub.add_argument('snapshots', nargs='+'); context(sub); policy(sub)
    for name in ['scc-audit', 'zone-audit']:
        sub = command(name, 'Audit exact active graph components or actual zone routes')
        sub.add_argument('snapshot'); sub.add_argument('--mode', choices=['authority', 'data', 'delegation'], default='data' if name == 'zone-audit' else 'authority'); sub.add_argument('--scope'); context(sub); policy(sub)
    sub = command('coalition-audit', 'Find minimal selected actor sets covering actual reachable capabilities')
    sub.add_argument('snapshot'); sub.add_argument('--actor', action='append', required=True); sub.add_argument('--scope', action='append', required=True); sub.add_argument('--target', action='append'); sub.add_argument('--max-members', type=int, default=4); context(sub); policy(sub)
    sub = command('policy-lint', 'Diagnose references, vocabulary and current policy vacuity')
    sub.add_argument('snapshot'); context(sub); policy(sub)
    sub = command('policy-ablation', 'Investigate one-at-a-time removal of explicit policy constraints')
    sub.add_argument('snapshot'); sub.add_argument('file'); context(sub); policy(sub)
    sub = command('boundary-audit', 'Check explicit scoped terminal-target capability boundaries')
    sub.add_argument('snapshot'); sub.add_argument('file'); context(sub); policy(sub)
    sub = command('trace-replay', 'Re-evaluate actual stored observations on a selected topology')
    sub.add_argument('report'); sub.add_argument('candidate'); policy(sub)
    sub = command('trace-diff', 'Compare exact observations and decisions in actual trace reports')
    sub.add_argument('baseline_report'); sub.add_argument('candidate_report')
    sub = command('session-audit', 'Audit supplied cross-session actor and resource reuse')
    sub.add_argument('snapshot'); sub.add_argument('reports', nargs='+'); context(sub); policy(sub)
    sub = command('lineage-audit', 'Verify transitive snapshot publication and dependency lineage')
    sub.add_argument('snapshot')


def prepare(args, data):
    name = args.command
    from .execution import EXECUTION_OPERATIONS
    if name in EXECUTION_OPERATIONS:
        from .execution_cli import prepare as prepare_execution
        return prepare_execution(args,data)
    if name == 'trace-gate':data.update(report=args.report,review=args.review)
    elif name == 'control-plan':
        value=load(args.file); model.fields(value, {'changes'}, {'required'}); data.update(value)
    elif name == 'control-impact': data['controls']=load(args.file)
    elif name == 'failure-sweep':
        value=load(args.file); model.fields(value, {'routes','failures'}); data.update(value,max_failures=args.max_failures)
    elif name == 'analysis-verify': data['analysis']=args.analysis
    elif name == 'merge-plan':
        data.update(base_snapshot=args.base_snapshot, left=args.left, right=args.right, name=args.name, resolutions=load(args.resolutions_file) if args.resolutions_file else None)
    elif name == 'lifetime-plan':
        value = load(args.file); model.fields(value, {'changes'}, {'required'}); data.update(value)
    elif name == 'access-diff':
        data.update(baseline=args.baseline, candidate=args.candidate, requests=load(args.file), review=args.review)
    elif name == 'access-windows':
        if data.pop('at', None) is not None:
            raise Error('WINDOW', 'Use explicit start/end positional timestamps for access windows')
        data.update(requests=load(args.file), start=args.start, end=args.end)
    elif name == 'contract-suite':
        data.update(snapshots=args.snapshots, contract=args.contract, cases=load(args.file), review=args.review)
    elif name == 'finding-history': data['snapshots'] = args.snapshots
    elif name in {'scc-audit', 'zone-audit'}: data.update(mode=args.mode, scope=args.scope)
    elif name == 'coalition-audit': data.update(actors=args.actor, scopes=args.scope, targets=args.target, max_members=args.max_members)
    elif name == 'policy-ablation': data['controls'] = load(args.file)
    elif name == 'boundary-audit': data['boundaries'] = load(args.file)
    elif name == 'trace-replay': data.update(report=args.report, candidate=args.candidate)
    elif name == 'trace-diff': data.update(baseline_report=args.baseline_report, candidate_report=args.candidate_report)
    elif name == 'session-audit': data['reports'] = args.reports
    return data
