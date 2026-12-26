import json
from trustgraph.app import App
from trustgraph.workflow_support import source_blocks_review,report_findings
from conftest import AT

def test_actual_blocked_candidate_plan_is_not_reviewable_as_a_pass(tmp_path):
    t=dict(version=1,name='Declared prospective-policy precedence test',zones=[dict(id='internal',tier=2)],nodes=[dict(id='caller',kind='agent',zone='internal',scopes=['read']),dict(id='tool',kind='tool',zone='internal',scopes=['read'])],edges=[dict(id='call',source='caller',target='tool',kind='INVOKES',scopes=['read'])])
    app=App(tmp_path/'state')
    try:
        s=app.ingest(raw=json.dumps(t).encode(),filename='declared-precedence-test.json')['id'];plan=app.operator_plan(s,dict(version=1,route_rules=[dict(id='deny-call',source='caller',target='tool',mode='authority',effect='deny',severity='CRITICAL')]),at=AT)
        p=plan['payload'];assert p['before']['decision']=='PASS' and p['after']['decision']=='BLOCK' and source_blocks_review(p)
        assert any(f['kind']=='PROHIBITED_ROUTE' for f in report_findings(p))
        assert app._gpu is None
    finally:app.close()
