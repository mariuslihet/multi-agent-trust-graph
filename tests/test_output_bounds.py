import pytest
from trustgraph.common import Error
from trustgraph.graph import Graph,analyze
from trustgraph.model import topology,policy
from conftest import AT

def test_actual_long_chain_output_is_refused_without_partial_success():
    nodes=[dict(id='agent'+str(i),kind='agent',zone='internal') for i in range(64)]+[dict(id='tool'+str(i),kind='tool',zone='internal',impact=2) for i in range(64)]
    edges=[dict(id='d'+str(i),source='agent'+str(i),target='agent'+str(i+1),kind='DELEGATES_TO') for i in range(63)]
    edges += [dict(id='invoke'+str(i),source='agent63',target='tool'+str(i),kind='INVOKES') for i in range(64)]
    t=topology(dict(version=1,name='Explicit large witness output security test',zones=[dict(id='internal',tier=2)],nodes=nodes,edges=edges));g=Graph(t,AT)
    with pytest.raises(Error,match='50,000'):analyze(g,policy())
    assert g.shortest('agent0','tool0')['hops']==64
