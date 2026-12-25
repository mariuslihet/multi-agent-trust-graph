"""Explicit security test topologies; never loaded into production state."""
import copy,json,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]),str(Path(__file__).resolve().parents[1]/'vendor')]
import pytest
from trustgraph.model import topology

AT='2026-12-25T12:00:00Z'
def declared_topology():
    return dict(version=1,name='Explicit delegation and leakage security test',zones=[dict(id='ingress',tier=0),dict(id='worker',tier=2),dict(id='core',tier=3),dict(id='out',tier=0,external=True)],nodes=[dict(id='entry',kind='agent',zone='ingress',entry=True,scopes=['read']),dict(id='worker',kind='agent',zone='worker',scopes=['read','admin']),dict(id='admin',kind='tool',zone='core',impact=3,scopes=['admin']),dict(id='records',kind='resource',zone='core',sensitivity=3,scopes=['read']),dict(id='output',kind='sink',zone='out',scopes=['send']),dict(id='memory',kind='resource',zone='worker',sensitivity=1)],edges=[dict(id='delegate',source='entry',target='worker',kind='DELEGATES_TO'),dict(id='invoke',source='worker',target='admin',kind='INVOKES'),dict(id='read',source='worker',target='records',kind='READS'),dict(id='send',source='worker',target='output',kind='WRITES'),dict(id='memory-a',source='entry',target='memory',kind='SHARES_MEMORY'),dict(id='memory-b',source='worker',target='memory',kind='SHARES_MEMORY')])

@pytest.fixture
def topology_value():return declared_topology()
@pytest.fixture
def graph_value(topology_value):return topology(topology_value)
@pytest.fixture
def source_file(tmp_path,topology_value):
    path=tmp_path/'operator-topology.json';path.write_text(json.dumps(topology_value));return path
