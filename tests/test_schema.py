import copy,json
import pytest
from trustgraph.common import Error,parse_json,timestamp
from trustgraph.model import parse,topology,policy

@pytest.mark.parametrize('raw',[b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":Infinity}'])
def test_strict_json(raw):
    with pytest.raises(Error):parse_json(raw)

def test_json_and_yaml_produce_identical_topologies(topology_value):
    import yaml
    raw=json.dumps(topology_value).encode();y=yaml.safe_dump(topology_value).encode()
    assert topology(parse(raw))==topology(parse(y,'real.yaml'))

@pytest.mark.parametrize('raw',[b'a: 1\na: 2',b'a: &a [1]\nb: *a',b'a: !!python/object/apply:os.system [echo]',b'a: {<<: {b: 2}}'])
def test_yaml_duplicates_tags_and_aliases_refused(raw):
    with pytest.raises(Error):parse(raw,'input.yaml')

@pytest.mark.parametrize('change',[lambda t:t.update(version=True),lambda t:t['nodes'].append(copy.deepcopy(t['nodes'][0])),lambda t:t['edges'][0].update(target='absent'),lambda t:t['nodes'][0].update(sensitivity=True),lambda t:t['nodes'][0].update(label='password=actual-secret-value'),lambda t:t['edges'][0].update(expires_at='yesterday'),lambda t:t['edges'][0].update(cost=0),lambda t:t['edges'][0].update(kind='EXECUTE_SHELL'),lambda t:t['edges'][0].update(unrecognized=True),lambda t:t['edges'][0].update(kind='READS')])
def test_invalid_topologies_are_rejected(topology_value,change):
    change(topology_value)
    with pytest.raises(Error):topology(topology_value)

def test_timezone_and_bounded_input():
    with pytest.raises(Error):timestamp('2026-12-25T12:00:00')
    with pytest.raises(Error):parse(b' '*1048577)
    assert timestamp('2026-12-25T14:00:00+02:00')==timestamp('2026-12-25T12:00:00Z')
