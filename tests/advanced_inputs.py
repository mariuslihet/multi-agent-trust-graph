"""Explicit security-test declarations, never preloaded as application observations."""
import json


def internal_topology():
    return dict(version=1, name='Explicit internal core-workflow test', zones=[dict(id='internal', tier=2)],
        nodes=[dict(id='alice', kind='agent', zone='internal', scopes=['read', 'send']),
               dict(id='bob', kind='agent', zone='internal', scopes=['read', 'send']),
               dict(id='reader', kind='tool', zone='internal', scopes=['read']),
               dict(id='sender', kind='tool', zone='internal', scopes=['send']),
               dict(id='vault', kind='resource', zone='internal', scopes=['read'])],
        edges=[dict(id='read-call', source='alice', target='reader', kind='INVOKES', scopes=['read']),
               dict(id='send-call', source='bob', target='sender', kind='INVOKES', scopes=['send'])])


def put(app, value):
    return app.ingest(raw=json.dumps(value).encode(), filename='declared-advanced-test.json')['id']


def request():
    return dict(id='actual-read', source='alice', target='reader', scope='read')
