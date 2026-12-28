"""SQLite records with independent JSONL audit witnesses and an exclusive state lease."""
import hashlib,json,os,sqlite3,threading
from pathlib import Path
from blake3 import blake3
from .common import Error,canonical,now,parse_json,sha,uid

class Store:
    def __init__(self,directory):
        self.directory=Path(directory).resolve();self.directory.mkdir(parents=True,exist_ok=True);self.lock=threading.RLock()
        if self.directory.is_symlink():raise Error('STATE','Linked state is not supported')
        self.lease=(self.directory/'state.lock').open('a+b');self.lease.seek(0,2)
        if not self.lease.tell():self.lease.write(b'0');self.lease.flush()
        self.lease.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(self.lease.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self.lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:self.lease.close();raise Error('STATE_BUSY','This state is already open; use its live HTTP API or a separate --data directory')
        self.db=sqlite3.connect(self.directory/'graph.sqlite',check_same_thread=False);self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON');self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,kind TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sources(snapshot TEXT PRIMARY KEY REFERENCES records(id),raw BLOB NOT NULL,sha256 TEXT NOT NULL,blake3 TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS nodes(snapshot TEXT REFERENCES records(id),id TEXT,body TEXT NOT NULL,PRIMARY KEY(snapshot,id));
        CREATE TABLE IF NOT EXISTS edges(snapshot TEXT REFERENCES records(id),id TEXT,body TEXT NOT NULL,PRIMARY KEY(snapshot,id));
        CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,operation TEXT NOT NULL,status TEXT NOT NULL,created TEXT NOT NULL,updated TEXT NOT NULL,result TEXT,error TEXT);
        CREATE TABLE IF NOT EXISTS permit_terminals(permit TEXT PRIMARY KEY REFERENCES records(id),record TEXT UNIQUE NOT NULL REFERENCES records(id),state TEXT NOT NULL CHECK(state IN ('CONSUMED','REVOKED')));
        ''');self.db.commit();self.audit_path=self.directory/'audit.jsonl'
        try:self.integrity()
        except BaseException:self.close();raise
    def close(self):
        if getattr(self,'db',None):self.db.close();self.db=None
        if not self.lease.closed:self.lease.close()
    def _audit(self,kind,data):
        last=self.db.execute('SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1').fetchone();seq=last['seq']+1 if last else 1
        body=dict(seq=seq,time=now(),event=kind,data=data,previous=last['digest'] if last else '0'*64);digest=sha(body)
        self.db.execute('INSERT INTO audit VALUES(?,?,?)',(seq,canonical(body),digest))
        with self.audit_path.open('ab') as stream:stream.write((canonical(dict(body=body,sha256=digest))+'\n').encode());stream.flush();os.fsync(stream.fileno())
        return dict(seq=seq,sha256=digest)
    def verify(self):
        with self.lock:
            rows=self.db.execute('SELECT * FROM audit ORDER BY seq').fetchall()
            if self.audit_path.exists():
                with self.audit_path.open('rb') as f:lines=f.readlines()
            else:lines=[]
            if len(rows)!=len(lines):raise Error('AUDIT_CORRUPT','SQLite and audit JSONL lengths disagree; preserve state for investigation')
            previous='0'*64
            for index,(row,line) in enumerate(zip(rows,lines),1):
                body=parse_json(row['body']);mirror=parse_json(line)
                if not line.endswith(b'\n') or row['seq']!=index or not isinstance(body,dict) or body.get('seq')!=index or body.get('previous')!=previous or sha(body)!=row['digest'] or mirror!=dict(body=body,sha256=row['digest']):raise Error('AUDIT_CORRUPT','Audit chain mismatch at entry '+str(index))
                previous=row['digest']
            return dict(valid=True,events=len(rows),head=previous)
    def append(self,kind,data):
        with self.lock:
            self.verify()
            with self.db:return self._audit(kind,data)
    def put(self,kind,payload,raw=None):
        with self.lock:
            self.verify();payload=parse_json(canonical(payload));identifier=uid();body=dict(id=identifier,kind=kind,created=now(),payload=payload);digest=sha(body)
            with self.db:
                self.db.execute('INSERT INTO records VALUES(?,?,?,?)',(identifier,kind,canonical(body),digest))
                if kind=='snapshot':
                    for key in ['nodes','edges']:
                        self.db.executemany('INSERT INTO '+key+' VALUES(?,?,?)',[(identifier,x['id'],canonical(x)) for x in payload['topology'][key]])
                    if raw is not None:self.db.execute('INSERT INTO sources VALUES(?,?,?,?)',(identifier,raw,hashlib.sha256(raw).hexdigest(),blake3(raw).hexdigest()))
                receipt=self._audit('record_created',dict(id=identifier,kind=kind,sha256=digest))
            return dict(body,sha256=digest,receipt=receipt)
    def get(self,identifier,kind=None):
        if not isinstance(identifier,str) or len(identifier)!=32 or any(c not in '0123456789abcdef' for c in identifier):raise Error('ID','Use an actual record UUID')
        with self.lock:
            self.verify();row=self.db.execute('SELECT * FROM records WHERE id=?',(identifier,)).fetchone()
            if not row or kind is not None and row['kind']!=kind:raise Error('NOT_FOUND','Record was not found')
            body=parse_json(row['body'])
            if sha(body)!=row['digest'] or body['id']!=identifier or body['kind']!=row['kind']:raise Error('RECORD_CORRUPT','Record content changed')
            receipt=None
            for event in self.db.execute('SELECT seq,body,digest FROM audit ORDER BY seq'):
                value=parse_json(event['body'])
                if value['event']=='record_created' and value['data'].get('id')==identifier:
                    if value['data']!=dict(id=identifier,kind=row['kind'],sha256=row['digest']):raise Error('RECORD_CORRUPT','Record receipt does not match')
                    receipt=dict(seq=event['seq'],sha256=event['digest']);break
            if receipt is None:raise Error('RECORD_CORRUPT','Record has no creation witness')
            if row['kind']=='snapshot':
                for key in ['nodes','edges']:
                    actual=[parse_json(x['body']) for x in self.db.execute('SELECT body FROM '+key+' WHERE snapshot=? ORDER BY id',(identifier,))]
                    if actual!=body['payload']['topology'][key]:raise Error('RECORD_CORRUPT','Indexed graph differs from its snapshot')
                source=self.db.execute('SELECT * FROM sources WHERE snapshot=?',(identifier,)).fetchone()
                if body['payload'].get('source'):
                    if not source or hashlib.sha256(source['raw']).hexdigest()!=source['sha256'] or blake3(source['raw']).hexdigest()!=source['blake3'] or source['sha256']!=body['payload']['source']['sha256'] or source['blake3']!=body['payload']['source']['blake3']:raise Error('RECORD_CORRUPT','Source bytes or streaming digests changed')
                elif source:raise Error('RECORD_CORRUPT','Unexpected source bytes on a derived snapshot')
            return dict(body,sha256=row['digest'],receipt=receipt)
    def list(self,kind,limit=100):
        with self.lock:
            self.verify();ids=[r['id'] for r in self.db.execute('SELECT id FROM records WHERE kind=? ORDER BY rowid DESC LIMIT ?',(kind,limit))]
            return [self.get(i,kind) for i in ids]
    def permit_terminal(self,identifier):
        with self.lock:
            self.get(identifier,'authorization_permit')
            row=self.db.execute('SELECT * FROM permit_terminals WHERE permit=?',(identifier,)).fetchone()
            expected=[r['id'] for r in self.db.execute("SELECT id FROM records WHERE kind IN ('permit_consumption','permit_revocation') AND json_extract(body,'$.payload.permit')=?",(identifier,))]
            if (not row and expected) or (row and expected!=[row['record']]):raise Error('PERMIT_CORRUPT','Permit settlement inventory differs')
            if not row:return None
            terminal=self.get(row['record']);permit=self.get(identifier,'authorization_permit')
            if terminal['kind']!=('permit_consumption' if row['state']=='CONSUMED' else 'permit_revocation') or terminal['payload'].get('permit')!=identifier or terminal['payload'].get('permit_sha256')!=permit['sha256']:
                raise Error('PERMIT_CORRUPT','Permit terminal receipt differs')
            return dict(row)
    def settle_permit(self,identifier,kind,payload):
        from .common import timestamp
        if kind not in {'permit_consumption','permit_revocation'}:raise Error('PERMIT','Unknown settlement kind')
        with self.lock:
            permit=self.get(identifier,'authorization_permit')
            if self.permit_terminal(identifier):raise Error('PERMIT_CLOSED','Permit already consumed or revoked; inspect its actual terminal receipt')
            if payload.get('permit')!=identifier or payload.get('permit_sha256')!=permit['sha256']:raise Error('PERMIT','Settlement is not bound to the exact permit')
            created=now()
            if kind=='permit_consumption' and timestamp(created)>=timestamp(payload['valid_until']):raise Error('PERMIT_EXPIRED','Authorization deadline elapsed before atomic settlement')
            payload=parse_json(canonical(payload));record_id=uid();body=dict(id=record_id,kind=kind,created=created,payload=payload);digest=sha(body)
            with self.db:
                self.db.execute('INSERT INTO records VALUES(?,?,?,?)',(record_id,kind,canonical(body),digest))
                self.db.execute('INSERT INTO permit_terminals VALUES(?,?,?)',(identifier,record_id,'CONSUMED' if kind=='permit_consumption' else 'REVOKED'))
                receipt=self._audit('record_created',dict(id=record_id,kind=kind,sha256=digest))
            return dict(body,sha256=digest,receipt=receipt)
    def count(self,kind):
        with self.lock:
            self.verify();return self.db.execute('SELECT COUNT(*) FROM records WHERE kind=?',(kind,)).fetchone()[0]
    def integrity(self):
        with self.lock:
            audit=self.verify();expected_records=set();expected_jobs=set()
            for row in self.db.execute('SELECT body FROM audit'):
                event=parse_json(row['body'])
                if event['event']=='record_created':expected_records.add(event['data']['id'])
                elif event['event']=='job_state':expected_jobs.add(event['data']['id'])
            actual={r['id'] for r in self.db.execute('SELECT id FROM records')};jobs={r['id'] for r in self.db.execute('SELECT id FROM jobs')}
            if expected_records!=actual or expected_jobs!=jobs:raise Error('STORE_CORRUPT','Stored record or job inventory differs from its creation witnesses')
            for identifier in sorted(actual):self.get(identifier)
            for identifier in sorted(jobs):self.job(identifier)
            terminal_ids={row['record'] for row in self.db.execute('SELECT record FROM permit_terminals')}
            expected_terminals={row['id'] for row in self.db.execute("SELECT id FROM records WHERE kind IN ('permit_consumption','permit_revocation')")}
            if terminal_ids!=expected_terminals:raise Error('PERMIT_CORRUPT','Permit settlement inventory differs from recorded receipts')
            from .common import timestamp
            for row in self.db.execute('SELECT permit FROM permit_terminals'):
                terminal=self.permit_terminal(row['permit']);record=self.get(terminal['record']);permit=self.get(row['permit'],'authorization_permit');payload=record['payload']
                if record['kind']=='permit_consumption':
                    authorization=self.get(payload['authorization'],'authorization')
                    if authorization['payload']['decision']!='ALLOW' or authorization['payload']['snapshot']!=permit['payload']['snapshot'] or any(authorization['payload'][key]!=permit['payload']['request'][key] for key in ['source','target','scope']):raise Error('PERMIT_CORRUPT','Consumption lacks an actual matching authorization')
                    if not timestamp(permit['payload']['issued_at'])<=timestamp(payload['checked_at'])<=timestamp(record['created'])<timestamp(payload['valid_until'])<=timestamp(permit['payload']['expires_at']):raise Error('PERMIT_CORRUPT','Permit settlement violates its actual time bounds')
            if self.db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise Error('STORE_CORRUPT','SQLite integrity check failed')
            if self.db.execute('PRAGMA foreign_key_check').fetchone() is not None:raise Error('STORE_CORRUPT','Stored graph has orphaned index rows')
            for table in ['nodes','edges','sources']:
                if self.db.execute('SELECT 1 FROM '+table+' t JOIN records r ON r.id=t.snapshot WHERE r.kind<>? LIMIT 1',('snapshot',)).fetchone():raise Error('STORE_CORRUPT','Graph/source index is attached to a non-snapshot record')
            return dict(audit,records_verified=len(actual),jobs_verified=len(jobs),sqlite='ok')
    def job_create(self,operation):
        with self.lock:
            self.verify();i=uid();created=now()
            with self.db:
                self.db.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?)',(i,operation,'QUEUED',created,created,None,None))
                row=dict(self.db.execute('SELECT * FROM jobs WHERE id=?',(i,)).fetchone());self._audit('job_state',dict(id=i,sha256=sha(row),status='QUEUED'))
            return self.job(i)
    def job_update(self,i,status,result=None,error=None):
        with self.lock:
            self.job(i)
            with self.db:
                self.db.execute('UPDATE jobs SET status=?,updated=?,result=?,error=? WHERE id=?',(status,now(),canonical(result) if result is not None else None,canonical(error) if error else None,i))
                row=dict(self.db.execute('SELECT * FROM jobs WHERE id=?',(i,)).fetchone());self._audit('job_state',dict(id=i,sha256=sha(row),status=status))
    def job(self,i):
        with self.lock:
            self.verify()
            row=self.db.execute('SELECT * FROM jobs WHERE id=?',(i,)).fetchone()
            if not row:raise Error('NOT_FOUND','Job not found')
            value=dict(row)
            witness=None
            for event in self.db.execute('SELECT body FROM audit ORDER BY seq DESC'):
                body=parse_json(event['body'])
                if body['event']=='job_state' and body['data']['id']==i:witness=body['data'];break
            if witness is None or witness['sha256']!=sha(value):raise Error('JOB_CORRUPT','Job state or actual result differs from its audit witness')
            for key in ['result','error']:value[key]=parse_json(value[key]) if value[key] else None
            return value
    def jobs(self):
        with self.lock:return [self.job(r['id']) for r in self.db.execute('SELECT id FROM jobs ORDER BY rowid DESC LIMIT 100')]
