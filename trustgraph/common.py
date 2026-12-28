import hashlib,json,re,uuid,math
from datetime import datetime,timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
class Error(ValueError):
    def __init__(self,code,message):self.code=code;super().__init__(message)

def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)
def sha(value):return hashlib.sha256(canonical(value).encode()).hexdigest()

def engine_digest():
    return sha({path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted((ROOT/'trustgraph').glob('*.py'))})
def uid():return uuid.uuid4().hex
def now():return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
def timestamp(value):
    if not isinstance(value,str) or len(value)>40:raise Error('TIME','Use an ISO-8601 timestamp with an explicit timezone')
    try:parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:raise Error('TIME','Invalid ISO-8601 timestamp')
    if parsed.utcoffset() is None:raise Error('TIME','A timezone is required')
    return parsed.astimezone(timezone.utc)
def pairs(items):
    result={}
    for key,value in items:
        if key in result:raise Error('PARSE','Duplicate object key: '+str(key))
        result[key]=value
    return result
def parse_json(raw):
    def finite(value):
        number=float(value)
        if not math.isfinite(number):raise Error('PARSE','Non-finite JSON number')
        return number
    try:return json.loads(raw,object_pairs_hook=pairs,parse_float=finite,parse_constant=lambda v:(_ for _ in ()).throw(Error('PARSE','Non-finite JSON')))
    except (ValueError,RecursionError) as e:raise Error('PARSE',str(e)) from e
def read_file(path,limit=1048576):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>limit:raise Error('FILE','Select a regular local file within the input size limit')
    chunks=[];size=0
    with path.open('rb') as f:
        while chunk:=f.read(65536):
            size+=len(chunk)
            if size>limit:raise Error('FILE','Input exceeds size limit')
            chunks.append(chunk)
    return b''.join(chunks)

def source_digests(raw):
    from blake3 import blake3
    s256=hashlib.sha256();b3=blake3();view=memoryview(raw)
    for offset in range(0,len(view),65536):s256.update(view[offset:offset+65536]);b3.update(view[offset:offset+65536])
    return dict(sha256=s256.hexdigest(),blake3=b3.hexdigest())

SECRET=re.compile(r'(?i)(?:\b(?:sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{20,}|AKIA[A-Z0-9]{16})\b|(?:api[_-]?key|password|secret|access[_-]?token|authorization)\s*[:=]\s*["\']?[^\s"\',;]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)')
def redact(value):return SECRET.sub('[REDACTED]',str(value))
def clean_text(value,name,maximum=160):
    if not isinstance(value,str) or not 1<=len(value)<=maximum or any(ord(c)<32 or 127<=ord(c)<=159 or 0x202a<=ord(c)<=0x202e or 0x2066<=ord(c)<=0x2069 for c in value) or SECRET.search(value):raise Error('SCHEMA',name+' must be bounded text without credentials/control characters')
    return value
