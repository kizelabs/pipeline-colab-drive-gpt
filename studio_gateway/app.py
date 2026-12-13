"""Authenticated, bounded binary relay. Never handles Colab OAuth tokens."""
from __future__ import annotations
import hashlib, hmac, json, mimetypes, os, re, secrets, sqlite3, time, uuid
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit, urlencode
import jwt
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool

NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
JOB = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
ID = re.compile(r'^[0-9a-f]{32}$')
TYPES = {'.mp4':'video/mp4','.mov':'video/quicktime','.mp3':'audio/mpeg','.wav':'audio/wav','.srt':'text/plain','.zip':'application/zip','.jpg':'image/jpeg','.jpeg':'image/jpeg','.png':'image/png','.json':'application/json','.md':'text/plain','.txt':'text/plain','.webm':'video/webm','.flac':'audio/flac'}

def digest(s: str) -> str: return hashlib.sha256(s.encode()).hexdigest()
def now() -> int: return int(time.time())
def require(condition, status, msg):
    if not condition: raise HTTPException(status, msg)

@dataclass(frozen=True)
class Config:
    root: Path
    base: str
    signing_key: str
    local_key: str = ''
    issuer: str = ''
    jwks_url: str = ''
    subject: str = ''
    scope: str = 'studio.transfer'
    max_file: int = 2 * 1024**3
    max_total: int = 10 * 1024**3
    max_records: int = 1000
    upload_ttl: int = 1800
    download_ttl: int = 3600
    drive_credentials: str = ''
    drive_folder: str = ''
    drive_readers: tuple[str,...] = ()
    @classmethod
    def env(cls):
        e=os.environ
        return cls(Path(e.get('STUDIO_DATA','./data')),e.get('STUDIO_PUBLIC_BASE','http://127.0.0.1:8080').rstrip('/'),e['STUDIO_SIGNING_KEY'],e.get('STUDIO_LOCAL_KEY',''),e.get('STUDIO_OAUTH_ISSUER',''),e.get('STUDIO_OAUTH_JWKS',''),e.get('STUDIO_OAUTH_SUBJECT',''),e.get('STUDIO_OAUTH_SCOPE','studio.transfer'),int(e.get('STUDIO_MAX_FILE_BYTES',2*1024**3)),int(e.get('STUDIO_MAX_TOTAL_BYTES',10*1024**3)),int(e.get('STUDIO_MAX_RECORDS',1000)),int(e.get('STUDIO_UPLOAD_TTL',1800)),int(e.get('STUDIO_DOWNLOAD_TTL',3600)),e.get('STUDIO_DRIVE_CREDENTIALS',''),e.get('STUDIO_DRIVE_FOLDER',''),tuple(x.strip() for x in e.get('STUDIO_DRIVE_READERS','').split(',') if x.strip()))
    def validate(self):
        u=urlsplit(self.base)
        if u.scheme not in ('http','https') or not u.hostname or u.username or u.password or u.path or u.query or u.fragment: raise ValueError('STUDIO_PUBLIC_BASE must be a bare origin')
        local=u.hostname in ('127.0.0.1','localhost','::1')
        if not local and u.scheme!='https': raise ValueError('Remote deployment requires HTTPS')
        if len(self.signing_key)<32 or self.signing_key.startswith('REPLACE_'): raise ValueError('Generate a strong 32+ character signing secret')
        if self.local_key and (not local or len(self.local_key)<32 or self.local_key.startswith('REPLACE_')): raise ValueError('Local API key is allowed only on loopback and must be strong')
        if not self.local_key and not self.issuer: raise ValueError('Configure OAuth or a local-only API key')
        if self.issuer:
            if not self.subject or not self.jwks_url or not all(urlsplit(x).scheme=='https' for x in (self.issuer,self.jwks_url)): raise ValueError('OAuth requires HTTPS issuer, HTTPS JWKS and exact owner subject')
        if not (0<self.max_file<=self.max_total and self.max_records>0 and 60<=self.upload_ttl<=3600 and 60<=self.download_ttl<=86400): raise ValueError('Invalid limits')
        if bool(self.drive_credentials)!=bool(self.drive_folder): raise ValueError('Drive requires both credentials file and destination folder ID')
        if self.drive_credentials and not self.drive_readers: raise ValueError('Drive requires explicit viewer accounts')

class Store:
    def __init__(self,c):
        self.c=c; c.root.mkdir(parents=True,exist_ok=True,mode=0o700); self.files=c.root/'objects'; self.files.mkdir(exist_ok=True,mode=0o700)
        self.db=c.root/'relay.sqlite3'
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('''CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY, job TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, sha TEXT NOT NULL, mime TEXT NOT NULL, ticket_hash TEXT NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL, drive_id TEXT, drive_url TEXT, drive_status TEXT)''')
    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.db,timeout=10);db.row_factory=sqlite3.Row
        try:
            with db: yield db
        finally: db.close()
    def get(self,id):
        require(bool(ID.fullmatch(id)),404,'Artifact not found')
        with self.connect() as db: r=db.execute('SELECT * FROM artifacts WHERE id=?',(id,)).fetchone()
        require(r is not None,404,'Artifact not found');return dict(r)
    def public(self,r):
        return {k:r[k] for k in ('id','job','name','size','sha','mime','status','created','drive_id','drive_url','drive_status')}
    def issue(self,a):
        require(isinstance(a.get('job'),str) and JOB.fullmatch(a['job']),400,'Invalid job identifier')
        name=a.get('filename'); sha=a.get('sha256'); size=a.get('size_bytes')
        require(isinstance(name,str) and NAME.fullmatch(name) and '..' not in name and Path(name).suffix.lower() in TYPES,400,'Invalid or unsupported filename')
        require(isinstance(sha,str) and DIGEST.fullmatch(sha),400,'Require SHA-256 hex digest')
        require(type(size) is int and 0<size<=self.c.max_file,400,'File exceeds limit or size is invalid')
        id=uuid.uuid4().hex; token=secrets.token_urlsafe(32); expiration=now()+self.c.upload_ttl
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            total=db.execute("SELECT COALESCE(SUM(size),0) FROM artifacts WHERE status IN ('ready','uploading') OR (status='pending' AND expires>=?)",(now(),)).fetchone()[0]
            count=db.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
            require(total+size<=self.c.max_total and count<self.c.max_records,409,'Storage quota exceeded')
            db.execute('INSERT INTO artifacts(id,job,name,size,sha,mime,ticket_hash,expires,status,created) VALUES(?,?,?,?,?,?,?,?,?,?)',(id,a['job'],name,size,sha,TYPES[Path(name).suffix.lower()],digest(token),expiration,'pending',now()))
        return {'artifact_id':id,'upload_url':f'{self.c.base}/upload/{id}','upload_token':token,'expires_at':expiration,'size_bytes':size,'sha256':sha,'instruction':'Use this one-artifact bearer token only in the upload Authorization header; do not display it to users.'}
    def claim(self,id,token):
        r=self.get(id)
        require(hmac.compare_digest(r['ticket_hash'],digest(token)),401,'Invalid upload authorization')
        require(r['expires']>=now(),410,'Upload ticket expired')
        require(r['status']=='pending',409,'Upload already used or in progress')
        with self.connect() as db:
            cur=db.execute("UPDATE artifacts SET status='uploading' WHERE id=? AND status='pending' AND expires>=?",(id,now()))
            require(cur.rowcount==1,409,'Upload unavailable')
        return r
    def state(self,id,status):
        with self.connect() as db: db.execute('UPDATE artifacts SET status=? WHERE id=?',(status,id))
    def path(self,id): return self.files/id
    def list(self,job=None):
        if job is not None: require(isinstance(job,str) and JOB.fullmatch(job),400,'Invalid job')
        with self.connect() as db:
            rows=db.execute('SELECT * FROM artifacts WHERE job=? ORDER BY created DESC LIMIT 100',(job,)).fetchall() if job else db.execute('SELECT * FROM artifacts ORDER BY created DESC LIMIT 100').fetchall()
        return [self.public(dict(r)) for r in rows]
    def sign(self,id,expiration): return hmac.new(self.c.signing_key.encode(),f'download:v1:{id}:{expiration}'.encode(),hashlib.sha256).hexdigest()
    def link(self,id):
        r=self.get(id);require(r['status']=='ready' and self.path(id).is_file(),409,'Artifact not ready'); expiration=now()+self.c.download_ttl
        return {**self.public(r),'download_url':f'{self.c.base}/download/{id}?'+urlencode({'exp':expiration,'sig':self.sign(id,expiration)}),'expires_at':expiration}


def create_app(c:Config):
    c.validate()
    allowed_subjects = frozenset(subject.strip() for subject in c.subject.split(',') if subject.strip())
    if c.issuer and not allowed_subjects:
        raise ValueError('OAuth requires at least one allowed subject')
    store=Store(c); app=FastAPI(title='Studio Transfer Gateway',docs_url=None,redoc_url=None,openapi_url=None);app.state.store=store
    jwks=jwt.PyJWKClient(c.jwks_url,timeout=5) if c.issuer else None
    metadata=f'{c.base}/.well-known/oauth-protected-resource/mcp'
    challenge=f'Bearer resource_metadata="{metadata}", scope="{c.scope}"'
    def bearer(req):
        v=req.headers.get('Authorization','');return v[7:] if v.startswith('Bearer ') else ''
    def authorized(req):
        tok=bearer(req)
        if not tok or len(tok)>16384:return False
        if c.local_key and hmac.compare_digest(tok,c.local_key):return True
        if not jwks:return False
        try:
            key=jwks.get_signing_key_from_jwt(tok).key
            claims=jwt.decode(tok,key,algorithms=['RS256','ES256'],issuer=c.issuer,audience=f'{c.base}/mcp',options={'require':['exp','iss','aud','sub']},leeway=5)
            scopes=claims.get('scope',''); scopes=scopes.split() if isinstance(scopes,str) else scopes if isinstance(scopes,list) else []
            return claims['sub'] in allowed_subjects and c.scope in scopes
        except Exception:return False
    @app.middleware('http')
    async def guards(req,call_next):
        # DNS rebinding / browser CSRF protection. CLI and MCP clients usually omit Origin.
        host=req.headers.get('host','').lower()
        if host!=urlsplit(c.base).netloc.lower():return JSONResponse({'detail':'Host not allowed'},403)
        origin=req.headers.get('origin')
        if origin and origin!=c.base:return JSONResponse({'detail':'Origin not allowed'},403)
        response=await call_next(req);response.headers['Cache-Control']='no-store';response.headers['Referrer-Policy']='no-referrer';response.headers['X-Content-Type-Options']='nosniff';return response
    @app.get('/healthz')
    def health():return {'status':'ok','version':'1.0.0'}
    @app.get('/.well-known/oauth-protected-resource')
    @app.get('/.well-known/oauth-protected-resource/mcp')
    def oauth_metadata():
        return {'resource':f'{c.base}/mcp','authorization_servers':[c.issuer] if c.issuer else [],'scopes_supported':[c.scope],'bearer_methods_supported':['header']}
    @app.put('/upload/{id}')
    async def upload(id:str,req:Request):
        r=store.claim(id,bearer(req)); temp=store.files/(id+'.part'); n=0; hash=hashlib.sha256()
        try:
            content_length=req.headers.get('content-length','')
            require(content_length.isdigit() and int(content_length)==r['size'],400,'Content-Length does not match ticket')
            with temp.open('xb') as out:
                os.chmod(temp,0o600)
                async for chunk in req.stream():
                    n+=len(chunk); require(n<=r['size'],413,'Size exceeds ticket'); hash.update(chunk);out.write(chunk)
                out.flush();os.fsync(out.fileno())
            require(n==r['size'] and hmac.compare_digest(hash.hexdigest(),r['sha']),422,'Size or SHA-256 mismatch')
            os.replace(temp,store.path(id)); store.state(id,'ready')
            return store.public(store.get(id))
        except BaseException:
            temp.unlink(missing_ok=True)
            # A successfully committed file is never overwritten on a retry.
            if not store.path(id).exists():store.state(id,'pending' if r['expires']>=now() else 'expired')
            raise
    @app.get('/download/{id}')
    @app.head('/download/{id}')
    async def download(id:str,req:Request,exp:int=0,sig:str=''):
        require(bool(ID.fullmatch(id)),404,'Artifact not found')
        valid=0<exp-now()<=c.download_ttl and len(sig)==64 and hmac.compare_digest(sig,store.sign(id,exp))
        require(valid or await run_in_threadpool(authorized,req),401,'Invalid or expired download authorization')
        r=store.get(id);require(r['status']=='ready' and store.path(id).is_file(),404,'Artifact not found')
        return FileResponse(store.path(id),media_type=r['mime'],filename=r['name'],content_disposition_type='inline' if r['mime'] in ('audio/mpeg','audio/wav','video/mp4','video/webm','image/png','image/jpeg') else 'attachment')
    def schema(props,required=()):return {'type':'object','properties':props,'required':list(required),'additionalProperties':False}
    st={'type':'string'}; aid={'artifact_id':st}
    definitions=[('issue_upload','Create a time-limited, single-artifact upload ticket; use it immediately in Colab.',schema({'job':st,'filename':st,'size_bytes':{'type':'integer','minimum':1},'sha256':st},('job','filename','size_bytes','sha256')),False),('get_artifact','Read transfer state and checksum.',schema(aid,aid),True),('list_artifacts','List up to 100 studio transfers, optionally filtered by job.',schema({'job':st}),True),('get_download_link','Mint a private, expiring playback/download capability for an uploaded file.',schema(aid,aid),False)]
    if c.drive_credentials:definitions.append(('publish_drive','Upload verified artifact to the configured private Drive folder, grant configured readers, verify checksum and permissions.',schema(aid,aid),False))
    tools=[{'name':name,'description':desc,'inputSchema':inp,'annotations':{'readOnlyHint':ro,'destructiveHint':False,'openWorldHint':name=='publish_drive'},'securitySchemes':[{'type':'oauth2','scopes':[c.scope]}] if c.issuer else [{'type':'noauth'}]} for name,desc,inp,ro in definitions]
    def toolcall(name,args):
        if name=='issue_upload':return store.issue(args)
        if name=='list_artifacts':return {'artifacts':store.list(args.get('job'))}
        if name not in ('get_artifact','get_download_link','publish_drive'):raise HTTPException(404,'Unknown tool')
        id=args.get('artifact_id');require(isinstance(id,str),400,'artifact_id required')
        if name=='get_artifact':return store.public(store.get(id))
        if name=='get_download_link':return store.link(id)
        require(bool(c.drive_credentials),403,'Drive not configured')
        from .drive import publish
        return publish(store,id)
    @app.get('/mcp')
    async def mcp_get():return Response(status_code=405,headers={'Allow':'POST'})
    @app.post('/mcp')
    async def mcp(req:Request):
        raw=b''
        async for chunk in req.stream():
            raw+=chunk; require(len(raw)<=65536,413,'MCP message too large')
        try:msg=json.loads(raw);assert isinstance(msg,dict) and msg.get('jsonrpc')=='2.0'
        except Exception:return JSONResponse({'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'Invalid JSON-RPC'}})
        method=msg.get('method');id=msg.get('id');params=msg.get('params',{})
        def ok(result):return JSONResponse({'jsonrpc':'2.0','id':id,'result':result})
        def err(code,message):return JSONResponse({'jsonrpc':'2.0','id':id,'error':{'code':code,'message':message}})
        if 'id' not in msg:return Response(status_code=202)
        if not isinstance(params,dict):return err(-32602,'Invalid params')
        if method=='initialize':
            requested=params.get('protocolVersion');version=requested if requested in ('2025-03-26','2025-06-18','2025-11-25') else '2025-11-25'
            return ok({'protocolVersion':version,'capabilities':{'tools':{}},'serverInfo':{'name':'studio-transfer-gateway','version':'1.0.0'}})
        if method=='ping':return ok({})
        if method=='tools/list':return ok({'tools':tools})
        if method!='tools/call':return err(-32601,'Method not found')
        if not await run_in_threadpool(authorized,req):
            return ok({'isError':True,'content':[{'type':'text','text':'Authentication required.'}],'_meta':{'mcp/www_authenticate':[challenge+', error="invalid_token", error_description="Sign in as the studio owner"']}})
        name=params.get('name');args=params.get('arguments',{})
        if not isinstance(name,str) or not isinstance(args,dict):return err(-32602,'Invalid arguments')
        try:result=await run_in_threadpool(toolcall,name,args)
        except HTTPException as e:return ok({'isError':True,'content':[{'type':'text','text':str(e.detail)}]})
        except Exception:return ok({'isError':True,'content':[{'type':'text','text':'Transfer operation failed. Check redacted server diagnostics.'}]})
        content=[{'type':'text','text':json.dumps(result,ensure_ascii=False)}]
        # Link is a browser capability, not a guarantee of a native ChatGPT attachment.
        return ok({'content':content,'structuredContent':result})
    return app

def factory():return create_app(Config.env())
