import hashlib, json, secrets, time
from pathlib import Path
from urllib.parse import urlsplit
from dataclasses import replace
import pytest
from fastapi.testclient import TestClient
from studio_gateway.app import Config,create_app
from studio_gateway.drive import publish
import httpx

@pytest.fixture
def relay(tmp_path):
    c=Config(tmp_path,'http://testserver',secrets.token_urlsafe(48),secrets.token_urlsafe(48))
    c=replace(c,base='http://127.0.0.1:8080',max_file=2_000_000,max_total=3_000_000)
    app=create_app(c)
    return c,app,TestClient(app,base_url=c.base)

def rpc(c,client,name,args={},auth=True):
    r=client.post('/mcp',headers={'Authorization':'Bearer '+c.local_key} if auth else {},json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}})
    assert r.status_code==200
    return r.json()['result']

def issue(c,client,data,name='voiceover.mp3',job='TEST-001'):
    return rpc(c,client,'issue_upload',{'job':job,'filename':name,'size_bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})['structuredContent']

def put(client,ticket,data):
    return client.put(urlsplit(ticket['upload_url']).path,headers={'Authorization':'Bearer '+ticket['upload_token'],'Content-Length':str(len(data))},content=data)

def test_protocol_and_auth(relay):
    c,app,client=relay
    init=client.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-06-18'}}).json()
    assert init['result']['protocolVersion']=='2025-06-18'
    assert client.post('/mcp',json={'jsonrpc':'2.0','method':'notifications/initialized'}).status_code==202
    tools=client.post('/mcp',json={'jsonrpc':'2.0','id':2,'method':'tools/list'}).json()['result']['tools']
    assert len(tools)==4 and client.get('/mcp').status_code==405
    assert rpc(c,client,'list_artifacts',auth=False)['isError']
    assert client.get('/healthz',headers={'origin':'https://evil.example'}).status_code==403
    assert client.get('/healthz',headers={'host':'evil.example'}).status_code==403

def test_binary_roundtrip_and_range(relay):
    c,app,client=relay
    data=(Path(__file__).parent/'roundtrip-fixture.mp4').read_bytes()
    t=issue(c,client,data,'calibration.mp4');r=put(client,t,data)
    assert r.status_code==200 and r.json()['sha']==hashlib.sha256(data).hexdigest()
    assert put(client,t,data).status_code==409
    info=rpc(c,client,'get_download_link',{'artifact_id':t['artifact_id']})['structuredContent']
    u=info['download_url'];path=urlsplit(u).path
    assert client.get(path).status_code==401
    assert client.get(u).content==data
    part=client.get(u,headers={'Range':'bytes=0-99'});assert part.status_code==206 and part.content==data[:100]
    assert client.head(u).headers['content-length']==str(len(data))
    assert client.get(u[:-1]+('0' if u[-1]!='0' else '1')).status_code==401
    assert 'upload_token' not in json.dumps(rpc(c,client,'list_artifacts')['structuredContent'])

def test_wrong_hash_retry_and_wrong_token(relay):
    c,app,client=relay;data=b'correct data';t=issue(c,client,data)
    bad=dict(t,upload_token='wrong')
    assert put(client,bad,data).status_code==401
    assert put(client,t,b'corrupt data').status_code==422
    assert put(client,t,data).status_code==200

def test_path_size_and_quota(relay):
    c,app,client=relay
    for name,size in [('../x.mp3',10),('file.html',10),('file.mp3',0),('file.mp3',3_000_000)]:
        assert rpc(c,client,'issue_upload',{'job':'X','filename':name,'size_bytes':size,'sha256':'a'*64})['isError']
    data=b'x'*1_600_000;issue(c,client,data)
    assert rpc(c,client,'issue_upload',{'job':'X','filename':'b.zip','size_bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})['isError']

def test_expired_ticket_and_link(relay):
    c,app,client=relay;data=b'abc';t=issue(c,client,data)
    with app.state.store.connect() as db:db.execute('UPDATE artifacts SET expires=? WHERE id=?',(int(time.time())-1,t['artifact_id']))
    assert put(client,t,data).status_code==410
    t=issue(c,client,data);assert put(client,t,data).status_code==200
    expiry=int(time.time())-1;sig=app.state.store.sign(t['artifact_id'],expiry)
    assert client.get(f'/download/{t["artifact_id"]}?exp={expiry}&sig={sig}').status_code==401

def test_remote_config_rejects_static_auth(tmp_path):
    c=Config(tmp_path,'https://relay.example.com','a'*40,'b'*40)
    with pytest.raises(ValueError):create_app(c)

def test_drive_publish_mock(relay,tmp_path):
    c,app,client=relay;data=b'verified content';t=issue(c,client,data,'voiceover.wav');assert put(client,t,data).status_code==200
    p=tmp_path/'oauth.secret.json';p.write_text(json.dumps({'client_id':'mock','client_secret':'mock','refresh_token':'mock'}));p.chmod(0o600)
    store=app.state.store;store.c=replace(c,drive_credentials=str(p),drive_folder='folder1',drive_readers=('a@example.com','b@example.com'))
    remote={'uploaded':False,'permissions':[],'puts':0}
    def handle(req):
        path=req.url.path;method=req.method
        def res(code,body=None,headers=None):return httpx.Response(code,json=body,headers=headers)
        if path=='/token':return res(200,{'access_token':'mock'})
        assert req.headers.get('Authorization')=='Bearer mock'
        if path.endswith('/files/folder1'):return res(200,{'mimeType':'application/vnd.google-apps.folder','capabilities':{'canAddChildren':True}})
        if path.endswith('/generateIds'):return res(200,{'ids':['file1']})
        if path.endswith('/files/folder1/permissions'):return res(200,{'permissions':[]})
        if path.endswith('/permissions'):
            if method=='POST':remote['permissions'].append(json.loads(req.content));return res(200,{})
            return res(200,{'permissions':remote['permissions']})
        if path=='/upload/drive/v3/files' and method=='POST':return res(200,{},headers={'Location':'https://www.googleapis.com/upload/drive/v3/files?upload_id=mock'})
        if path=='/upload/drive/v3/files' and method=='PUT':
            assert req.content==data;remote['uploaded']=True;remote['puts']+=1;return res(200,{})
        if path.endswith('/files/file1'):
            return res(200,{'id':'file1','size':str(len(data)),'sha256Checksum':hashlib.sha256(data).hexdigest(),'parents':['folder1'],'webViewLink':'https://drive.google.com/file/d/file1/view'}) if remote['uploaded'] else res(404,{})
        raise AssertionError(path)
    transport=httpx.MockTransport(handle)
    out=publish(store,t['artifact_id'],transport=transport);assert out['drive_status']=='verified' and len(remote['permissions'])==2
    out=publish(store,t['artifact_id'],transport=transport);assert out['drive_status']=='verified' and remote['puts']==1 and len(remote['permissions'])==2

def test_oauth_claim_validation(tmp_path,monkeypatch):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from types import SimpleNamespace
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    monkeypatch.setattr(jwt.PyJWKClient,'get_signing_key_from_jwt',lambda self,token:SimpleNamespace(key=key.public_key()))
    c=Config(tmp_path,'https://relay.example.com',secrets.token_urlsafe(48),issuer='https://idp.example.com',jwks_url='https://idp.example.com/jwks',subject='owner, second-owner')
    client=TestClient(create_app(c),base_url=c.base)
    def auth(**overrides):
        claims={'iss':c.issuer,'aud':c.base+'/mcp','sub':'owner','scope':'studio.transfer','exp':int(time.time())+120}|overrides
        token=jwt.encode(claims,key,algorithm='RS256');r=client.post('/mcp',headers={'Authorization':'Bearer '+token},json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'list_artifacts','arguments':{}}});return r.json()['result']
    assert auth()['structuredContent']=={'artifacts':[]}
    assert auth(sub='second-owner')['structuredContent']=={'artifacts':[]}
    for overrides in [{'sub':'intruder'},{'aud':'https://another.example.com'},{'iss':'https://another.example.com'},{'scope':'unrelated'},{'exp':int(time.time())-120}]:assert auth(**overrides)['isError']
    md=client.get('/.well-known/oauth-protected-resource/mcp').json();assert md['resource']==c.base+'/mcp' and md['authorization_servers']==[c.issuer]

def test_live_http_push(tmp_path):
    import socket,threading,uvicorn
    from scripts.colab_push import push,file_manifest
    data=Path(__file__).parent/'roundtrip-fixture.mp4'
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    c=Config(tmp_path,f'http://127.0.0.1:{port}',secrets.token_urlsafe(48),secrets.token_urlsafe(48))
    server=uvicorn.Server(uvicorn.Config(create_app(c),access_log=False,log_level='error'))
    t=threading.Thread(target=server.run,kwargs={'sockets':[sock]},daemon=True);t.start()
    try:
        with httpx.Client(timeout=10) as h:
            for _ in range(100):
                if server.started:break
                time.sleep(.02)
            assert server.started
            def call(name,args):
                return h.post(c.base+'/mcp',headers={'Authorization':'Bearer '+c.local_key},json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}}).json()['result']['structuredContent']
            ticket=call('issue_upload',{'job':'HTTP-TEST',**file_manifest(data)})
            result=push(data,ticket,allow_local=True)
            assert result['sha']==file_manifest(data)['sha256']
            link=call('get_download_link',{'artifact_id':ticket['artifact_id']})['download_url']
            response=h.get(link);assert response.status_code==200 and response.content==data.read_bytes()
    finally:
        server.should_exit=True;t.join(5);sock.close()
