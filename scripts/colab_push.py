"""Colab-side single-artifact upload. Raw capabilities stay in this kernel."""
import hashlib, json, re, secrets, urllib.request
from pathlib import Path
from urllib.parse import urlsplit

PIPELINE_HOST = 'pipeline.kizelabs.biz.id'
_UPLOAD_SECRETS = {}


def file_manifest(path):
    p=Path(path);h=hashlib.sha256();size=0
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            h.update(chunk);size+=len(chunk)
    return {'filename':p.name,'size_bytes':size,'sha256':h.hexdigest()}


def prepare_upload(path,job):
    """Create a local secret and return only its SHA-256 commitment for MCP."""
    secret=secrets.token_urlsafe(32)
    commitment=hashlib.sha256(secret.encode()).hexdigest()
    _UPLOAD_SECRETS[commitment]=secret
    return {'job':job,**file_manifest(path),'upload_secret_sha256':commitment}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


def _upload_url(ticket,allow_local):
    artifact_id=ticket.get('artifact_id','')
    if not re.fullmatch(r'[0-9a-f]{32}',artifact_id):raise ValueError('Invalid artifact ID')
    url=urlsplit(ticket.get('upload_url',''))
    if url.username or url.password or url.query or url.fragment or url.path!=f'/upload/{artifact_id}':
        raise ValueError('Invalid upload URL')
    if allow_local and url.scheme=='http' and url.hostname in ('127.0.0.1','localhost'):
        return ticket['upload_url']
    if url.scheme!='https' or url.hostname!=PIPELINE_HOST or url.port not in (None,443):
        raise ValueError('Upload URL must use the trusted Pipeline HTTPS origin')
    return ticket['upload_url']


def push(path,ticket,allow_local=False):
    p=Path(path);manifest=file_manifest(p)
    if manifest['size_bytes']!=ticket['size_bytes'] or manifest['sha256']!=ticket['sha256']:
        raise ValueError('Local file differs from issued ticket')
    if ticket.get('status')=='ready':
        return ticket
    commitment=ticket.get('upload_secret_sha256','')
    secret=_UPLOAD_SECRETS.get(commitment)
    if not secret:raise ValueError('Upload secret is not present in this Colab kernel; prepare a new ticket')
    url=_upload_url(ticket,allow_local)
    # urllib verifies TLS by default and NoRedirect prevents forwarding the capability elsewhere.
    with p.open('rb') as f:
        req=urllib.request.Request(url,data=f,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/octet-stream','Content-Length':str(manifest['size_bytes'])},method='PUT')
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=180) as resp:
            result=json.load(resp)
    if result.get('sha')!=manifest['sha256'] or result.get('size')!=manifest['size_bytes'] or result.get('status')!='ready':
        raise ValueError('Relay integrity verification failed')
    _UPLOAD_SECRETS.pop(commitment,None)
    return result
