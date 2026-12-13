"""Execute in Colab using a single-use ticket from issue_upload. No Google credentials."""
import hashlib, os, urllib.request, urllib.error, json
from pathlib import Path
from urllib.parse import urlsplit

def file_manifest(path):
    p=Path(path);h=hashlib.sha256();size=0
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            h.update(chunk);size+=len(chunk)
    return {'filename':p.name,'size_bytes':size,'sha256':h.hexdigest()}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def push(path,ticket,allow_local=False):
    p=Path(path);manifest=file_manifest(p)
    if manifest['size_bytes']!=ticket['size_bytes'] or manifest['sha256']!=ticket['sha256']:raise ValueError('Local file differs from issued ticket')
    u=urlsplit(ticket['upload_url'])
    if u.scheme!='https' and not (allow_local and u.scheme=='http' and u.hostname in ('127.0.0.1','localhost')):raise ValueError('HTTPS is required')
    if u.username or u.password or u.query or u.fragment:raise ValueError('Invalid upload URL')
    # urllib sends a file-like body incrementally. Do not print the ticket.
    with p.open('rb') as f:
        req=urllib.request.Request(ticket['upload_url'],data=f,headers={'Authorization':'Bearer '+ticket['upload_token'],'Content-Type':'application/octet-stream','Content-Length':str(manifest['size_bytes'])},method='PUT')
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=180) as resp: result=json.load(resp)
    if result.get('sha')!=manifest['sha256'] or result.get('size')!=manifest['size_bytes'] or result.get('status')!='ready':raise ValueError('Relay integrity verification failed')
    return result
