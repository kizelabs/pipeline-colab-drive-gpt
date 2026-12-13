"""Optional private Drive delivery, using a user-authorized OAuth refresh grant.
No Google credentials ever enter Colab. Idempotency uses pre-generated Drive IDs.
"""
import json, re, os, time
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from fastapi import HTTPException
from .app import require

API='https://www.googleapis.com/drive/v3'
FIELDS='id,name,size,sha256Checksum,webViewLink,parents,trashed'

def publish(store, id, transport=None):
    c=store.c; r=store.get(id)
    require(r['status']=='ready' and store.path(id).is_file(),409,'Artifact not ready')
    # Single publisher per object. Stale publishing locks require administrator recovery.
    with store.connect() as db:
        cur=db.execute("UPDATE artifacts SET drive_status='publishing' WHERE id=? AND COALESCE(drive_status,'')!='publishing'",(id,))
        require(cur.rowcount==1,409,'Drive publish already in progress')
    try:
        path=Path(c.drive_credentials)
        if os.name=='posix' and path.stat().st_mode & 0o077: raise ValueError('Credential file must be mode 0600')
        cred=json.loads(path.read_text())
        with httpx.Client(timeout=httpx.Timeout(120,connect=10),follow_redirects=False,transport=transport,trust_env=False) as h:
            token=h.post('https://oauth2.googleapis.com/token',data={'grant_type':'refresh_token','client_id':cred['client_id'],'client_secret':cred.get('client_secret',''),'refresh_token':cred['refresh_token']})
            token.raise_for_status();h.headers['Authorization']='Bearer '+token.json()['access_token']
            folder=h.get(f'{API}/files/{c.drive_folder}',params={'fields':'id,mimeType,capabilities(canAddChildren),trashed','supportsAllDrives':'true'});folder.raise_for_status()
            f=folder.json();require(f.get('mimeType')=='application/vnd.google-apps.folder' and not f.get('trashed') and f.get('capabilities',{}).get('canAddChildren'),403,'Drive folder not writable')
            # Reject broadly shared destination before sending artifact bytes.
            page=None
            while True:
                q={'fields':'nextPageToken,permissions(type,role,emailAddress,deleted)','supportsAllDrives':'true','pageSize':100}
                if page:q['pageToken']=page
                pr=h.get(f'{API}/files/{c.drive_folder}/permissions',params=q);pr.raise_for_status();pd=pr.json()
                require(not any(x.get('type') in ('anyone','domain','group') and not x.get('deleted') for x in pd.get('permissions',[])),409,'Choose a private destination folder')
                page=pd.get('nextPageToken')
                if not page:break
            fid=r.get('drive_id')
            if not fid:
                gen=h.get(f'{API}/files/generateIds',params={'count':1,'space':'drive','type':'files'});gen.raise_for_status();fid=gen.json()['ids'][0]
                require(bool(re.fullmatch(r'[A-Za-z0-9_-]+',fid)),502,'Invalid Drive ID')
                with store.connect() as db:db.execute('UPDATE artifacts SET drive_id=? WHERE id=?',(fid,id))
            query={'fields':FIELDS,'supportsAllDrives':'true'}
            item=h.get(f'{API}/files/{fid}',params=query)
            if item.status_code==404:
                init=h.post('https://www.googleapis.com/upload/drive/v3/files',params={**query,'uploadType':'resumable'},headers={'X-Upload-Content-Type':r['mime'],'X-Upload-Content-Length':str(r['size'])},json={'id':fid,'name':f"{r['job']}-{r['name']}",'mimeType':r['mime'],'parents':[c.drive_folder],'appProperties':{'studio_artifact':id}})
                init.raise_for_status();uri=init.headers['Location'];u=urlsplit(uri)
                require(u.scheme=='https' and u.hostname=='www.googleapis.com' and not u.username and not u.password and u.port in (None,443) and u.path.startswith('/upload/drive/'),502,'Unexpected upload URI')
                # 8 MiB chunks; after an interrupted response ask Google for committed offset.
                total=r['size'];pos=0;chunk_size=8*1024*1024;attempts=0
                def progress(resp):
                    if resp.status_code in (200,201):return total
                    if resp.status_code!=308:resp.raise_for_status();raise RuntimeError('Unexpected Drive response')
                    v=resp.headers.get('Range','');m=re.fullmatch(r'bytes=0-(\d+)',v)
                    return int(m.group(1))+1 if m else 0
                with store.path(id).open('rb') as source:
                    while pos<total:
                        source.seek(pos);data=source.read(min(chunk_size,total-pos));end=pos+len(data)-1
                        try:
                            resp=h.put(uri,headers={'Content-Length':str(len(data)),'Content-Type':r['mime'],'Content-Range':f'bytes {pos}-{end}/{total}'},content=data)
                            if resp.status_code>=500 or resp.status_code==429:raise httpx.TransportError('Retryable upload response')
                        except httpx.TransportError:
                            attempts+=1
                            if attempts>3:raise
                            time.sleep(min(2**attempts,8));resp=h.put(uri,headers={'Content-Length':'0','Content-Range':f'bytes */{total}'},content=b'')
                        newpos=progress(resp);require(pos<=newpos<=total,502,'Unexpected Drive upload offset')
                        if newpos==pos:
                            attempts+=1;require(attempts<=3,502,'Drive upload made no progress')
                        else: attempts=0
                        pos=newpos
                item=h.get(f'{API}/files/{fid}',params=query)
            item.raise_for_status();meta=item.json()
            require(meta.get('id')==fid and int(meta.get('size',-1))==r['size'] and meta.get('sha256Checksum')==r['sha'] and c.drive_folder in meta.get('parents',[]) and not meta.get('trashed'),502,'Drive integrity or destination verification failed')
            def perms():
                out=[];page=None
                while True:
                    q={'fields':'nextPageToken,permissions(type,role,emailAddress,deleted)','supportsAllDrives':'true','pageSize':100}
                    if page:q['pageToken']=page
                    v=h.get(f'{API}/files/{fid}/permissions',params=q);v.raise_for_status();d=v.json();out+=d.get('permissions',[]);page=d.get('nextPageToken')
                    if not page:return out
            def allowed(p,email):return any(x.get('type')=='user' and x.get('emailAddress','').lower()==email.lower() and x.get('role') in ('reader','writer','commenter','owner','organizer','fileOrganizer') and not x.get('deleted') for x in p)
            for email in c.drive_readers:
                if not allowed(perms(),email):
                    resp=h.post(f'{API}/files/{fid}/permissions',params={'sendNotificationEmail':'false','supportsAllDrives':'true'},json={'type':'user','role':'reader','emailAddress':email});resp.raise_for_status()
            p=perms();require(all(allowed(p,email) for email in c.drive_readers),502,'Reader verification failed')
            require(not any(x.get('type') in ('anyone','domain') and not x.get('deleted') for x in p),409,'Destination has broad inherited or direct permissions; use a private folder')
            url=meta.get('webViewLink');require(isinstance(url,str) and urlsplit(url).hostname=='drive.google.com' and urlsplit(url).scheme=='https',502,'No verified Drive link')
            with store.connect() as db:db.execute("UPDATE artifacts SET drive_status='verified',drive_url=? WHERE id=?",(url,id))
            return store.public(store.get(id))
    except BaseException:
        with store.connect() as db:db.execute("UPDATE artifacts SET drive_status='failed' WHERE id=?",(id,))
        raise
