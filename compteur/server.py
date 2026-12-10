"""Read-only experimental Smart Life bridge. No tenant data or unencrypted token persisted."""
import base64, hashlib, hmac, io, json, logging, math, os, re, threading, time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from cryptography.fernet import Fernet, InvalidToken
import qrcode

logging.disable(logging.CRITICAL)
ORIGIN = 'https://energie-maurice.onrender.com'
CLIENT_ID = 'HA_3y9q4ak7g4ephrvke'
SCHEMA = 'haauthorize'
PRODUCT = 'SYS-Wi-Fi Smart Meter'
FIELD = 'forward_energy_total'
TOKEN_FIELDS = ('t','uid','expire_time','access_token','refresh_token')
LOCK = threading.Lock()
LIMITS = {'/pair/start': (6, 300), '/pair/poll': (90, 300), '/meter/read': (30, 60)}
HITS = {k:deque() for k in LIMITS}
class Problem(Exception):
    def __init__(self, msg, status=400): self.msg,self.status=msg,status

def cipher():
    key=os.environ.get('EM_MASTER_KEY','')
    if len(key)<32: raise Problem('Service non configuré.',503)
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))
def seal(obj): return cipher().encrypt(json.dumps(obj,separators=(',',':')).encode()).decode()
def unseal(token,kind,ttl=None):
    if not isinstance(token,str) or len(token)>32000: raise Problem('Session invalide.',401)
    try:
        obj=json.loads(cipher().decrypt(token.encode(),ttl=ttl))
        if obj['kind']!=kind: raise ValueError()
        return obj
    except (InvalidToken,ValueError,KeyError,TypeError): raise Problem('Session expirée ou invalide. Reconnectez Smart Life.',401)
def sdk():
    from tuya_sharing import LoginControl,Manager
    import tuya_sharing.customerapi as ca,tuya_sharing.user as u
    ca.DEFAULT_TIMEOUT=u.DEFAULT_TIMEOUT=10
    return LoginControl,Manager

def endpoint_url(value):
    p=urlsplit(value); host=p.hostname or ''
    if p.scheme!='https' or p.username or p.password or p.port not in (None,443) or p.path not in ('','/') or p.query or p.fragment or not any(host.endswith('.'+d) for d in ('iotbing.com','tuyaeu.com','tuyaus.com','tuyacn.com','tuyain.com','tuya.com')):
        raise Problem('Adresse Tuya non reconnue.',502)
    return 'https://'+host

def start(data):
    cipher(); secret=os.environ.get('EM_SETUP_CODE','')
    if len(secret)<20: raise Problem('Service non configuré.',503)
    code=data.get('userCode'); supplied=data.get('setupCode')
    if not isinstance(supplied,str) or not hmac.compare_digest(supplied.encode(),secret.encode()): raise Problem('Code de configuration incorrect.',403)
    if data.get('consent') is not True: raise Problem('Consentement nécessaire.')
    if not isinstance(code,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',code): raise Problem('Code utilisateur invalide.')
    login,_=sdk(); reply=login().qr_code(CLIENT_ID,SCHEMA,code)
    if not reply.get('success'): raise Problem('Tuya a refusé la génération du QR.',502)
    token=reply['result']['qrcode']; buf=io.BytesIO(); qrcode.make('smartlife--qrLogin?token='+token).save(buf,format='PNG')
    return {'ticket':seal({'kind':'pair','code':code,'qr':token}),'qr':'data:image/png;base64,'+base64.b64encode(buf.getvalue()).decode(),'seconds':180}

class TokenSink:
    def __init__(self, session): self.session=session
    def update_token(self, token_info): self.session['token']={k:token_info[k] for k in TOKEN_FIELDS}

def refresh_customer_api(api, token_type, now_ms=None, force=False):
    """Refresh one synchronous SDK instance (no MQTT or concurrent callers)."""
    if api.refresh_token:
        return
    now = int(time.time()*1000) if now_ms is None else now_ms
    old = api.token_info
    if getattr(api, "_em_refresh_attempted", False):
        return
    if not force and old.expire_time - 30*60*1000 > now:
        return
    if not old.refresh_token:
        raise Problem('Autorisation Smart Life expirée.',401)
    api._em_refresh_attempted = True
    api.refresh_token = True
    access = old.access_token
    try:
        # Tuya SDK 0.2.14: never sign the refresh with an expired X-token.
        # See tuya/tuya-device-sharing-sdk PRs 74 and 82.
        old.access_token = ''
        response = api.get('/v1.0/m/token/' + old.refresh_token)
        if not isinstance(response,dict) or not response.get('success'):
            raise Problem('Connexion au compteur momentanément indisponible.',502)
        result = response['result']
        info = {'t':response['t'],'expire_time':result['expireTime'],'uid':result['uid'],
                'access_token':result['accessToken'],'refresh_token':result['refreshToken']}
        if not info['access_token'] or not info['refresh_token'] or info['expire_time']<=0:
            raise Problem('Réponse de connexion invalide.',502)
        new = token_type(info)
        if api.token_listener is not None:
            api.token_listener.update_token(info)
        api.token_info = new
        if now_ms is None:
            print('V013: Tuya authorization renewed',flush=True)
    finally:
        old.access_token = access
        api.refresh_token = False

def refresh_selftest():
    from types import SimpleNamespace
    class TestApi:
        refresh_token=False
        def __init__(self, expiry, fail=False):
            self.token_info=SimpleNamespace(expire_time=expiry,access_token='test-access',refresh_token='test-refresh')
            self.calls=0
            self.fail=fail
            self.saved=None
            self.token_listener=SimpleNamespace(update_token=lambda info:setattr(self,'saved',info))
        def get(self,path):
            self.calls+=1
            assert path=='/v1.0/m/token/test-refresh' and self.token_info.access_token=='' and self.refresh_token
            refresh_customer_api(self, token_type, 1000000)
            if self.fail: raise RuntimeError('simulated outage')
            return {'success':True,'t':1000000,'result':{'expireTime':7200,'uid':'test','accessToken':'new-access','refreshToken':'new-refresh'}}
    def token_type(info):
        return SimpleNamespace(expire_time=info['t']+info['expire_time']*1000,access_token=info['access_token'],refresh_token=info['refresh_token'])
    good=TestApi(10000000);refresh_customer_api(good,token_type,1000000);assert good.calls==0
    expired=TestApi(999999);refresh_customer_api(expired,token_type,1000000)
    assert expired.calls==1 and expired.saved['refresh_token']=='new-refresh' and expired.token_info.access_token=='new-access' and not expired.refresh_token
    early=TestApi(1000000+10*60*1000);refresh_customer_api(early,token_type,1000000);assert early.calls==1
    bad=TestApi(999999,True)
    try: refresh_customer_api(bad,token_type,1000000)
    except RuntimeError: pass
    else: raise AssertionError('Expected simulated refresh failure')
    assert bad.token_info.access_token=='test-access' and bad.saved is None and not bad.refresh_token
    print('V013: refresh self-test OK',flush=True)

def manager(session):
    _,Manager=sdk()
    from tuya_sharing.customerapi import CustomerTokenInfo
    m=Manager(CLIENT_ID,session['code'],session['terminal'],endpoint_url(session['endpoint']),session['token'],TokenSink(session))
    api=m.customer_api
    api.refresh_access_token_if_need=lambda: refresh_customer_api(api,CustomerTokenInfo)
    return m

def reading(device):
    raw=device.status.get(FIELD); spec=device.status_range.get(FIELD)
    if not spec: raise Problem('Index cumulé absent.',422)
    meta=json.loads(spec.values) if isinstance(spec.values,str) else spec.values
    unit=str(meta.get('unit','')).lower().replace('·','').replace(' ','').replace('⋅','')
    if unit!='kwh' or meta.get('scale')!=2 or getattr(spec,'report_type',None)!='minux' or type(raw) not in (int,float) or not math.isfinite(raw) or raw<0:
        raise Problem('Format du compteur différent du diagnostic validé.',422)
    stamp=getattr(device,'update_time',None)
    if type(stamp) not in (int,float) or not math.isfinite(stamp): stamp=None
    elif stamp>10**12: stamp/=1000
    now=time.time(); age=now-stamp if stamp is not None else None
    if age is not None and not -300<=age<10**9: age=None;stamp=None
    return {'index':raw/100,'online':bool(device.online),'fresh':bool(device.online and age is not None and -300<=age<=3600),'deviceUpdatedAt':datetime.fromtimestamp(stamp,timezone.utc).isoformat() if stamp is not None else None,'retrievedAt':datetime.fromtimestamp(now,timezone.utc).isoformat(),'code':FIELD,'product':PRODUCT}

def poll(data):
    p=unseal(data.get('ticket'),'pair',180)
    Login,_=sdk(); ok,info=Login().login_result(p['qr'],CLIENT_ID,p['code'])
    if not ok: return {'pending':True}
    session={'kind':'meter','code':p['code'],'endpoint':endpoint_url(info.get('endpoint') or info.get('end_point') or ''),'terminal':info['terminal_id'],'token':{k:info[k] for k in TOKEN_FIELDS}}
    m=manager(session)
    try:
        m.update_device_cache()
        devices=[d for d in m.device_map.values() if getattr(d,'product_name',None)==PRODUCT and FIELD in d.status]
        if len(devices)!=1: raise Problem('Le compteur attendu doit être présent une seule fois dans Smart Life.',422)
        d=devices[0]; sample=reading(d);session['device']=d.id
        return {'pending':False,'session':seal(session),'reading':sample}
    finally: m.customer_api.session.close()

def query_with_recovery(m, device_id):
    api = m.customer_api
    try:
        return m.device_repository.query_devices_by_ids([device_id])
    except Exception as e:
        if str(getattr(e, 'error_code', '')) != '1010' or getattr(api, '_em_refresh_attempted', False):
            raise
        print('V013: access token rejected; attempting authorized refresh', flush=True)
        refresh_customer_api(api, type(api.token_info), force=True)
        return m.device_repository.query_devices_by_ids([device_id])

def read(data):
    session=unseal(data.get('session'),'meter');m=manager(session)
    try:
        devices=query_with_recovery(m,session['device']);d=next((x for x in devices if x.id==session['device'] and getattr(x,'product_name',None)==PRODUCT),None)
        if d is None: raise Problem('Compteur non trouvé.',422)
        return {'session':seal(session),'reading':reading(d)}
    except Problem as e: return {'error':e.msg,'session':seal(session)}
    except Exception as e:
        # Only class and numeric code; never log tokens, URL, or customer data.
        code=str(getattr(e,'error_code',''))
        safe_code=code if re.fullmatch(r'-?\d{1,12}',code) else 'unknown'
        print('V013: meter read failed: '+type(e).__name__+' code='+safe_code,flush=True)
        msg='Autorisation Smart Life expirée. Une nouvelle autorisation peut être nécessaire.' if code=='1010' else 'Lecture du compteur momentanément indisponible. Réessayez.'
        return {'error':msg,'session':seal(session)}
    finally: m.customer_api.session.close()

# Single private household; live shared state is encrypted and backed up by clients.
# Free Render storage is ephemeral: clients can restore the newest sealed backup.
SHARED = None

def grant_proof():
    return hmac.new(os.environ['EM_MASTER_KEY'].encode(), ('shared-v9:'+os.environ['EM_SETUP_CODE']).encode(), hashlib.sha256).hexdigest()
def issue_grant(): return seal({'kind':'grant-v9','proof':grant_proof()})
def authorize(data):
    obj=unseal(data.get('grant'),'grant-v9')
    if not hmac.compare_digest(obj.get('proof',''),grant_proof()): raise Problem('Accès privé expiré. Saisissez le code privé.',403)
def check_setup(data):
    supplied=data.get('setupCode');secret=os.environ.get('EM_SETUP_CODE','')
    if not isinstance(supplied,str) or len(secret)<20 or not hmac.compare_digest(supplied.encode(),secret.encode()): raise Problem('Code privé incorrect.',403)
def unpack_backup(token):
    obj=unseal(token,'shared-v9')
    if type(obj.get('revision')) is not int or type(obj.get('checked')) is not bool: raise Problem('Sauvegarde invalide.',422)
    unseal(obj.get('meter'),'meter')
    return obj

def restore(backup=None):
    global SHARED
    if backup:
        incoming=unpack_backup(backup)
        if SHARED is None or incoming['revision']>SHARED['revision']: SHARED=incoming
    return SHARED

def save_shared(meter,checked,sample=None):
    global SHARED
    unseal(meter,'meter')
    SHARED={'kind':'shared-v9','revision':max(time.time_ns(),(SHARED or {}).get('revision',0)+1),'meter':meter,'checked':bool(checked),'sample':sample}
    return shared_reply()
def shared_reply():
    if SHARED is None: return {'connected':False}
    return {'connected':True,'backup':seal(SHARED),'checked':SHARED['checked'],'reading':SHARED.get('sample')}
# V014: outbound, read-only Home Assistant bridge. No HA access token.
HA_SAMPLE = None
HA_RECEIVED = 0.0
HA_CONTEXT = b'energie-maurice-ha-v014'

def make_ha_sample(data, now):
    if type(data.get('online')) is not bool:
        raise Problem('Mesure invalide.',422)
    if not data['online']:
        return None
    index=data.get('index')
    if type(index) not in (int,float) or not math.isfinite(index) or index<0:
        raise Problem('Index invalide.',422)
    try:
        reported=datetime.fromisoformat(data['reportedAt'])
        if reported.tzinfo is None: raise ValueError()
        age=now-reported.timestamp()
        if not -300<=age<1e9: raise ValueError()
    except (KeyError,ValueError,TypeError,OverflowError):
        raise Problem('Date de mesure invalide.',422)
    return {'index':index,'online':True,'fresh':age<=3600,
            'deviceUpdatedAt':reported.astimezone(timezone.utc).isoformat(),
            'retrievedAt':datetime.fromtimestamp(now,timezone.utc).isoformat(),
            'code':FIELD,'product':PRODUCT}

def ha_push(data):
    global HA_SAMPLE,HA_RECEIVED
    secret=os.environ.get('EM_SETUP_CODE','')
    key=data.get('key')
    if len(secret)<20 or not isinstance(key,str) or not hmac.compare_digest(
        key,hmac.new(secret.encode(),HA_CONTEXT,hashlib.sha256).hexdigest()):
        raise Problem('Accès refusé.',403)
    now=time.time()
    sample=make_ha_sample(data,now)
    HA_SAMPLE=sample
    HA_RECEIVED=now
    return {'ok':True}

def ha_reply(reading=False):
    if not HA_RECEIVED:
        return None
    now=time.time()
    sample=dict(HA_SAMPLE) if HA_SAMPLE is not None and 0<=now-HA_RECEIVED<=150 else None
    if sample is not None:
        age=now-datetime.fromisoformat(sample['deviceUpdatedAt']).timestamp()
        sample['fresh']=-300<=age<=3600
    reply={'connected':True,'checked':True,'ha':True,'reading':sample}
    if reading and sample is None:
        reply['error']='Compteur indisponible. Réessayez ou saisissez le relevé.'
    return reply

def ha_selftest():
    now=1800000000
    good={'online':True,'index':123.45,'reportedAt':datetime.fromtimestamp(now-30,timezone.utc).isoformat()}
    assert make_ha_sample(good,now)['index']==123.45
    assert make_ha_sample(good,now)['fresh'] is True
    assert make_ha_sample({'online':False},now) is None
    assert make_ha_sample(dict(good,reportedAt=datetime.fromtimestamp(now-4000,timezone.utc).isoformat()),now)['fresh'] is False
    for bad in (-1, float('nan'), True, '123'):
        try: make_ha_sample(dict(good,index=bad),now)
        except Problem: pass
        else: raise AssertionError('Invalid HA index accepted')
    print('V014: HA sample self-test OK',flush=True)


def shared_connect(data):
    check_setup(data)
    reply=ha_reply()
    if reply is not None: return dict(reply,grant=issue_grant())
    restore(data.get('backup'))
    if SHARED is None and data.get('legacySession'):
        # V008 local authorization, already encrypted with this server key.
        save_shared(data['legacySession'],False)
    return dict(shared_reply(),grant=issue_grant())
def shared_status(data):
    authorize(data)
    reply=ha_reply()
    if reply is not None: return reply
    restore(data.get('backup'));return shared_reply()
def shared_start(data):
    authorize(data);return start(dict(data,setupCode=os.environ['EM_SETUP_CODE']))
def shared_poll(data):
    authorize(data);restore(data.get('backup'));result=poll(data)
    if result.get('pending'): return {'pending':True}
    return dict(save_shared(result['session'],False,result['reading']),pending=False)
def shared_read(data):
    authorize(data)
    reply=ha_reply(True)
    if reply is not None: return reply
    restore(data.get('backup'))
    if SHARED is None: raise Problem('Connexion partagée absente. Importez la sauvegarde du PC.',409)
    result=read({'session':SHARED['meter']})
    # Persist refreshed tokens even if the reading itself failed.
    # Do not promote an old backup following an unsuccessful read.
    if result.get('error') and unseal(result['session'],'meter')==unseal(SHARED['meter'],'meter'):
        response=shared_reply()
    else:
        response=save_shared(result['session'],SHARED['checked'],result.get('reading') or SHARED.get('sample'))
    if result.get('error'): response['error']=result['error']
    return response

def shared_confirm(data):
    authorize(data)
    reply=ha_reply(True)
    if reply is not None: return reply
    restore(data.get('backup'))
    if SHARED is None or SHARED.get('sample') is None: raise Problem('Effectuez d’abord une lecture pour comparer l’index.',409)
    return save_shared(SHARED['meter'],True,SHARED['sample'])

ROUTES={'/pair/start':start,'/pair/poll':poll,'/meter/read':read,'/shared/connect':shared_connect,'/shared/status':shared_status,'/shared/start':shared_start,'/shared/poll':shared_poll,'/shared/read':shared_read,'/shared/confirm':shared_confirm}
for route,limit in {'/shared/connect':(8,300),'/shared/status':(40,60),'/shared/start':(6,300),'/shared/poll':(90,300),'/shared/read':(40,60),'/shared/confirm':(10,60)}.items(): LIMITS[route]=limit;HITS[route]=deque()
ROUTES['/ha/push']=ha_push;LIMITS['/ha/push']=(12,60);HITS['/ha/push']=deque()
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def reply(self,status,obj=None):
        payload=json.dumps(obj,ensure_ascii=False).encode() if obj is not None else b''
        self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Vary','Origin');self.send_header('Content-Length',str(len(payload)))
        if self.headers.get('Origin')==ORIGIN:
            self.send_header('Access-Control-Allow-Origin',ORIGIN);self.send_header('Access-Control-Allow-Methods','POST, OPTIONS');self.send_header('Access-Control-Allow-Headers','Content-Type')
        self.end_headers();self.wfile.write(payload)
    def do_GET(self):
        if self.path=='/health': self.reply(200,{'status':'ok','version':'V014'})
        else: self.reply(404,{'error':'Introuvable.'})
    def do_OPTIONS(self): self.reply(204 if self.headers.get('Origin')==ORIGIN and self.path in ROUTES else 403)
    def do_POST(self):
        try:
            if self.path=='/ha/push':
                if self.headers.get('Origin') is not None: raise Problem('Origine non autorisée.',403)
            elif self.headers.get('Origin')!=ORIGIN: raise Problem('Origine non autorisée.',403)
            if self.path not in ROUTES: raise Problem('Introuvable.',404)
            if self.headers.get('Content-Type','').split(';')[0]!='application/json': raise Problem('Format incorrect.',415)
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=40000: raise Problem('Requête invalide.',413)
            data=json.loads(self.rfile.read(n))
            if not isinstance(data,dict): raise Problem('Requête invalide.')
            if not LOCK.acquire(timeout=2): raise Problem('Une lecture est déjà en cours. Réessayez.',429)
            try:
                hits=HITS[self.path];count,period=LIMITS[self.path];now=time.monotonic()
                while hits and now-hits[0]>period: hits.popleft()
                if len(hits)>=count: raise Problem('Trop de tentatives. Réessayez plus tard.',429)
                hits.append(now);result=ROUTES[self.path](data)
            finally: LOCK.release()
            self.reply(200,result)
        except Problem as e: self.reply(e.status,{'error':e.msg})
        except (ValueError,TypeError): self.reply(400,{'error':'Requête ou réponse Tuya invalide.'})
        except Exception: self.reply(502,{'error':'Service Smart Life indisponible. Réessayez.'})

if __name__=='__main__':
    refresh_selftest()
    ha_selftest()
    cipher()
    if len(os.environ.get('EM_SETUP_CODE',''))<20: raise SystemExit('EM_SETUP_CODE absent')
    ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
